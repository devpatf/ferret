package audit

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/minio/minio-go/v7"
)

func fastTuning(e *env) {
	e.tune.heartbeatInterval = 50 * time.Millisecond
	e.tune.retryMin = 5 * time.Millisecond
	e.tune.retryMax = 50 * time.Millisecond
}

func runLog(t *testing.T, l *Log) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { l.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done; l.Close() })
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timeout waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func delivered(l *Log, id string) bool {
	sts, _ := l.Sinks(context.Background())
	for _, s := range sts {
		if s.ID == id {
			return s.LagEvents == 0 && s.LastDelivery != nil
		}
	}
	return false
}

func TestFileSink(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	fastTuning(e)
	l := e.open()
	path := filepath.Join(e.dir, "audit.jsonl")
	if err := l.ConfigureSinks(ctx, []SinkConfig{{ID: "f1", Kind: SinkFile, Name: "local file", Enabled: true, Required: true,
		Options: map[string]any{"path": path}}}); err != nil {
		t.Fatal(err)
	}
	if err := l.ConfigureSinks(ctx, []SinkConfig{{ID: "f2", Kind: SinkFile, Options: map[string]any{"path": "relative"}}}); err == nil {
		t.Fatal("relative path accepted")
	}
	runLog(t, l)
	emitN(t, l, 20)
	waitFor(t, "file delivery", func() bool { return delivered(l, "f1") })
	f, _ := os.Open(path)
	defer f.Close()
	var seqs []int64
	hb := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var x struct {
			Seq  int64  `json:"seq"`
			Type string `json:"type"`
		}
		json.Unmarshal(sc.Bytes(), &x)
		if x.Type == THeartbeat {
			hb++
			continue
		}
		seqs = append(seqs, x.Seq)
	}
	for i := range seqs {
		if seqs[i] != int64(i+1) {
			t.Fatalf("file sink order: %v", seqs)
		}
	}
	waitFor(t, "heartbeat", func() bool {
		b, _ := os.ReadFile(path)
		return bytes.Contains(b, []byte(THeartbeat))
	})
	if !l.DeliveryHealthy() {
		t.Fatal("delivery should be healthy")
	}
}

func TestWebhookSinkRetryAndSignature(t *testing.T) {
	ctx := context.Background()
	secret := "0123456789abcdef-webhook"
	var mu sync.Mutex
	var seqs []int64
	fails := 2
	var badSig bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		ts := r.Header.Get("X-Ferret-Timestamp")
		if !hmacEqual(r.Header.Get("X-Ferret-Signature"), WebhookSignature([]byte(secret), ts, body)) {
			badSig = true
		}
		mu.Lock()
		defer mu.Unlock()
		var b struct {
			Events []struct {
				Seq int64 `json:"seq"`
			} `json:"events"`
		}
		json.Unmarshal(body, &b)
		if len(b.Events) > 0 && fails > 0 {
			fails--
			w.WriteHeader(503)
			return
		}
		for _, e := range b.Events {
			seqs = append(seqs, e.Seq)
		}
	}))
	defer srv.Close()
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	e := newEnv(t)
	fastTuning(e)
	l := e.open()
	cfg := []SinkConfig{{ID: "wh", Kind: SinkWebhook, Name: "siem", Enabled: true,
		Options: map[string]any{"url": srv.URL, "secret": secret, "ca_pem": caPEM}}}
	if err := l.ConfigureSinks(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	// the secret is stored encrypted only
	raw := e.settings.m[SettingSinks]
	if bytes.Contains(raw, []byte(secret)) || !bytes.Contains(raw, []byte("secret_enc")) {
		t.Fatalf("secret not encrypted: %s", raw)
	}
	runLog(t, l)
	emitN(t, l, 15)
	waitFor(t, "webhook delivery", func() bool { return delivered(l, "wh") })
	mu.Lock()
	defer mu.Unlock()
	if badSig {
		t.Fatal("invalid webhook signature")
	}
	for i := range seqs {
		if seqs[i] != int64(i+1) {
			t.Fatalf("order/duplicates: %v", seqs)
		}
	}
	if _, err := newWebhookSink(SinkConfig{ID: "x", Options: map[string]any{"url": "http://ferret.example.com"}}, secret); err == nil {
		t.Fatal("plain http webhook accepted")
	}
}

func hmacEqual(a, b string) bool { return hexEqual(a, b) }

func selfSignedTLS(t *testing.T) (tls.Certificate, string) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "syslog.example.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestSyslogSink(t *testing.T) {
	ctx := context.Background()
	cert, caPEM := selfSignedTLS(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	msgs := make(chan string, 100)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				r := bufio.NewReader(c)
				for {
					lenStr, err := r.ReadString(' ')
					if err != nil {
						return
					}
					n, err := strconv.Atoi(strings.TrimSpace(lenStr))
					if err != nil {
						msgs <- "BAD FRAME " + lenStr
						return
					}
					buf := make([]byte, n)
					if _, err := io.ReadFull(r, buf); err != nil {
						return
					}
					msgs <- string(buf)
				}
			}(c)
		}
	}()
	e := newEnv(t)
	fastTuning(e)
	e.tune.heartbeatInterval = time.Hour
	l := e.open()
	if err := l.ConfigureSinks(ctx, []SinkConfig{{ID: "sl", Kind: SinkSyslog, Name: "syslog", Enabled: true,
		Options: map[string]any{"address": ln.Addr().String(), "ca_pem": caPEM, "hostname": "ferret.example.com"}}}); err != nil {
		t.Fatal(err)
	}
	runLog(t, l)
	emitN(t, l, 3)
	got := map[int64]string{}
	timeout := time.After(10 * time.Second)
	for len(got) < 5 { // 2 genesis events + 3
		select {
		case m := <-msgs:
			if strings.Contains(m, THeartbeat) {
				continue
			}
			i := strings.Index(m, `seq="`)
			if i < 0 {
				t.Fatalf("no seq SD param: %q", m)
			}
			seq, _ := strconv.ParseInt(m[i+5:i+5+strings.IndexByte(m[i+5:], '"')], 10, 64)
			got[seq] = m
		case <-timeout:
			t.Fatalf("got %d syslog messages", len(got))
		}
	}
	m := got[3]
	if !strings.HasPrefix(m, "<110>1 ") || !strings.Contains(m, " ferret.example.com ferret - session.started [ferret@32473 seq=\"3\" hash=\"") ||
		!strings.Contains(m, "] \xEF\xBB\xBF{") {
		t.Fatalf("RFC 5424 format: %q", m)
	}
	var ev Event
	if err := json.Unmarshal([]byte(m[strings.Index(m, "\xEF\xBB\xBF")+3:]), &ev); err != nil || ev.Seq != 3 {
		t.Fatalf("payload: %v", err)
	}
}

func TestSinkLagEvents(t *testing.T) {
	ctx := context.Background()
	var mu sync.Mutex
	down := true
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if down {
			w.WriteHeader(500)
		}
	}))
	defer srv.Close()
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	e := newEnv(t)
	fastTuning(e)
	l := e.open()
	if err := l.ConfigureSinks(ctx, []SinkConfig{{ID: "wh", Kind: SinkWebhook, Name: "siem", Enabled: true, Required: true,
		Options: map[string]any{"url": srv.URL, "secret": "0123456789abcdef", "ca_pem": caPEM}}}); err != nil {
		t.Fatal(err)
	}
	runLog(t, l)
	emitN(t, l, 2)
	if !l.DeliveryHealthy() {
		t.Fatal("a fresh backlog is within budget")
	}
	e.clock.Add(6 * time.Minute)
	if l.DeliveryHealthy() {
		t.Fatal("required sink 6 minutes behind must be unhealthy")
	}
	l.checkLag(ctx)
	evs, _, _ := l.Query(ctx, Filter{Types: []string{TAuditSinkLag}})
	if len(evs) != 1 || evs[0].Data["lagging"] != true || evs[0].Severity != SevHigh {
		t.Fatalf("lag event: %+v", evs)
	}
	l.checkLag(ctx) // no duplicate while still lagging
	if evs, _, _ := l.Query(ctx, Filter{Types: []string{TAuditSinkLag}}); len(evs) != 1 {
		t.Fatalf("duplicate lag events: %d", len(evs))
	}
	if len(e.alerts.list()) == 0 {
		t.Fatal("no alert")
	}
	waitFor(t, "delivery error", func() bool {
		st, _ := l.Sinks(ctx)
		return st[0].LastError != "" && st[0].LagEvents > 0
	})
	mu.Lock()
	down = false
	mu.Unlock()
	waitFor(t, "recovery", func() bool { return delivered(l, "wh") })
	l.checkLag(ctx)
	evs, _, _ = l.Query(ctx, Filter{Types: []string{TAuditSinkLag}})
	if len(evs) != 2 || evs[0].Data["lagging"] != false {
		t.Fatalf("recovery event: %+v", evs)
	}
	if !l.DeliveryHealthy() {
		t.Fatal("healthy after recovery")
	}
}

// ---------- S3 ----------

type fakeObject struct {
	body   []byte
	mode   string
	retain string
}

// fakeS3 implements the handful of S3 calls the sink uses (path-style).
type fakeS3 struct {
	mu      sync.Mutex
	bucket  string
	locked  bool
	objects map[string]fakeObject
}

func (f *fakeS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	parts := strings.SplitN(strings.Trim(r.URL.Path, "/"), "/", 2)
	if parts[0] != f.bucket {
		http.Error(w, "NoSuchBucket", 404)
		return
	}
	q := r.URL.Query()
	switch {
	case r.Method == http.MethodGet && len(parts) == 1 && q.Has("object-lock"):
		if !f.locked {
			w.WriteHeader(404)
			fmt.Fprint(w, `<?xml version="1.0" encoding="UTF-8"?><Error><Code>ObjectLockConfigurationNotFoundError</Code><Message>Object Lock configuration does not exist for this bucket</Message></Error>`)
			return
		}
		fmt.Fprint(w, `<?xml version="1.0" encoding="UTF-8"?><ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Days>1</Days></DefaultRetention></Rule></ObjectLockConfiguration>`)
	case r.Method == http.MethodPut && len(parts) == 2:
		body, _ := io.ReadAll(r.Body)
		if strings.HasPrefix(r.Header.Get("X-Amz-Content-Sha256"), "STREAMING-") {
			body = decodeAWSChunked(body)
		}
		f.objects[parts[1]] = fakeObject{body: body, mode: r.Header.Get("X-Amz-Object-Lock-Mode"), retain: r.Header.Get("X-Amz-Object-Lock-Retain-Until-Date")}
		w.Header().Set("ETag", `"abc"`)
	case r.Method == http.MethodGet && len(parts) == 1:
		prefix, delim := q.Get("prefix"), q.Get("delimiter")
		type content struct {
			Key          string
			LastModified string
			ETag         string
			Size         int
			StorageClass string
		}
		type cp struct{ Prefix string }
		res := struct {
			XMLName        xml.Name `xml:"ListBucketResult"`
			Name           string
			Prefix         string
			KeyCount       int
			MaxKeys        int
			IsTruncated    bool
			Contents       []content
			CommonPrefixes []cp
		}{Name: f.bucket, Prefix: prefix, MaxKeys: 1000}
		seen := map[string]bool{}
		var keys []string
		for k := range f.objects {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if !strings.HasPrefix(k, prefix) {
				continue
			}
			rest := k[len(prefix):]
			if delim != "" {
				if i := strings.Index(rest, delim); i >= 0 {
					p := prefix + rest[:i+1]
					if !seen[p] {
						seen[p] = true
						res.CommonPrefixes = append(res.CommonPrefixes, cp{p})
					}
					continue
				}
			}
			res.Contents = append(res.Contents, content{Key: k, LastModified: "2026-11-28T09:00:00.000Z", ETag: `"abc"`, Size: len(f.objects[k].body), StorageClass: "STANDARD"})
		}
		res.KeyCount = len(res.Contents) + len(res.CommonPrefixes)
		w.Header().Set("Content-Type", "application/xml")
		xml.NewEncoder(w).Encode(res)
	case (r.Method == http.MethodGet || r.Method == http.MethodHead) && len(parts) == 2:
		o, ok := f.objects[parts[1]]
		if !ok {
			w.WriteHeader(404)
			fmt.Fprint(w, `<Error><Code>NoSuchKey</Code></Error>`)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(o.body)))
		w.Header().Set("Last-Modified", "Sat, 28 Nov 2026 09:00:00 GMT")
		w.Header().Set("ETag", `"abc"`)
		if r.Method == http.MethodGet {
			w.Write(o.body)
		}
	default:
		http.Error(w, "not implemented", 501)
	}
}

func decodeAWSChunked(b []byte) []byte {
	var out []byte
	for len(b) > 0 {
		i := bytes.Index(b, []byte("\r\n"))
		if i < 0 {
			break
		}
		hdr := string(b[:i])
		if j := strings.IndexByte(hdr, ';'); j >= 0 {
			hdr = hdr[:j]
		}
		n, err := strconv.ParseInt(hdr, 16, 64)
		if err != nil || n == 0 {
			break
		}
		b = b[i+2:]
		out = append(out, b[:n]...)
		b = b[n+2:]
	}
	return out
}

func (f *fakeS3) names() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for k := range f.objects {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func TestS3Sink(t *testing.T) {
	ctx := context.Background()
	fs := &fakeS3{bucket: "audit", locked: true, objects: map[string]fakeObject{}}
	srv := httptest.NewServer(fs)
	defer srv.Close()
	e := newEnv(t)
	fastTuning(e)
	e.clock = &fakeClock{t: time.Now().UTC()}
	l := e.open()
	vk, _ := l.SealSetup()
	key, _ := ParseVerificationKey(vk)
	opts := map[string]any{"endpoint": srv.URL, "bucket": "audit", "prefix": "ferret/prod", "access_key": "AKIAEXAMPLE",
		"secret_key": "example-secret-key", "mode": "COMPLIANCE", "retention_days": 30, "segment_seconds": 1}
	cfg := []SinkConfig{{ID: "s3", Kind: SinkS3, Name: "worm", Enabled: true, Required: true, Options: opts}}
	// a bucket without Object Lock is refused
	fs.locked = false
	if err := l.ConfigureSinks(ctx, cfg); err == nil || !strings.Contains(err.Error(), "Object Lock") {
		t.Fatalf("unlocked bucket: %v", err)
	}
	fs.locked = true
	if err := l.ConfigureSinks(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	runLog(t, l)
	emitN(t, l, 5)
	if _, err := l.Checkpoint(ctx); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "s3 delivery", func() bool {
		e.clock.Add(2 * time.Second) // let the segment window complete
		time.Sleep(20 * time.Millisecond)
		return delivered(l, "s3")
	})
	names := fs.names()
	var events, cps, keys int
	for _, n := range names {
		switch {
		case strings.HasPrefix(n, "ferret/prod/events/"):
			events++
		case strings.HasPrefix(n, "ferret/prod/checkpoints/"):
			cps++
		case strings.HasPrefix(n, "ferret/prod/keys/"):
			keys++
		}
		if o := fs.objects[n]; o.mode != "COMPLIANCE" || o.retain == "" {
			t.Fatalf("%s without retention: %+v", n, o)
		}
	}
	if events == 0 || cps == 0 || keys != 1 {
		t.Fatalf("objects: %v", names)
	}
	st, _ := l.Sinks(ctx)
	if st[0].Detail["object_lock"] != "Enabled" || st[0].Detail["mode"] != "COMPLIANCE" {
		t.Fatalf("detail: %+v", st[0].Detail)
	}
	// --against: fetch WORM checkpoints and compare
	loc := S3Location{Endpoint: srv.URL, Bucket: "audit", Prefix: "ferret/prod", AccessKey: "AKIAEXAMPLE", SecretKey: "example-secret-key"}
	ext, maxSeq, err := FetchS3(ctx, loc, 0)
	if err != nil || len(ext) == 0 || maxSeq == 0 {
		t.Fatalf("FetchS3: %v %d %v", ext, maxSeq, err)
	}
	l.mu.Lock()
	l.closed = true // freeze the chain for the offline comparison
	l.mu.Unlock()
	rep, err := VerifyDB(ctx, e.dbPath(), VerifyOptions{SealKey: key, External: ext, ExternalMaxSeq: maxSeq})
	if err != nil || !rep.OK {
		t.Fatalf("against: %v %v", err, errorCodes(rep))
	}
	raw := openRaw(t, e.dbPath())
	raw.exec(`DELETE FROM events WHERE seq > 4`)
	raw.exec(`DELETE FROM checkpoints WHERE seq > 4`)
	raw.db.Close()
	rep, _ = VerifyDB(ctx, e.dbPath(), VerifyOptions{External: ext, ExternalMaxSeq: maxSeq})
	if !hasFinding(rep, FindTruncated) {
		t.Fatalf("truncation vs WORM: %v", errorCodes(rep))
	}
}

func TestS3ObjectNames(t *testing.T) {
	ts := time.Date(2026, 11, 28, 9, 14, 3, 0, time.UTC)
	if got := s3EventObject("ferret/", ts, 7, 42); got != "ferret/events/2026/11/28/0914/00000000000000000007-00000000000000000042.jsonl" {
		t.Fatal(got)
	}
	if got := s3CheckpointObject("", 42); got != "checkpoints/00000000000000000042.json" {
		t.Fatal(got)
	}
	if normPrefix("/a/b/") != "a/b/" || normPrefix("") != "" {
		t.Fatal("prefix")
	}
}

// TestS3Integration runs against a real S3-compatible store with Object Lock when
// FERRET_TEST_S3_ENDPOINT is set (e.g. the e2e lab).
func TestS3Integration(t *testing.T) {
	endpoint := os.Getenv("FERRET_TEST_S3_ENDPOINT")
	if endpoint == "" {
		t.Skip("FERRET_TEST_S3_ENDPOINT not set")
	}
	ctx := context.Background()
	loc := S3Location{Endpoint: endpoint, Bucket: os.Getenv("FERRET_TEST_S3_BUCKET"), Region: os.Getenv("FERRET_TEST_S3_REGION"),
		AccessKey: os.Getenv("FERRET_TEST_S3_ACCESS_KEY"), SecretKey: os.Getenv("FERRET_TEST_S3_SECRET_KEY"),
		Insecure: os.Getenv("FERRET_TEST_S3_INSECURE") == "1", Prefix: fmt.Sprintf("ferret-test/%d", time.Now().UnixNano())}
	if loc.Bucket == "" {
		loc.Bucket = "ferret-audit-test"
	}
	c, err := NewS3Client(loc)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := c.BucketExists(ctx, loc.Bucket); err != nil {
		t.Fatal(err)
	} else if !ok {
		if err := c.MakeBucket(ctx, loc.Bucket, minio.MakeBucketOptions{Region: loc.Region, ObjectLocking: true}); err != nil {
			t.Fatal(err)
		}
	}
	e := newEnv(t)
	fastTuning(e)
	e.clock = &fakeClock{t: time.Now().UTC()}
	l := e.open()
	opts := map[string]any{"endpoint": endpoint, "bucket": loc.Bucket, "prefix": loc.Prefix, "region": loc.Region,
		"access_key": loc.AccessKey, "secret_key": loc.SecretKey, "insecure": loc.Insecure, "retention_days": 1, "segment_seconds": 1}
	if err := l.ConfigureSinks(ctx, []SinkConfig{{ID: "s3", Kind: SinkS3, Name: "worm", Enabled: true, Required: true, Options: opts}}); err != nil {
		t.Fatal(err)
	}
	runLog(t, l)
	emitN(t, l, 5)
	l.Checkpoint(ctx)
	waitFor(t, "s3 delivery", func() bool {
		e.clock.Add(2 * time.Second)
		time.Sleep(50 * time.Millisecond)
		return delivered(l, "s3")
	})
	ext, maxSeq, err := FetchS3(ctx, loc, 0)
	if err != nil || len(ext) == 0 || maxSeq == 0 {
		t.Fatalf("FetchS3: %v %d %v", ext, maxSeq, err)
	}
	name := s3CheckpointObject(normPrefix(loc.Prefix), ext[0].Seq)
	mode, until, err := c.GetObjectRetention(ctx, loc.Bucket, name, "")
	if err != nil || mode == nil || *mode != minio.Compliance || until == nil || until.Before(time.Now()) {
		t.Fatalf("retention of %s: %v %v %v", name, mode, until, err)
	}
	if err := c.RemoveObject(ctx, loc.Bucket, name, minio.RemoveObjectOptions{GovernanceBypass: true, VersionID: ""}); err == nil {
		// deleting without a version id only adds a delete marker; the locked version must survive
		objs := c.ListObjects(ctx, loc.Bucket, minio.ListObjectsOptions{Prefix: name, WithVersions: true})
		n := 0
		for o := range objs {
			if !o.IsDeleteMarker {
				n++
			}
		}
		if n == 0 {
			t.Fatal("locked checkpoint version disappeared")
		}
	}
}
