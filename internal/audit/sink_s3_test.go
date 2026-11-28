package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/minio/minio-go/v7"
)

type fakeVersion struct {
	id     string
	body   []byte
	marker bool
	mode   string
	retain string
	mod    time.Time
}

// fakeS3 implements the S3 calls the sink and FetchS3 use (path-style), with versioning:
// a PUT adds a version, a DELETE without versionId adds a delete marker, versions are never
// removed (Object Lock).
type fakeS3 struct {
	mu            sync.Mutex
	bucket        string
	locked        bool
	unversioned   bool                     // versioning off: PUT replaces in place (version id "null")
	noConditional bool                     // the store ignores If-None-Match
	rejectCond    bool                     // the store answers If-None-Match with 501
	objects       map[string][]fakeVersion // oldest first
	n             int
}

func newFakeS3() *fakeS3 {
	return &fakeS3{bucket: "audit", locked: true, objects: map[string][]fakeVersion{}}
}

func s3Error(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?><Error><Code>%s</Code><Message>%s</Message></Error>`, code, code)
}

func (f *fakeS3) latest(key string) (fakeVersion, bool) {
	vs := f.objects[key]
	if len(vs) == 0 || vs[len(vs)-1].marker {
		return fakeVersion{}, false
	}
	return vs[len(vs)-1], true
}

func (f *fakeS3) add(key string, v fakeVersion) {
	f.n++
	v.mod = time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC).Add(time.Duration(f.n) * time.Second)
	if f.unversioned {
		v.id = "null"
		f.objects[key] = []fakeVersion{v}
		return
	}
	v.id = fmt.Sprintf("v%06d", f.n)
	f.objects[key] = append(f.objects[key], v)
}

func (f *fakeS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	parts := strings.SplitN(strings.Trim(r.URL.Path, "/"), "/", 2)
	if parts[0] != f.bucket {
		s3Error(w, 404, "NoSuchBucket")
		return
	}
	q := r.URL.Query()
	switch {
	case r.Method == http.MethodGet && len(parts) == 1 && q.Has("object-lock"):
		if !f.locked {
			s3Error(w, 404, "ObjectLockConfigurationNotFoundError")
			return
		}
		fmt.Fprint(w, `<?xml version="1.0" encoding="UTF-8"?><ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Days>1</Days></DefaultRetention></Rule></ObjectLockConfiguration>`)
	case r.Method == http.MethodGet && len(parts) == 1 && q.Has("versioning"):
		st := "Enabled"
		if f.unversioned {
			st = ""
		}
		fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?><VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>%s</Status></VersioningConfiguration>`, st)
	case r.Method == http.MethodPut && len(parts) == 2:
		if r.Header.Get("If-None-Match") == "*" {
			if f.rejectCond {
				s3Error(w, 501, "NotImplemented")
				return
			}
			if _, ok := f.latest(parts[1]); ok && !f.noConditional {
				s3Error(w, 412, "PreconditionFailed")
				return
			}
		}
		body, _ := io.ReadAll(r.Body)
		if strings.HasPrefix(r.Header.Get("X-Amz-Content-Sha256"), "STREAMING-") {
			body = decodeAWSChunked(body)
		}
		f.add(parts[1], fakeVersion{body: body, mode: r.Header.Get("X-Amz-Object-Lock-Mode"), retain: r.Header.Get("X-Amz-Object-Lock-Retain-Until-Date")})
		w.Header().Set("ETag", `"`+etagOf(body)+`"`)
	case r.Method == http.MethodDelete && len(parts) == 2:
		if q.Get("versionId") != "" {
			s3Error(w, 403, "AccessDenied") // locked versions cannot be removed
			return
		}
		f.add(parts[1], fakeVersion{marker: true})
		w.WriteHeader(204)
	case r.Method == http.MethodGet && len(parts) == 1 && q.Has("versions"):
		f.listVersions(w, q.Get("prefix"))
	case r.Method == http.MethodGet && len(parts) == 1:
		f.listV2(w, q.Get("prefix"), q.Get("delimiter"))
	case (r.Method == http.MethodGet || r.Method == http.MethodHead) && len(parts) == 2:
		var v fakeVersion
		ok := false
		if id := q.Get("versionId"); id != "" {
			for _, x := range f.objects[parts[1]] {
				if x.id == id && !x.marker {
					v, ok = x, true
				}
			}
		} else {
			v, ok = f.latest(parts[1])
		}
		if !ok {
			s3Error(w, 404, "NoSuchKey")
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(v.body)))
		w.Header().Set("Last-Modified", v.mod.Format(http.TimeFormat))
		w.Header().Set("ETag", `"`+etagOf(v.body)+`"`)
		w.Header().Set("X-Amz-Version-Id", v.id)
		if r.Method == http.MethodGet {
			w.Write(v.body)
		}
	default:
		s3Error(w, 501, "NotImplemented")
	}
}

func etagOf(b []byte) string { return fmt.Sprintf("%x", len(b)) + "-" + strconv.Itoa(int(crc(b))) }

func crc(b []byte) uint32 {
	var h uint32 = 2166136261
	for _, c := range b {
		h = (h ^ uint32(c)) * 16777619
	}
	return h
}

func (f *fakeS3) sortedKeys(prefix string) []string {
	var keys []string
	for k := range f.objects {
		if strings.HasPrefix(k, prefix) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys
}

func (f *fakeS3) listVersions(w http.ResponseWriter, prefix string) {
	var b strings.Builder
	fmt.Fprintf(&b, `<?xml version="1.0" encoding="UTF-8"?><ListVersionsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>%s</Name><Prefix>%s</Prefix><MaxKeys>1000</MaxKeys><IsTruncated>false</IsTruncated>`, f.bucket, prefix)
	for _, k := range f.sortedKeys(prefix) {
		vs := f.objects[k]
		for i := len(vs) - 1; i >= 0; i-- { // newest first
			v := vs[i]
			tag := "Version"
			if v.marker {
				tag = "DeleteMarker"
			}
			fmt.Fprintf(&b, `<%s><Key>%s</Key><VersionId>%s</VersionId><IsLatest>%v</IsLatest><LastModified>%s</LastModified>`,
				tag, k, v.id, i == len(vs)-1, v.mod.Format("2006-01-02T15:04:05.000Z"))
			if !v.marker {
				fmt.Fprintf(&b, `<ETag>"%s"</ETag><Size>%d</Size><StorageClass>STANDARD</StorageClass>`, etagOf(v.body), len(v.body))
			}
			fmt.Fprintf(&b, `</%s>`, tag)
		}
	}
	b.WriteString(`</ListVersionsResult>`)
	w.Header().Set("Content-Type", "application/xml")
	io.WriteString(w, b.String())
}

func (f *fakeS3) listV2(w http.ResponseWriter, prefix, delim string) {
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
	for _, k := range f.sortedKeys(prefix) {
		v, ok := f.latest(k)
		if !ok {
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
		res.Contents = append(res.Contents, content{Key: k, LastModified: v.mod.Format("2006-01-02T15:04:05.000Z"), ETag: `"` + etagOf(v.body) + `"`, Size: len(v.body), StorageClass: "STANDARD"})
	}
	res.KeyCount = len(res.Contents) + len(res.CommonPrefixes)
	w.Header().Set("Content-Type", "application/xml")
	xml.NewEncoder(w).Encode(res)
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
		if _, ok := f.latest(k); ok {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func (f *fakeS3) versionCount(key string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.objects[key])
}

// s3Env is a log with an S3 sink delivering to a fake store.
type s3Env struct {
	*env
	fs  *fakeS3
	srv *httptest.Server
	l   *Log
	loc S3Location
	vk  *VerificationKey
	cfg []SinkConfig
}

func newS3Env(t *testing.T, fs *fakeS3) *s3Env {
	t.Helper()
	srv := httptest.NewServer(fs)
	t.Cleanup(srv.Close)
	e := newEnv(t)
	fastTuning(e)
	e.clock = &fakeClock{t: time.Now().UTC()}
	l := e.open()
	vks, _ := l.SealSetup()
	key, _ := ParseVerificationKey(vks)
	opts := map[string]any{"endpoint": srv.URL, "bucket": "audit", "prefix": "ferret/prod", "access_key": "AKIAEXAMPLE",
		"secret_key": "example-secret-key", "mode": "COMPLIANCE", "retention_days": 30, "segment_seconds": 1}
	cfg := []SinkConfig{{ID: "s3", Kind: SinkS3, Name: "worm", Enabled: true, Required: true, Options: opts}}
	return &s3Env{env: e, fs: fs, srv: srv, l: l, vk: key, cfg: cfg,
		loc: S3Location{Endpoint: srv.URL, Bucket: "audit", Prefix: "ferret/prod", AccessKey: "AKIAEXAMPLE", SecretKey: "example-secret-key"}}
}

func (s *s3Env) deliverAll(t *testing.T) {
	t.Helper()
	waitFor(t, "s3 delivery", func() bool {
		s.clock.Add(2 * time.Second) // let the segment window complete
		time.Sleep(20 * time.Millisecond)
		return delivered(s.l, "s3")
	})
}

// against fetches the WORM copy and verifies audit.db against it (with the log frozen).
func (s *s3Env) against(t *testing.T, ctx context.Context) (*Report, *ExternalCopy) {
	t.Helper()
	c, err := FetchS3(ctx, s.loc, FetchOptions{})
	if err != nil {
		t.Fatalf("FetchS3: %v", err)
	}
	o := VerifyOptions{SealKey: s.vk}
	c.Apply(&o)
	rep, err := VerifyDB(ctx, s.dbPath(), o)
	if err != nil {
		t.Fatal(err)
	}
	return rep, c
}

func findingWith(r *Report, code, substr string) bool {
	for _, f := range r.Findings {
		if f.Code == code && f.Severity == FindingError && strings.Contains(f.Message, substr) {
			return true
		}
	}
	return false
}

func TestS3Sink(t *testing.T) {
	ctx := context.Background()
	fs := newFakeS3()
	s := newS3Env(t, fs)
	// a bucket without Object Lock is refused
	fs.locked = false
	if err := s.l.ConfigureSinks(ctx, s.cfg); err == nil || !strings.Contains(err.Error(), "Object Lock") {
		t.Fatalf("unlocked bucket: %v", err)
	}
	fs.locked = true
	if err := s.l.ConfigureSinks(ctx, s.cfg); err != nil {
		t.Fatal(err)
	}
	runLog(t, s.l)
	emitN(t, s.l, 5)
	if _, err := s.l.Checkpoint(ctx); err != nil {
		t.Fatal(err)
	}
	s.deliverAll(t)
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
		if o, _ := fs.latest(n); o.mode != "COMPLIANCE" || o.retain == "" {
			t.Fatalf("%s without retention: %+v", n, o)
		}
		if fs.versionCount(n) != 1 {
			t.Fatalf("%s written %d times", n, fs.versionCount(n))
		}
	}
	if events == 0 || cps == 0 || keys != 1 {
		t.Fatalf("objects: %v", names)
	}
	st, _ := s.l.Sinks(ctx)
	if st[0].Detail["object_lock"] != "Enabled" || st[0].Detail["mode"] != "COMPLIANCE" || st[0].Detail["conditional_put"] != true {
		t.Fatalf("detail: %+v", st[0].Detail)
	}
	s.l.mu.Lock()
	s.l.closed = true // freeze the chain for the offline comparison
	s.l.mu.Unlock()
	rep, c := s.against(t, ctx)
	if !rep.OK || len(c.Findings) != 0 || rep.ExternalEvents == 0 || rep.ExternalEvents != int64(len(c.Events)) {
		t.Fatalf("against: %v %v events=%d", errorCodes(rep), c.Findings, rep.ExternalEvents)
	}
	raw := openRaw(t, s.dbPath())
	raw.exec(`DELETE FROM events WHERE seq > 4`)
	raw.exec(`DELETE FROM checkpoints WHERE seq > 4`)
	raw.db.Close()
	rep, _ = s.against(t, ctx)
	if !hasFinding(rep, FindTruncated) {
		t.Fatalf("truncation vs WORM: %v", errorCodes(rep))
	}
}

// TestS3SinkNeverOverwrites: a redelivery of identical objects is a no-op, different content
// under an existing key is refused, with and without conditional-write support.
func TestS3SinkNeverOverwrites(t *testing.T) {
	ctx := context.Background()
	for _, mode := range []string{"conditional", "ignored", "rejected"} {
		t.Run(mode, func(t *testing.T) {
			fs := newFakeS3()
			fs.noConditional = mode == "ignored"
			fs.rejectCond = mode == "rejected"
			s := newS3Env(t, fs)
			defer s.l.Close()
			sk, err := s.l.newSink(ctx, s.cfg[0], true)
			if err != nil {
				t.Fatal(err)
			}
			ss := sk.(*s3Sink)
			name := "ferret/prod/checkpoints/00000000000000000042.json"
			if err := ss.put(ctx, name, "application/json", []byte(`{"a":1}`), true); err != nil {
				t.Fatal(err)
			}
			if err := ss.put(ctx, name, "application/json", []byte(`{"a":1}`), true); err != nil {
				t.Fatalf("redelivery: %v", err)
			}
			err = ss.put(ctx, name, "application/json", []byte(`{"a":2}`), true)
			if err == nil || !strings.Contains(err.Error(), "different content") {
				t.Fatalf("overwrite: %v", err)
			}
			if n := fs.versionCount(name); n != 1 {
				t.Fatalf("%d versions", n)
			}
			if want := mode != "rejected"; ss.detail()["conditional_put"] != want {
				t.Fatalf("conditional_put: %v", ss.detail()["conditional_put"])
			}
		})
	}
}

// TestWORMTamperDetected is the regression test for C1: root on the bastion (master key → S3
// credentials and signing key) overwrites WORM objects, hides them behind delete markers or
// truncates the local tail and lets the sink deliver a rewritten chain. `verify --against`
// must report each of these.
func TestWORMTamperDetected(t *testing.T) {
	ctx := context.Background()
	setup := func(t *testing.T) (*s3Env, *minio.Client) {
		fs := newFakeS3()
		s := newS3Env(t, fs)
		if err := s.l.ConfigureSinks(ctx, s.cfg); err != nil {
			t.Fatal(err)
		}
		runLog(t, s.l)
		emitN(t, s.l, 5)
		s.l.Checkpoint(ctx)
		s.deliverAll(t)
		emitN(t, s.l, 5)
		s.l.Checkpoint(ctx)
		s.deliverAll(t)
		c, err := NewS3Client(s.loc)
		if err != nil {
			t.Fatal(err)
		}
		return s, c
	}
	newest := func(s *s3Env, kind string) string {
		var last string
		for _, n := range s.fs.names() {
			if strings.HasPrefix(n, "ferret/prod/"+kind+"/") {
				last = n
			}
		}
		return last
	}
	freeze := func(s *s3Env) {
		s.l.mu.Lock()
		s.l.closed = true
		s.l.mu.Unlock()
	}

	t.Run("overwritten checkpoint", func(t *testing.T) {
		s, c := setup(t)
		freeze(s)
		name := newest(s, "checkpoints")
		obj, _ := c.GetObject(ctx, "audit", name, minio.GetObjectOptions{})
		b, _ := io.ReadAll(obj)
		obj.Close()
		forged := bytes.Replace(b, []byte(`"tsa_state":"none"`), []byte(`"tsa_state":"none" `), 1)
		if _, err := c.PutObject(ctx, "audit", name, bytes.NewReader(forged), int64(len(forged)), minio.PutObjectOptions{}); err != nil {
			t.Fatal(err)
		}
		rep, _ := s.against(t, ctx)
		if !findingWith(rep, FindExternalMismatch, "overwritten") {
			t.Fatalf("overwrite not detected: %v", errorCodes(rep))
		}
	})
	t.Run("delete markers", func(t *testing.T) {
		s, c := setup(t)
		freeze(s)
		for _, kind := range []string{"checkpoints", "events"} {
			if err := c.RemoveObject(ctx, "audit", newest(s, kind), minio.RemoveObjectOptions{}); err != nil {
				t.Fatal(err)
			}
		}
		rep, _ := s.against(t, ctx)
		if !findingWith(rep, FindExternalMismatch, "deleted") {
			t.Fatalf("delete marker not detected: %v", errorCodes(rep))
		}
	})
	t.Run("unversioned bucket", func(t *testing.T) {
		s, _ := setup(t)
		freeze(s)
		s.fs.mu.Lock()
		s.fs.unversioned = true
		s.fs.mu.Unlock()
		rep, _ := s.against(t, ctx)
		if !hasFinding(rep, FindExternalUnprotected) {
			t.Fatalf("unversioned bucket: %v", errorCodes(rep))
		}
	})
	t.Run("truncate and redeliver", func(t *testing.T) {
		s, _ := setup(t)
		var cut int64
		s.l.db.QueryRow(`SELECT min(seq) FROM checkpoints`).Scan(&cut)
		cut++ // keep the announcement of the first checkpoint
		s.l.Close()
		// root: cut the tail (events and checkpoints) and reset the sink cursor
		raw := openRaw(t, s.dbPath())
		raw.exec(`DELETE FROM events WHERE seq > ?`, cut)
		raw.exec(`DELETE FROM checkpoints WHERE seq > ?`, cut)
		raw.exec(`UPDATE sink_cursors SET delivered_seq=?`, cut)
		raw.db.Close()
		s.clock.Add(5 * time.Second)
		l := s.open()
		s.l = l
		runLog(t, l)
		emitN(t, l, 7) // a different history for the same seqs
		l.Checkpoint(ctx)
		waitFor(t, "redelivery", func() bool {
			s.clock.Add(2 * time.Second)
			time.Sleep(20 * time.Millisecond)
			st, _ := l.Sinks(ctx)
			return delivered(l, "s3") || st[0].LastError != ""
		})
		freeze(s)
		rep, c := s.against(t, ctx)
		if !findingWith(rep, FindExternalMismatch, "WORM segment") {
			t.Fatalf("rewritten tail not detected: %v", errorCodes(rep))
		}
		if !hasFinding(rep, FindExternalMismatch) || len(c.Findings) == 0 {
			t.Fatalf("the WORM copy holds two histories: %v", c.Findings)
		}
	})
}

func TestS3ObjectNames(t *testing.T) {
	ts := time.Date(2026, 11, 28, 9, 14, 3, 0, time.UTC)
	if got := s3EventObject("ferret/", ts, 7, 42); got != "ferret/events/2026/11/28/0914/00000000000000000007-00000000000000000042.jsonl" {
		t.Fatal(got)
	}
	if f, l, ok := parseSegmentName("events/2026/11/28/0914/00000000000000000007-00000000000000000042.jsonl"); !ok || f != 7 || l != 42 {
		t.Fatal("parseSegmentName")
	}
	if got := s3CheckpointObject("", 42); got != "checkpoints/00000000000000000042.json" {
		t.Fatal(got)
	}
	if normPrefix("/a/b/") != "a/b/" || normPrefix("") != "" {
		t.Fatal("prefix")
	}
}

// TestS3Integration runs against a real S3-compatible store with versioning and Object Lock
// when FERRET_TEST_S3_ENDPOINT is set (e.g. the e2e lab, RustFS). Besides delivery and
// retention it checks that an overwritten checkpoint and delete markers are detected by
// `verify --against` and that the sink refuses to overwrite.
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
	vks, _ := l.SealSetup()
	vk, _ := ParseVerificationKey(vks)
	opts := map[string]any{"endpoint": endpoint, "bucket": loc.Bucket, "prefix": loc.Prefix, "region": loc.Region,
		"access_key": loc.AccessKey, "secret_key": loc.SecretKey, "insecure": loc.Insecure, "retention_days": 1, "segment_seconds": 1}
	cfg := []SinkConfig{{ID: "s3", Kind: SinkS3, Name: "worm", Enabled: true, Required: true, Options: opts}}
	if err := l.ConfigureSinks(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	runLog(t, l)
	for i := 0; i < 2; i++ {
		emitN(t, l, 5)
		l.Checkpoint(ctx)
		waitFor(t, "s3 delivery", func() bool {
			e.clock.Add(2 * time.Second)
			time.Sleep(50 * time.Millisecond)
			return delivered(l, "s3")
		})
	}
	st, _ := l.Sinks(ctx)
	t.Logf("sink detail: %v", st[0].Detail)
	l.mu.Lock()
	l.closed = true // freeze the chain
	l.mu.Unlock()
	against := func() (*Report, *ExternalCopy) {
		t.Helper()
		x, err := FetchS3(ctx, loc, FetchOptions{})
		if err != nil {
			t.Fatalf("FetchS3: %v", err)
		}
		o := VerifyOptions{SealKey: vk}
		x.Apply(&o)
		rep, err := VerifyDB(ctx, e.dbPath(), o)
		if err != nil {
			t.Fatal(err)
		}
		return rep, x
	}
	rep, x := against()
	if !rep.OK || len(x.Checkpoints) == 0 || x.MaxSeq == 0 || rep.ExternalEvents == 0 {
		t.Fatalf("against (clean): %v %v notes=%v", errorCodes(rep), x.Findings, x.Notes)
	}
	pfx := normPrefix(loc.Prefix)
	cpName := s3CheckpointObject(pfx, x.Checkpoints[len(x.Checkpoints)-1].Seq)
	mode, until, err := c.GetObjectRetention(ctx, loc.Bucket, cpName, "")
	if err != nil || mode == nil || *mode != minio.Compliance || until == nil || until.Before(time.Now()) {
		t.Fatalf("retention of %s: %v %v %v", cpName, mode, until, err)
	}
	// the sink refuses to overwrite
	sk, err := l.newSink(ctx, cfg[0], true)
	if err != nil {
		t.Fatal(err)
	}
	if err := sk.(*s3Sink).put(ctx, cpName, "application/json", []byte(`{"forged":true}`), true); err == nil || !strings.Contains(err.Error(), "different content") {
		t.Fatalf("sink overwrite: %v", err)
	}
	t.Logf("conditional put supported: %v", sk.detail()["conditional_put"])
	// root overwrites the newest checkpoint with plain PUTs and hides the newest segment
	var cpObj S3CheckpointObject
	obj, _ := c.GetObject(ctx, loc.Bucket, cpName, minio.GetObjectOptions{})
	b, _ := io.ReadAll(obj)
	obj.Close()
	if err := json.Unmarshal(b, &cpObj); err != nil {
		t.Fatal(err)
	}
	forged := append(bytes.TrimSpace(b), ' ')
	if _, err := c.PutObject(ctx, loc.Bucket, cpName, bytes.NewReader(forged), int64(len(forged)), minio.PutObjectOptions{}); err != nil {
		t.Fatalf("plain overwrite: %v", err)
	}
	var segName string
	for o := range c.ListObjects(ctx, loc.Bucket, minio.ListObjectsOptions{Prefix: pfx + "events/", Recursive: true}) {
		if o.Err != nil {
			t.Fatal(o.Err)
		}
		if o.Key > segName {
			segName = o.Key
		}
	}
	if err := c.RemoveObject(ctx, loc.Bucket, segName, minio.RemoveObjectOptions{}); err != nil {
		t.Fatalf("delete marker: %v", err)
	}
	rep, x = against()
	if !findingWith(rep, FindExternalMismatch, "overwritten") || !findingWith(rep, FindExternalMismatch, "deleted") {
		t.Fatalf("tampering not detected: %v", errorCodes(rep))
	}
	// the locked original versions survive and are what the verifier compares
	if len(x.Checkpoints) == 0 || x.Checkpoints[len(x.Checkpoints)-1].Hash != cpObj.Checkpoint.Hash {
		t.Fatalf("oldest checkpoint version not used: %+v", x.Checkpoints)
	}
}
