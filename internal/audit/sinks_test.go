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
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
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
