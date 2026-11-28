package audit

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"
)

// ---------- file (JSONL) ----------

type fileSink struct {
	path      string
	hb   bool
	mu        sync.Mutex
	f         *os.File
}

func newFileSink(cfg SinkConfig) (sink, error) {
	p := optString(cfg.Options, "path")
	if p == "" || !filepath.IsAbs(p) {
		return nil, fmt.Errorf("sink %s: file: absolute option \"path\" required", cfg.ID)
	}
	return &fileSink{path: p, hb: optBool(cfg.Options, "heartbeat", true)}, nil
}

func (s *fileSink) open() error {
	if s.f != nil {
		return nil
	}
	f, err := os.OpenFile(s.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	s.f = f
	return nil
}

func (s *fileSink) write(b []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.open(); err != nil {
		return err
	}
	if _, err := s.f.Write(b); err != nil {
		s.f.Close()
		s.f = nil
		return err
	}
	if err := s.f.Sync(); err != nil {
		s.f.Close()
		s.f = nil
		return err
	}
	return nil
}

func (s *fileSink) deliver(_ context.Context, batch []outEvent) error {
	var buf bytes.Buffer
	for _, e := range batch {
		buf.Write(e.Body)
		buf.WriteByte('\n')
	}
	return s.write(buf.Bytes())
}

func (s *fileSink) heartbeat(_ context.Context, hb heartbeat) error {
	if !s.hb {
		return nil
	}
	b, _ := json.Marshal(hb)
	return s.write(append(b, '\n'))
}

func (s *fileSink) minAge() time.Duration { return 0 }
func (s *fileSink) detail() map[string]any { return map[string]any{"path": s.path} }
func (s *fileSink) close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.f != nil {
		err := s.f.Close()
		s.f = nil
		return err
	}
	return nil
}

// ---------- webhook ----------

// Webhook signature (docs/audit-format.md §6.2): X-Ferret-Signature: v1=hex(HMAC-SHA-256(secret,
// "ferret-webhook-v1" ‖ "\n" ‖ timestamp ‖ "\n" ‖ body)), X-Ferret-Timestamp: unix seconds.
const webhookSigDomain = "ferret-webhook-v1"

type webhookSink struct {
	id     string
	url    string
	secret []byte
	client *http.Client
}

type webhookBody struct {
	Sink      string            `json:"sink"`
	Events    []json.RawMessage `json:"events,omitempty"`
	Heartbeat *heartbeat        `json:"heartbeat,omitempty"`
}

func tlsConfigFrom(cfg SinkConfig, clientKeyPEM string) (*tls.Config, error) {
	tc := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: optString(cfg.Options, "server_name")}
	caPEM := optString(cfg.Options, "ca_pem")
	if f := optString(cfg.Options, "ca_file"); f != "" {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, fmt.Errorf("sink %s: ca_file: %w", cfg.ID, err)
		}
		caPEM = string(b)
	}
	if caPEM != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(caPEM)) {
			return nil, fmt.Errorf("sink %s: no certificates in CA", cfg.ID)
		}
		tc.RootCAs = pool
	}
	certPEM := optString(cfg.Options, "client_cert_pem")
	if certPEM != "" || clientKeyPEM != "" {
		c, err := tls.X509KeyPair([]byte(certPEM), []byte(clientKeyPEM))
		if err != nil {
			return nil, fmt.Errorf("sink %s: client certificate: %w", cfg.ID, err)
		}
		tc.Certificates = []tls.Certificate{c}
	}
	return tc, nil
}

func newWebhookSink(cfg SinkConfig, secret string) (sink, error) {
	u := optString(cfg.Options, "url")
	pu, err := url.Parse(u)
	if err != nil || pu.Host == "" || (pu.Scheme != "https" && !(pu.Scheme == "http" && optBool(cfg.Options, "allow_http", false))) {
		return nil, fmt.Errorf("sink %s: webhook: option \"url\" must be an https URL", cfg.ID)
	}
	if len(secret) < 16 {
		return nil, fmt.Errorf("sink %s: webhook: option \"secret\" (at least 16 characters) required", cfg.ID)
	}
	tc, err := tlsConfigFrom(cfg, "")
	if err != nil {
		return nil, err
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = tc
	return &webhookSink{id: cfg.ID, url: u, secret: []byte(secret), client: &http.Client{Transport: tr, Timeout: 30 * time.Second}}, nil
}

// WebhookSignature computes the X-Ferret-Signature value for body sent at ts.
func WebhookSignature(secret []byte, ts string, body []byte) string {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(webhookSigDomain + "\n" + ts + "\n"))
	m.Write(body)
	return "v1=" + hex.EncodeToString(m.Sum(nil))
}

func (s *webhookSink) post(ctx context.Context, b webhookBody) error {
	body, err := json.Marshal(b)
	if err != nil {
		return err
	}
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "ferret-audit")
	req.Header.Set("X-Ferret-Timestamp", ts)
	req.Header.Set("X-Ferret-Signature", WebhookSignature(s.secret, ts, body))
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func (s *webhookSink) deliver(ctx context.Context, batch []outEvent) error {
	b := webhookBody{Sink: s.id, Events: make([]json.RawMessage, len(batch))}
	for i, e := range batch {
		b.Events[i] = e.Body
	}
	return s.post(ctx, b)
}

func (s *webhookSink) heartbeat(ctx context.Context, hb heartbeat) error {
	return s.post(ctx, webhookBody{Sink: s.id, Heartbeat: &hb})
}

func (s *webhookSink) minAge() time.Duration { return 0 }
func (s *webhookSink) detail() map[string]any {
	u, _ := url.Parse(s.url)
	if u == nil {
		return nil
	}
	return map[string]any{"host": u.Host}
}
func (s *webhookSink) close() error {
	s.client.CloseIdleConnections()
	return nil
}

