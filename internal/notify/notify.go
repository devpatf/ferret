// Package notify delivers notifications (HMAC-signed webhooks and ntfy) for auth, JIT requests and
// dual control, and implements audit.Alerter. Configuration lives in the settings `notify.webhooks`
// and `notify.ntfy` (contracts §6); secrets inside them are encrypted with secrets.Box.
package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/devpatf/ferret/internal/ids"
	"github.com/devpatf/ferret/internal/secrets"
)

// Setting keys.
const (
	KeyWebhooks = "notify.webhooks"
	KeyNtfy     = "notify.ntfy"
)

// Audiences of a message (informational for receivers; Ferret has no per-user channel in v1).
const (
	ToAdmins    = "admins"
	ToAuditors  = "auditors"
	ToApprovers = "approvers"
	ToUser      = "user"
)

// Webhook is one entry of `notify.webhooks`. SecretEnc is sealed with purpose WebhookPurpose(id).
type Webhook struct {
	ID        string   `json:"id"`
	URL       string   `json:"url"`
	SecretEnc []byte   `json:"secret_enc,omitempty"`
	Events    []string `json:"events"` // event names or prefixes ("request.*"); empty = all
}

// Ntfy is the `notify.ntfy` setting. TokenEnc is sealed with purpose NtfyPurpose.
type Ntfy struct {
	URL      string `json:"url"`
	Topic    string `json:"topic"`
	TokenEnc []byte `json:"token_enc,omitempty"`
}

// WebhookPurpose is the secrets.Box purpose of a webhook secret.
func WebhookPurpose(id string) string { return "notify:webhook:" + id }

// NtfyPurpose is the secrets.Box purpose of the ntfy token.
const NtfyPurpose = "notify:ntfy"

// Message is one notification.
type Message struct {
	ID       string         `json:"id"`
	Event    string         `json:"event"` // e.g. "request.created", "dualcontrol", "alert"
	Severity string         `json:"severity"`
	Title    string         `json:"title"`
	Body     string         `json:"body"`
	To       []string       `json:"to,omitempty"`    // audiences
	Users    []string       `json:"users,omitempty"` // user names concerned (e.g. approvers)
	URL      string         `json:"url,omitempty"`   // link into the web UI
	Data     map[string]any `json:"data,omitempty"`  // never contains secrets
	TS       time.Time      `json:"ts"`
}

// SettingsStore is satisfied by *store.Store.
type SettingsStore interface {
	GetSetting(ctx context.Context, key string, v any) error
}

// Notifier sends messages asynchronously. The zero value is not usable; use New.
type Notifier struct {
	Settings SettingsStore
	Box      *secrets.Box
	Client   *http.Client
	Logger   *slog.Logger
	Now      func() time.Time

	wg  sync.WaitGroup
	sem chan struct{}
}

// New creates a Notifier. client may be nil: then a client with a 10 s timeout is used that refuses
// to connect to link-local and cloud metadata addresses (see DeniedAddr).
func New(settings SettingsStore, box *secrets.Box, client *http.Client, logger *slog.Logger) *Notifier {
	if client == nil {
		client = SafeClient(10 * time.Second)
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &Notifier{Settings: settings, Box: box, Client: client, Logger: logger, Now: time.Now, sem: make(chan struct{}, 16)}
}

// Notify delivers m in the background to all configured channels. It never blocks the caller for
// longer than it takes to read the settings.
func (n *Notifier) Notify(ctx context.Context, m Message) {
	if n == nil {
		return
	}
	if m.ID == "" {
		m.ID = ids.UUIDv7()
	}
	if m.TS.IsZero() {
		m.TS = n.Now().UTC()
	}
	if m.Severity == "" {
		m.Severity = "info"
	}
	var hooks []Webhook
	if err := n.Settings.GetSetting(ctx, KeyWebhooks, &hooks); err != nil {
		hooks = nil
	}
	var nt *Ntfy
	if err := n.Settings.GetSetting(ctx, KeyNtfy, &nt); err != nil {
		nt = nil
	}
	for _, h := range hooks {
		if !matchEvent(h.Events, m.Event) {
			continue
		}
		h := h
		n.async(func(ctx context.Context) error { return n.sendWebhook(ctx, h, m) }, "webhook", h.ID)
	}
	if nt != nil && nt.URL != "" && nt.Topic != "" {
		cfg := *nt
		n.async(func(ctx context.Context) error { return n.sendNtfy(ctx, cfg, m) }, "ntfy", cfg.Topic)
	}
}

// Alert implements audit.Alerter.
func (n *Notifier) Alert(ctx context.Context, severity, title, body string) {
	n.Notify(ctx, Message{Event: "alert", Severity: severity, Title: title, Body: body, To: []string{ToAuditors, ToAdmins}})
}

// Wait blocks until all in-flight deliveries finished (tests, shutdown).
func (n *Notifier) Wait() { n.wg.Wait() }

func (n *Notifier) async(f func(context.Context) error, kind, id string) {
	n.wg.Add(1)
	go func() {
		defer n.wg.Done()
		n.sem <- struct{}{}
		defer func() { <-n.sem }()
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		var err error
		for attempt := 0; attempt < 3; attempt++ {
			if err = f(ctx); err == nil {
				return
			}
			select {
			case <-ctx.Done():
				attempt = 3
			case <-time.After(time.Duration(attempt+1) * 500 * time.Millisecond):
			}
		}
		n.Logger.Warn("notification delivery failed", "kind", kind, "id", id, "err", err)
	}()
}

func matchEvent(filters []string, ev string) bool {
	if len(filters) == 0 {
		return true
	}
	for _, f := range filters {
		if f == "*" || f == ev || (strings.HasSuffix(f, ".*") && strings.HasPrefix(ev, strings.TrimSuffix(f, "*"))) {
			return true
		}
	}
	return false
}

// Sign returns the signature header value for a webhook body: hex HMAC-SHA256 over
// "<timestamp>.<body>".
func Sign(secret []byte, ts string, body []byte) string {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(ts))
	m.Write([]byte("."))
	m.Write(body)
	return "sha256=" + hex.EncodeToString(m.Sum(nil))
}

// Verify checks a webhook signature (for receivers and tests).
func Verify(secret []byte, ts string, body []byte, sig string) bool {
	return hmac.Equal([]byte(Sign(secret, ts, body)), []byte(sig))
}

func (n *Notifier) sendWebhook(ctx context.Context, h Webhook, m Message) error {
	if err := checkURL(h.URL); err != nil {
		return err
	}
	body, err := json.Marshal(m)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	ts := strconv.FormatInt(n.Now().Unix(), 10)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "ferret-notify/1")
	req.Header.Set("X-Ferret-Event", m.Event)
	req.Header.Set("X-Ferret-Delivery", m.ID)
	req.Header.Set("X-Ferret-Timestamp", ts)
	if len(h.SecretEnc) > 0 && n.Box != nil {
		secret, err := n.Box.Open(WebhookPurpose(h.ID), h.SecretEnc)
		if err != nil {
			return fmt.Errorf("webhook %s: cannot decrypt secret", h.ID)
		}
		req.Header.Set("X-Ferret-Signature", Sign(secret, ts, body))
	}
	return do(n.Client, req)
}

func (n *Notifier) sendNtfy(ctx context.Context, cfg Ntfy, m Message) error {
	if err := checkURL(cfg.URL); err != nil {
		return err
	}
	u := strings.TrimRight(cfg.URL, "/") + "/" + url.PathEscape(cfg.Topic)
	text := m.Body
	if text == "" {
		text = m.Title
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, strings.NewReader(text))
	if err != nil {
		return err
	}
	req.Header.Set("Title", headerSafe(m.Title))
	req.Header.Set("Priority", ntfyPriority(m.Severity))
	req.Header.Set("Tags", headerSafe("ferret,"+m.Event))
	if m.URL != "" {
		req.Header.Set("Click", headerSafe(m.URL))
	}
	if len(cfg.TokenEnc) > 0 && n.Box != nil {
		tok, err := n.Box.Open(NtfyPurpose, cfg.TokenEnc)
		if err != nil {
			return errors.New("ntfy: cannot decrypt token")
		}
		req.Header.Set("Authorization", "Bearer "+string(tok))
	}
	return do(n.Client, req)
}

func do(c *http.Client, req *http.Request) error {
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("%s: HTTP %d", req.URL.Host, resp.StatusCode)
	}
	return nil
}

func checkURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil {
		return fmt.Errorf("invalid notification url")
	}
	if ip, err := netip.ParseAddr(strings.Trim(u.Hostname(), "[]")); err == nil && DeniedAddr(ip) {
		return fmt.Errorf("notification url points to a link-local or metadata address")
	}
	return nil
}

// deniedPrefixes are never contacted by notifications (SSRF): link-local ranges (incl. the cloud
// metadata service 169.254.169.254) and well-known metadata/platform endpoints. Private and loopback
// ranges stay allowed – homelab receivers (ntfy, chat bridges) live there.
var deniedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("100.100.100.200/32"), // Alibaba Cloud metadata
	netip.MustParsePrefix("168.63.129.16/32"),   // Azure platform (wireserver)
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("fd00:ec2::254/128"), // AWS metadata (IPv6)
	netip.MustParsePrefix("255.255.255.255/32"),
}

// DeniedAddr reports whether notifications must not connect to ip.
func DeniedAddr(ip netip.Addr) bool {
	ip = ip.Unmap()
	if ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return true
	}
	for _, p := range deniedPrefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// SafeClient returns an HTTP client whose dialer refuses denied addresses after DNS resolution (so
// neither DNS rebinding nor redirects reach them).
func SafeClient(timeout time.Duration) *http.Client {
	d := &net.Dialer{Timeout: 5 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return err
		}
		ip, err := netip.ParseAddr(host)
		if err != nil || DeniedAddr(ip) {
			return fmt.Errorf("notify: connection to %s refused (link-local or metadata address)", host)
		}
		return nil
	}}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil // a proxy would connect on our behalf and bypass the check
	tr.DialContext = d.DialContext
	return &http.Client{Timeout: timeout, Transport: tr, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 3 {
			return errors.New("notify: too many redirects")
		}
		return nil
	}}
}

// ValidateURL is used by the settings API.
func ValidateURL(raw string) error { return checkURL(raw) }

func headerSafe(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r < 0x20 || r > 0x7e {
			return ' '
		}
		return r
	}, s)
	if len(s) > 250 {
		s = s[:250]
	}
	return s
}

func ntfyPriority(sev string) string {
	switch sev {
	case "critical":
		return "5"
	case "high":
		return "4"
	case "warning", "notice":
		return "3"
	}
	return "2"
}
