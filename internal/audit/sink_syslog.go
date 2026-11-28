package audit

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strconv"
	"sync"
	"time"
)

// Syslog over TLS: RFC 5424 messages with RFC 5425 octet-counting framing
// (docs/audit-format.md §6.1).
const (
	syslogDefaultSDID     = "ferret@32473" // 32473 = example enterprise number (RFC 5612)
	syslogDefaultFacility = 13             // log audit
)

var syslogSeverity = map[string]int{SevCritical: 2, SevHigh: 3, SevWarning: 4, SevNotice: 5, SevInfo: 6}

type syslogSink struct {
	addr     string
	tls      *tls.Config
	hostname string
	app      string
	sdID     string
	facility int

	mu   sync.Mutex
	conn net.Conn
}

func newSyslogSink(cfg SinkConfig, clientKey string) (sink, error) {
	addr := optString(cfg.Options, "address")
	host, _, err := net.SplitHostPort(addr)
	if err != nil || host == "" {
		return nil, fmt.Errorf("sink %s: syslog: option \"address\" (host:port) required", cfg.ID)
	}
	tc, err := tlsConfigFrom(cfg, clientKey)
	if err != nil {
		return nil, err
	}
	if tc.ServerName == "" {
		tc.ServerName = host
	}
	s := &syslogSink{addr: addr, tls: tc, hostname: optString(cfg.Options, "hostname"),
		app: optString(cfg.Options, "app_name"), sdID: optString(cfg.Options, "sd_id"),
		facility: optInt(cfg.Options, "facility", syslogDefaultFacility)}
	if s.hostname == "" {
		s.hostname, _ = os.Hostname()
	}
	s.hostname = printASCII(s.hostname, 255)
	if s.app == "" {
		s.app = "ferret"
	}
	s.app = printASCII(s.app, 48)
	if s.sdID == "" {
		s.sdID = syslogDefaultSDID
	}
	if s.facility < 0 || s.facility > 23 {
		return nil, fmt.Errorf("sink %s: syslog: facility must be 0..23", cfg.ID)
	}
	return s, nil
}

// printASCII keeps PRINTUSASCII characters (RFC 5424 header fields); empty becomes "-".
func printASCII(s string, maxLen int) string {
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s) && len(b) < maxLen; i++ {
		if s[i] >= 33 && s[i] <= 126 {
			b = append(b, s[i])
		}
	}
	if len(b) == 0 {
		return "-"
	}
	return string(b)
}

// sdEscape escapes an SD-PARAM value (RFC 5424 §6.3.3).
func sdEscape(s string) string {
	var b bytes.Buffer
	for _, r := range s {
		if r == '"' || r == '\\' || r == ']' {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// syslogMessage formats one RFC 5424 message (without framing).
func (s *syslogSink) message(sev string, ts time.Time, msgID string, sd map[string]string, keys []string, body []byte) []byte {
	pri := s.facility*8 + syslogSeverity[sev]
	if _, ok := syslogSeverity[sev]; !ok {
		pri = s.facility*8 + 6
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "<%d>1 %s %s %s - %s [%s", pri, ts.UTC().Format("2006-01-02T15:04:05.000000Z"), s.hostname, s.app,
		printASCII(msgID, 32), s.sdID)
	for _, k := range keys {
		fmt.Fprintf(&b, ` %s="%s"`, k, sdEscape(sd[k]))
	}
	b.WriteString("] \xEF\xBB\xBF")
	b.Write(body)
	return b.Bytes()
}

func (s *syslogSink) dial(ctx context.Context) error {
	if s.conn != nil {
		return nil
	}
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}, Config: s.tls}
	c, err := d.DialContext(ctx, "tcp", s.addr)
	if err != nil {
		return err
	}
	s.conn = c
	return nil
}

func (s *syslogSink) send(ctx context.Context, msgs [][]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.dial(ctx); err != nil {
		return err
	}
	var buf bytes.Buffer
	for _, m := range msgs {
		buf.WriteString(strconv.Itoa(len(m)))
		buf.WriteByte(' ')
		buf.Write(m)
	}
	if dl, ok := ctx.Deadline(); ok {
		s.conn.SetWriteDeadline(dl)
	} else {
		s.conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
	}
	if _, err := s.conn.Write(buf.Bytes()); err != nil {
		s.conn.Close()
		s.conn = nil
		return err
	}
	return nil
}

func (s *syslogSink) deliver(ctx context.Context, batch []outEvent) error {
	msgs := make([][]byte, 0, len(batch))
	for _, e := range batch {
		var hdr struct {
			Severity string `json:"severity"`
			Hash     string `json:"hash"`
		}
		_ = json.Unmarshal(e.Body, &hdr)
		msgs = append(msgs, s.message(hdr.Severity, e.TS, e.Type,
			map[string]string{"seq": strconv.FormatInt(e.Seq, 10), "hash": hdr.Hash}, []string{"seq", "hash"}, e.Body))
	}
	return s.send(ctx, msgs)
}

func (s *syslogSink) heartbeat(ctx context.Context, hb heartbeat) error {
	body, _ := json.Marshal(hb)
	return s.send(ctx, [][]byte{s.message(SevInfo, hb.TS, THeartbeat,
		map[string]string{"seq": strconv.FormatInt(hb.Head.Seq, 10), "hash": hb.Head.Hash}, []string{"seq", "hash"}, body)})
}

func (s *syslogSink) minAge() time.Duration  { return 0 }
func (s *syslogSink) detail() map[string]any { return map[string]any{"address": s.addr} }
func (s *syslogSink) close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn != nil {
		err := s.conn.Close()
		s.conn = nil
		return err
	}
	return nil
}
