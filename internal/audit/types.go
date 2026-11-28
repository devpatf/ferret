package audit

import (
	"context"
	"time"

	"github.com/devpatf/ferret/internal/store"
)

// SettingsStore is the part of *store.Store the audit log needs.
type SettingsStore interface {
	GetSetting(ctx context.Context, key string, v any) error // store.ErrNotFound if unset
	SetSetting(ctx context.Context, key string, v any) error
}

// Alerter delivers operator alerts (notify stream). May be nil.
type Alerter interface {
	Alert(ctx context.Context, severity, title, body string)
}

// ErrNotFound is returned by Get for unknown sequence numbers (same value as store.ErrNotFound).
var ErrNotFound = store.ErrNotFound

// Filter selects events for Query. Empty fields do not filter.
type Filter struct {
	Types    []string  `json:"types,omitempty"`
	Actor    string    `json:"actor,omitempty"`   // actor id or name
	Target   string    `json:"target,omitempty"`  // subject id or name
	Session  string    `json:"session,omitempty"` // session id
	Severity string    `json:"severity,omitempty"`
	Outcome  string    `json:"outcome,omitempty"`
	Q        string    `json:"q,omitempty"` // case-insensitive substring search over the event JSON
	From     time.Time `json:"from"`
	To       time.Time `json:"to"`
	Cursor   string    `json:"cursor,omitempty"`
	Limit    int       `json:"limit,omitempty"`
}

// IntegrityStatus is shown on the integrity page.
type IntegrityStatus struct {
	Head            ChainPos      `json:"head"`
	LastCheckpoint  *Checkpoint   `json:"last_checkpoint"`
	SealEpoch       int64         `json:"seal_epoch"`
	NextEpochAt     time.Time     `json:"next_epoch_at"`
	SealFingerprint string        `json:"seal_fingerprint"` // fingerprint of K_0 (not K_0)
	SigningKey      string        `json:"signing_key"`      // ed25519 public key (base64)
	LastVerify      *VerifyResult `json:"last_verify"`
	Sinks           []SinkStatus  `json:"sinks"`
	DeliveryHealthy bool          `json:"delivery_healthy"`
	Broken          bool          `json:"broken"` // a verification found a break
	EventsTotal     int64         `json:"events_total"`
	OldestSeq       int64         `json:"oldest_seq"`
}

// ChainPos is a position in the hash chain.
type ChainPos struct {
	Seq  int64     `json:"seq"`
	Hash string    `json:"hash"`
	TS   time.Time `json:"ts"`
}

// Checkpoint is a signed statement about the chain head.
type Checkpoint struct {
	Seq       int64           `json:"seq"`
	Hash      string          `json:"hash"`
	TS        time.Time       `json:"ts"`
	Epoch     int64           `json:"epoch"`
	KeyID     string          `json:"key_id"`
	Signature string          `json:"signature"`
	TSA       *TSAInfo        `json:"tsa,omitempty"`
	Delivered map[string]bool `json:"delivered"`
}

// TSAInfo is an RFC 3161 timestamp over a checkpoint.
type TSAInfo struct {
	URL   string    `json:"url"`
	Time  time.Time `json:"time"`
	Token string    `json:"token"` // base64 DER TimeStampToken
}

// VerifyResult is the outcome of a (server side or offline) chain verification.
type VerifyResult struct {
	OK       bool          `json:"ok"`
	Full     bool          `json:"full"`
	From     int64         `json:"from"`
	To       int64         `json:"to"`
	Checked  int64         `json:"checked"`
	At       time.Time     `json:"at"`
	Took     time.Duration `json:"took_ns"`
	Error    string        `json:"error,omitempty"`
	BrokenAt int64         `json:"broken_at,omitempty"`
}

// Sink kinds.
const (
	SinkSyslog  = "syslog"
	SinkWebhook = "webhook"
	SinkFile    = "file"
	SinkS3      = "s3"
)

// SinkConfig configures one external sink (setting audit.sinks).
type SinkConfig struct {
	ID       string `json:"id"`
	Kind     string `json:"kind"` // syslog | webhook | file | s3
	Name     string `json:"name"`
	Required bool   `json:"required"` // counts for require_audit_delivery
	Enabled  bool   `json:"enabled"`
	// Options are kind specific (see docs/audit-format.md). Secret fields may be given in plain text
	// ("secret") and are stored encrypted as "<field>_enc"; an existing "<field>_enc" is kept when the
	// plain field is absent.
	Options map[string]any `json:"options"`
}

// SinkStatus reports the delivery state of a sink.
type SinkStatus struct {
	ID           string         `json:"id"`
	Kind         string         `json:"kind"`
	Name         string         `json:"name"`
	Required     bool           `json:"required"`
	Enabled      bool           `json:"enabled"`
	Healthy      bool           `json:"healthy"`
	LagEvents    int64          `json:"lag_events"`
	LagSeconds   float64        `json:"lag_seconds"`
	LastDelivery *time.Time     `json:"last_delivery"`
	LastError    string         `json:"last_error,omitempty"`
	Detail       map[string]any `json:"detail,omitempty"` // e.g. s3 bucket, object lock mode/retention
}

// ExportOptions selects what Export writes. Zero From/To mean unbounded.
type ExportOptions struct {
	From              time.Time `json:"from"`
	To                time.Time `json:"to"`
	IncludeRecordings bool      `json:"include_recordings"`
	RecordingsDir     string    `json:"-"`
}

type actorKey struct{}

// ContextWithActor attaches the acting identity to ctx. Operations that emit their own events
// (Export → audit.exported, RotateSigningKey → key.rotated) use it as the event actor.
func ContextWithActor(ctx context.Context, a Actor) context.Context {
	return context.WithValue(ctx, actorKey{}, a)
}

func actorFrom(ctx context.Context) Actor {
	if a, ok := ctx.Value(actorKey{}).(Actor); ok && a.Kind != "" {
		return a
	}
	return Actor{Kind: ActorSystem, Name: "ferret"}
}
