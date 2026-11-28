package api

import (
	"context"
	"io"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/devpatf/ferret/internal/audit"
	"github.com/devpatf/ferret/internal/core"
)

// Consumer interfaces for the packages owned by other streams (contracts §4). Where the contract
// types live in those packages, the methods use mirror types defined here (identical fields, so a
// struct conversion or JSON round trip converts them) or `any` for values that are passed through to
// JSON unchanged. The integration layer wraps the real types in thin adapters; methods marked
// "exact" are satisfied by the real types directly.

// AuditLog is what the API needs from *audit.Log.
type AuditLog interface {
	audit.Emitter                                             // exact
	DeliveryHealthy() bool                                    // exact
	Subscribe() (<-chan audit.Event, func())                  // exact
	Get(ctx context.Context, seq int64) (*audit.Event, error) // exact
	Query(ctx context.Context, f AuditFilter) ([]audit.Event, string, error)
	Status(ctx context.Context) (any, error)            // *audit.IntegrityStatus
	Verify(ctx context.Context, full bool) (any, error) // *audit.VerifyResult
	Checkpoints(ctx context.Context, cursor string, limit int) ([]Checkpoint, string, error)
	Export(ctx context.Context, o ExportOptions, w io.Writer) error
	Sinks(ctx context.Context) (any, error) // []audit.SinkStatus
	ConfigureSinks(ctx context.Context, cfg []SinkConfig) error
}

// AuditFilter mirrors audit.Filter (convertible with audit.Filter(f)).
type AuditFilter struct {
	Types                                        []string
	Actor, Target, Session, Severity, Outcome, Q string
	From, To                                     time.Time
	Cursor                                       string
	Limit                                        int
}

// ExportOptions mirrors audit.ExportOptions.
type ExportOptions struct {
	From, To          time.Time
	IncludeRecordings bool
	RecordingsDir     string
}

// Checkpoint mirrors audit.Checkpoint.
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

// TSAInfo mirrors audit.TSAInfo.
type TSAInfo struct {
	URL   string    `json:"url"`
	Time  time.Time `json:"time"`
	Token string    `json:"token"`
}

// SinkConfig mirrors audit.SinkConfig.
type SinkConfig struct {
	ID       string         `json:"id"`
	Kind     string         `json:"kind"`
	Name     string         `json:"name"`
	Required bool           `json:"required"`
	Enabled  bool           `json:"enabled"`
	Options  map[string]any `json:"options"`
}

// Recordings is what the API needs from *recording.Store.
type Recordings interface {
	Open(ctx context.Context, id string) (io.ReadCloser, error)   // exact
	Events(ctx context.Context, id string) (io.ReadCloser, error) // exact
	Info(ctx context.Context, id string) (any, error)             // *recording.Info
	Verify(ctx context.Context, id string) (any, error)           // *recording.VerifyResult
	Search(ctx context.Context, q string, limit int) ([]SearchHit, error)
}

// SearchHit mirrors recording.SearchHit.
type SearchHit struct {
	RecordingID string  `json:"recording_id"`
	SessionID   string  `json:"session_id"`
	Offset      float64 `json:"offset"`
	Snippet     string  `json:"snippet"`
}

// CA is satisfied by *ca.Authority directly.
type CA interface {
	UserCAPublicKey() ssh.PublicKey
	HostCAPublicKey() ssh.PublicKey
	TargetCAPublicKey() ssh.PublicKey
	IssueUserCert(ctx context.Context, id *core.Identity, pub ssh.PublicKey, ttl time.Duration) (*ssh.Certificate, error)
	RevokeUser(ctx context.Context, userID string) ([]uint64, error)
	Rotate(ctx context.Context, which string) error
}

// Terminals is satisfied by *sshd.Server directly.
type Terminals interface {
	OpenTerminal(ctx context.Context, id *core.Identity, target, login string, cols, rows int) (core.Terminal, error)
}

// TargetTester wraps (*sshd.Server).TestTarget.
type TargetTester interface {
	TestTarget(ctx context.Context, t *core.Target) (*TargetTest, error)
}

// TargetTest mirrors sshd.TargetTest (convertible with api.TargetTest(*res)).
type TargetTest struct {
	Reachable   bool   `json:"reachable"`
	Error       string `json:"error,omitempty"`
	HostKeyType string `json:"host_key_type"`
	Fingerprint string `json:"fingerprint"`
	Randomart   string `json:"randomart"`
	Pinned      bool   `json:"pinned"`
	Mismatch    bool   `json:"mismatch"`
	AuthOK      *bool  `json:"auth_ok,omitempty"`
	Banner      string `json:"banner,omitempty"`
}
