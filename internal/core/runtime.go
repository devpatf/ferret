package core

import (
	"context"
	"io"
	"time"
)

// Decision is the result of a policy evaluation.
type Decision struct {
	Allowed bool   `json:"allowed"`
	Policy  string `json:"policy,omitempty"` // name of the deciding rule
	// Reasons explains a denial (or a pending requirement) in human readable form.
	Reasons []string `json:"reasons,omitempty"`
	// NeedsApproval is set when an allow rule matched but requires a JIT grant that is missing.
	NeedsApproval *ApprovalSpec `json:"needs_approval,omitempty"`
	// NeedsMFA is set when an allow rule matched but requires a stronger authentication (acr/amr).
	NeedsMFA bool `json:"needs_mfa,omitempty"`
	// RequireConfirm demands a per-connection browser confirmation (passkey) before the session starts.
	RequireConfirm       bool          `json:"require_confirm,omitempty"`
	RequireAuditDelivery bool          `json:"require_audit_delivery,omitempty"`
	DisallowBrowserLogin bool          `json:"disallow_browser_login,omitempty"`
	Permissions          Permissions   `json:"permissions"`
	Recording            RecordingSpec `json:"recording"`
	MaxSession           time.Duration `json:"max_session,omitempty"`
	IdleTimeout          time.Duration `json:"idle_timeout,omitempty"`
	GrantID              string        `json:"grant_id,omitempty"`
	Trace                []TraceStep   `json:"trace,omitempty"`
}

// TraceStep documents one evaluated rule for the simulator.
type TraceStep struct {
	Policy  string `json:"policy"`
	Effect  string `json:"effect"`
	Matched bool   `json:"matched"`
	// Failed lists the unmet conditions (empty if all held).
	Failed []string `json:"failed,omitempty"`
	Note   string   `json:"note,omitempty"`
}

// AccessQuery is the input to the policy engine.
type AccessQuery struct {
	Identity    *Identity
	Target      *Target
	Login       string
	Action      Action
	ForwardDest string // host:port for local_forward
	Time        time.Time
}

// Authorizer evaluates access. Implemented by internal/policy.
type Authorizer interface {
	Authorize(ctx context.Context, q AccessQuery) (*Decision, error)
	// Logins returns the logins the identity may use on a target (for portal / default login).
	Logins(ctx context.Context, id *Identity, t *Target) ([]string, error)
}

// SessionMeta describes a session for the recorder.
type SessionMeta struct {
	SessionID  string
	UserName   string
	TargetName string
	Login      string
	Spec       RecordingSpec
	StartedAt  time.Time
	Cols, Rows int
	Term       string
}

// Recorder creates recordings. Implemented by internal/recording.
type Recorder interface {
	Start(ctx context.Context, meta SessionMeta) (Recording, error)
}

// Recording receives the data of one session. Methods must be safe for concurrent use.
// Write errors are fatal for the session (fail-closed).
type Recording interface {
	ID() string
	// Output records terminal output (stdout/stderr of a PTY channel).
	Output(p []byte) error
	// Input records terminal input; implementations drop it unless Spec.CaptureInput.
	Input(p []byte) error
	Resize(cols, rows int) error
	// Event adds a Ferret event to the side track (channel opened, sftp op, forward, …).
	Event(kind string, data map[string]any) error
	// Close seals the recording.
	Close() error
}

// LiveSession is a running session that can be watched and terminated.
type LiveSession interface {
	Info() Session
	// Terminate ends the session; the reason is shown to the user and audited by the caller.
	Terminate(reason string) error
	// Subscribe streams live terminal output; cancel releases the subscription.
	Subscribe() (out <-chan []byte, cancel func())
}

// SessionRegistry tracks live sessions. Implemented by internal/sessions.
type SessionRegistry interface {
	Register(s LiveSession)
	Unregister(id string)
	Get(id string) (LiveSession, bool)
	List() []LiveSession
}

// Terminal is an interactive shell opened by the web terminal.
type Terminal interface {
	io.ReadWriteCloser
	Resize(cols, rows int) error
	SessionID() string
}

// LoginApproval is a pending browser confirmation for an SSH login or step-up.
type LoginApproval struct {
	ID        string    `json:"id"`
	Code      string    `json:"code"` // e.g. K7QM-2XRD
	URL       string    `json:"url"`
	ExpiresAt time.Time `json:"expires_at"`
}

// Purposes of a LoginApproval.
const (
	ApprovalLogin   = "login"   // establish who the SSH user is
	ApprovalConfirm = "confirm" // step-up for an already identified user (require_confirm)
)

type LoginApprovalRequest struct {
	Purpose       string
	UserID        string // required for confirm: only this user may approve
	SourceIP      string
	ClientVersion string
	TargetName    string
	Login         string
	KeyFP         string
	Via           string
}
