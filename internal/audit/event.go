// Package audit implements Ferret's tamper-evident audit log (hash chain, forward-secure sealing,
// signed checkpoints, external sinks, retention, verification and export).
//
// This file is the cross-package contract: every component emits events through Emitter.
package audit

import (
	"context"
	"errors"
	"sync"
	"time"
)

// Severities.
const (
	SevInfo     = "info"
	SevNotice   = "notice"
	SevWarning  = "warning"
	SevHigh     = "high"
	SevCritical = "critical"
)

// Outcomes.
const (
	OutcomeSuccess = "success"
	OutcomeFailure = "failure"
	OutcomeDenied  = "denied"
	OutcomePending = "pending"
)

// Event types (spec §9.2). Components must use these constants.
const (
	TAuthAttempt       = "auth.attempt"
	TAuthSuccess       = "auth.success"
	TAuthFailure       = "auth.failure"
	TAuthBreakGlass    = "auth.breakglass"
	TAuthLogout        = "auth.logout"
	TLoginApproval     = "auth.approval" // browser confirmation created/approved/denied/expired
	TCertIssued        = "cert.issued"
	TCertRevoked       = "cert.revoked"
	TSessionStarted    = "session.started"
	TSessionEnded      = "session.ended"
	TSessionTerminated = "session.terminated"
	TChannelOpened     = "channel.opened"
	TChannelDenied     = "channel.denied"
	TExec              = "exec"
	TSFTPOp            = "sftp.op"
	TForwardOpened     = "forward.opened"
	TForwardClosed     = "forward.closed"
	TPolicyDecision    = "policy.decision"
	TRecCheckpoint     = "recording.checkpoint"
	TRecSealed         = "recording.sealed"
	TRecViewed         = "recording.viewed"
	TSessionWatched    = "session.watched"
	TRequestCreated    = "request.created"
	TRequestDecided    = "request.decided"
	TGrantUsed         = "grant.used"
	TGrantExpired      = "grant.expired"
	TGrantRevoked      = "grant.revoked"
	TTicketCreated     = "ticket.created"
	TTicketUsed        = "ticket.used"
	TConfigChanged     = "config.changed"
	TUserChanged       = "user.changed"
	TRoleChanged       = "role.changed"
	TPolicyChanged     = "policy.changed"
	TTargetChanged     = "target.changed"
	THostKeyMismatch   = "hostkey.mismatch"
	THostKeyPinned     = "hostkey.pinned"
	TTokenChanged      = "token.changed"
	TDualControl       = "dualcontrol" // four-eyes change proposed/approved/rejected
	TAuditCheckpoint   = "audit.checkpoint"
	TAuditExported     = "audit.exported"
	TAuditVerify       = "audit.verify.result"
	TAuditSinkLag      = "audit.sink.lag"
	TAuditPruned       = "audit.retention.pruned"
	TSealRotated       = "seal.rotated"
	TKeyRotated        = "key.rotated"
	TSystemStarted     = "system.started"
	TSystemStopped     = "system.stopped"
)

// Actor kinds.
const (
	ActorUser      = "user"
	ActorSystem    = "system"
	ActorAnonymous = "anonymous" // e.g. failed login with unknown user
	ActorTicket    = "ticket"
	ActorToken     = "token"
)

type Actor struct {
	Kind string `json:"kind"`
	ID   string `json:"id,omitempty"`
	Name string `json:"name,omitempty"`
	IP   string `json:"ip,omitempty"`
	Auth string `json:"auth,omitempty"`
	ACR  string `json:"acr,omitempty"`
}

type Subject struct {
	Kind  string `json:"kind"` // target | user | policy | group | role | session | recording | setting | request | ticket | token | sink | key
	ID    string `json:"id,omitempty"`
	Name  string `json:"name,omitempty"`
	Login string `json:"login,omitempty"`
}

// Event is one audit record. Seq, ID, TS, Epoch, Prev, Hash and Seal are assigned by the writer;
// emitters fill the rest. The chain time TS always comes from the writer's clock (monotonic within
// the chain, so seal epochs can be checked against it); a non-zero TS supplied by the emitter is
// preserved as data.occurred_at.
type Event struct {
	Seq      int64          `json:"seq"`
	ID       string         `json:"id"`
	TS       time.Time      `json:"ts"`
	Type     string         `json:"type"`
	Severity string         `json:"severity"`
	Actor    Actor          `json:"actor"`
	Subject  *Subject       `json:"subject,omitempty"`
	Session  string         `json:"session,omitempty"`
	Outcome  string         `json:"outcome,omitempty"`
	Data     map[string]any `json:"data,omitempty"`
	Epoch    int64          `json:"epoch"`
	Prev     string         `json:"prev"`
	Hash     string         `json:"hash"`
	Seal     string         `json:"seal"`
}

// Emitter appends events to the audit log. Emit returns only after the event is durably stored in
// the local chain. A non-nil error means the event was NOT recorded and the caller must abort the
// action it was about to perform (fail-closed, spec D7).
type Emitter interface {
	Emit(ctx context.Context, e Event) (Event, error)
}

// DeliveryGate reports whether all mandatory external sinks are within their lag budget
// (policy condition require_audit_delivery).
type DeliveryGate interface {
	DeliveryHealthy() bool
}

// ErrClosed is returned by emitters after shutdown.
var ErrClosed = errors.New("audit: log closed")

// Memory is an in-memory Emitter for tests. It assigns Seq and TS but no hashes.
type Memory struct {
	mu     sync.Mutex
	Events []Event
	Fail   error // if set, Emit fails with this error
}

func (m *Memory) Emit(_ context.Context, e Event) (Event, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Fail != nil {
		return e, m.Fail
	}
	e.Seq = int64(len(m.Events) + 1)
	if e.TS.IsZero() {
		e.TS = time.Now().UTC()
	}
	m.Events = append(m.Events, e)
	return e, nil
}

// Types returns the emitted event types in order (test helper).
func (m *Memory) Types() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, len(m.Events))
	for i, e := range m.Events {
		out[i] = e.Type
	}
	return out
}
