// Package core holds the domain types shared by all Ferret packages. It must not import any other
// internal package so that every component can depend on it without cycles.
package core

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

// User statuses and sources.
const (
	UserActive   = "active"
	UserDisabled = "disabled"

	SourceLocal = "local"
	// SourceOIDCPrefix is followed by the provider id, e.g. "oidc:corp".
	SourceOIDCPrefix = "oidc:"
)

// Built-in roles.
const (
	RoleAdmin   = "admin"
	RoleAuditor = "auditor"
	RoleUser    = "user"
)

// ManagedBy values for objects that can be maintained declaratively.
const (
	ManagedByUI   = "ui"
	ManagedByFile = "file"
)

type User struct {
	ID           string     `json:"id"`
	Name         string     `json:"name"`
	Email        string     `json:"email,omitempty"`
	DisplayName  string     `json:"display_name,omitempty"`
	Status       string     `json:"status"`
	Source       string     `json:"source"`
	PasswordHash string     `json:"-"`
	CreatedAt    time.Time  `json:"created_at"`
	LastSSOAt    *time.Time `json:"last_sso_at,omitempty"`
	BreakGlass   bool       `json:"break_glass"`
}

func (u *User) Active() bool { return u != nil && u.Status == UserActive }

type Group struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Source string `json:"source"` // local | idp
	IdPRef string `json:"idp_ref,omitempty"`
}

type SSHKey struct {
	ID               string     `json:"id"`
	UserID           string     `json:"user_id"`
	Fingerprint      string     `json:"fingerprint"` // SHA256:…
	PublicKey        string     `json:"public_key"`  // authorized_keys format
	Comment          string     `json:"comment,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
	ExpiresAt        *time.Time `json:"expires_at,omitempty"`
	SSOFreshnessDays int        `json:"sso_freshness_days,omitempty"` // 0 = no requirement
	LastUsedAt       *time.Time `json:"last_used_at,omitempty"`
}

// Target authentication methods (Ferret → target).
const (
	TargetAuthCA       = "ferret-ca"
	TargetAuthKey      = "key"
	TargetAuthPassword = "password"
)

type Target struct {
	ID          string            `json:"id"`
	Name        string            `json:"name"`
	Address     string            `json:"address"`
	Port        int               `json:"port"`
	Tags        map[string]string `json:"tags"`
	Auth        string            `json:"auth"`
	SecretEnc   []byte            `json:"-"`                 // encrypted private key or password (secrets.Box)
	HostKeyPins []string          `json:"host_key_pins"`     // SHA256 fingerprints
	HostCA      string            `json:"host_ca,omitempty"` // authorized_keys-format CA key trusted for host certs
	Description string            `json:"description,omitempty"`
	Enabled     bool              `json:"enabled"`
	ManagedBy   string            `json:"managed_by"`
	CreatedAt   time.Time         `json:"created_at"`
	UpdatedAt   time.Time         `json:"updated_at"`
}

// HostPort returns address:port for dialing.
func (t *Target) HostPort() string {
	if strings.Contains(t.Address, ":") && !strings.HasPrefix(t.Address, "[") {
		return fmt.Sprintf("[%s]:%d", t.Address, t.Port)
	}
	return fmt.Sprintf("%s:%d", t.Address, t.Port)
}

// Policy effects.
const (
	EffectAllow = "allow"
	EffectDeny  = "deny"
)

type Subjects struct {
	Users  []string `json:"users,omitempty" yaml:"users,omitempty"`   // user names
	Groups []string `json:"groups,omitempty" yaml:"groups,omitempty"` // group names
	Roles  []string `json:"roles,omitempty" yaml:"roles,omitempty"`   // role names
}

func (s Subjects) Empty() bool { return len(s.Users) == 0 && len(s.Groups) == 0 && len(s.Roles) == 0 }

type TargetSelector struct {
	Names []string          `json:"names,omitempty" yaml:"names,omitempty"` // exact names, "*" = all
	Tags  map[string]string `json:"tags,omitempty" yaml:"tags,omitempty"`   // all must match; value "*" = key present
}

type Permissions struct {
	Shell         bool     `json:"shell" yaml:"shell"`
	Exec          bool     `json:"exec" yaml:"exec"`
	SFTP          bool     `json:"sftp" yaml:"sftp"`
	LocalForward  []string `json:"local_forward,omitempty" yaml:"local_forward,omitempty"` // host:port patterns, "*" allowed for host or port
	RemoteForward bool     `json:"remote_forward" yaml:"remote_forward"`
	AgentForward  bool     `json:"agent_forward" yaml:"agent_forward"`
}

type TimeWindows struct {
	TZ      string   `json:"tz" yaml:"tz"`
	Windows []string `json:"windows" yaml:"windows"` // "Mon-Fri 07:00-20:00", "Sat 10:00-12:00", "* 00:00-24:00"
}

type ApprovalSpec struct {
	Approvers   Subjects `json:"approvers" yaml:"approvers"`
	MaxDuration Duration `json:"max_duration" yaml:"max_duration"`
	Count       int      `json:"count,omitempty" yaml:"count,omitempty"` // required approvals, default 1
}

type Conditions struct {
	Time                 *TimeWindows  `json:"time,omitempty" yaml:"time,omitempty"`
	SourceCIDRs          []string      `json:"source_cidrs,omitempty" yaml:"source_cidrs,omitempty"`
	RequireACR           string        `json:"require_acr,omitempty" yaml:"require_acr,omitempty"` // "mfa" | "hwk" | literal acr value
	RequireConfirm       bool          `json:"require_confirm,omitempty" yaml:"require_confirm,omitempty"`
	RequireApproval      *ApprovalSpec `json:"require_approval,omitempty" yaml:"require_approval,omitempty"`
	RequireAuditDelivery bool          `json:"require_audit_delivery,omitempty" yaml:"require_audit_delivery,omitempty"`
	MaxSession           Duration      `json:"max_session,omitempty" yaml:"max_session,omitempty"`
	IdleTimeout          Duration      `json:"idle_timeout,omitempty" yaml:"idle_timeout,omitempty"`
	DisallowBrowserLogin bool          `json:"disallow_browser_login,omitempty" yaml:"disallow_browser_login,omitempty"`
}

// Recording modes.
const (
	RecordFull     = "full"
	RecordMetadata = "metadata"
)

type RecordingSpec struct {
	Mode              string   `json:"mode" yaml:"mode"`
	CaptureInput      bool     `json:"capture_input" yaml:"capture_input"`
	CaptureExecOutput ByteSize `json:"capture_exec_output" yaml:"capture_exec_output"`
}

type Policy struct {
	ID          string         `json:"id" yaml:"-"`
	Name        string         `json:"name" yaml:"name"`
	Description string         `json:"description,omitempty" yaml:"description,omitempty"`
	Priority    int            `json:"priority" yaml:"priority"`
	Effect      string         `json:"effect" yaml:"effect"`
	Subjects    Subjects       `json:"subjects" yaml:"subjects"`
	Targets     TargetSelector `json:"targets" yaml:"targets"`
	Logins      []string       `json:"logins" yaml:"logins"` // "$user" = Ferret user name, "*" = any
	Permissions Permissions    `json:"permissions" yaml:"permissions"`
	Conditions  Conditions     `json:"conditions" yaml:"conditions"`
	Recording   RecordingSpec  `json:"recording" yaml:"recording"`
	Enabled     bool           `json:"enabled" yaml:"enabled"`
	ManagedBy   string         `json:"managed_by" yaml:"-"`
	CreatedAt   time.Time      `json:"created_at" yaml:"-"`
	UpdatedAt   time.Time      `json:"updated_at" yaml:"-"`
}

// Authentication methods recorded on an Identity.
const (
	AuthPublicKey = "publickey"
	AuthCert      = "cert"
	AuthBrowser   = "browser"
	AuthTicket    = "ticket"
	AuthPassword  = "password"
	AuthOIDC      = "oidc"
	AuthPasskey   = "passkey"
	AuthAPIToken  = "api_token"
)

// Identity is an authenticated principal (web session, SSH connection, API token).
type Identity struct {
	UserID     string     `json:"user_id"`
	UserName   string     `json:"user_name"`
	Groups     []string   `json:"groups"` // group names
	Roles      []string   `json:"roles"`  // role names (incl. via groups)
	Method     string     `json:"method"`
	ACR        string     `json:"acr,omitempty"`
	AMR        []string   `json:"amr,omitempty"`
	SourceIP   netip.Addr `json:"source_ip"`
	AuthTime   time.Time  `json:"auth_time"`
	TicketID   string     `json:"ticket_id,omitempty"`
	CertSerial uint64     `json:"cert_serial,omitempty"`
	KeyFP      string     `json:"key_fp,omitempty"`
	TokenID    string     `json:"token_id,omitempty"`
	Scopes     []string   `json:"scopes,omitempty"` // API token scopes; empty = full (session)
}

func (i *Identity) HasRole(r string) bool {
	for _, x := range i.Roles {
		if x == r {
			return true
		}
	}
	return false
}

func (i *Identity) InGroup(g string) bool {
	for _, x := range i.Groups {
		if x == g {
			return true
		}
	}
	return false
}

// MFA reports whether the identity was established with a second factor (IdP amr/acr or local).
func (i *Identity) MFA() bool {
	for _, a := range i.AMR {
		switch a {
		case "mfa", "hwk", "otp", "swk", "fido", "webauthn":
			return true
		}
	}
	return i.ACR == "mfa" || i.ACR == "hwk"
}

// Actions evaluated by the policy engine.
type Action string

const (
	ActionConnect       Action = "connect" // establish a session to target/login (no channel yet)
	ActionShell         Action = "shell"
	ActionExec          Action = "exec"
	ActionSFTP          Action = "sftp"
	ActionLocalForward  Action = "local_forward"
	ActionRemoteForward Action = "remote_forward"
	ActionAgentForward  Action = "agent_forward"
	ActionX11           Action = "x11"
)

// Session channels.
const (
	ViaDirect = "direct"
	ViaJump   = "jump"
	ViaWeb    = "web"
)

type Session struct {
	ID            string     `json:"id"`
	UserID        string     `json:"user_id"`
	UserName      string     `json:"user_name"`
	TargetID      string     `json:"target_id"`
	TargetName    string     `json:"target_name"`
	Login         string     `json:"login"`
	ClientIP      string     `json:"client_ip"`
	ClientVersion string     `json:"client_version"`
	Via           string     `json:"via"`
	Policy        string     `json:"policy"`
	StartedAt     time.Time  `json:"started_at"`
	EndedAt       *time.Time `json:"ended_at,omitempty"`
	EndReason     string     `json:"end_reason,omitempty"`
	RecordingID   string     `json:"recording_id,omitempty"`
}

// Grant sources.
const (
	GrantFromRequest = "request"
	GrantFromTicket  = "ticket"
)

type Grant struct {
	ID         string     `json:"id"`
	UserID     string     `json:"user_id"`
	TargetID   string     `json:"target_id"`
	Login      string     `json:"login"`
	ValidFrom  time.Time  `json:"valid_from"`
	ValidUntil time.Time  `json:"valid_until"`
	Source     string     `json:"source"`
	RequestID  string     `json:"request_id,omitempty"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
}

func (g *Grant) ActiveAt(t time.Time) bool {
	return g.RevokedAt == nil && !t.Before(g.ValidFrom) && t.Before(g.ValidUntil)
}

// Access request statuses.
const (
	RequestPending  = "pending"
	RequestApproved = "approved"
	RequestDenied   = "denied"
	RequestExpired  = "expired"
	RequestRevoked  = "revoked"
	RequestCanceled = "canceled"
)

type AccessRequest struct {
	ID         string     `json:"id"`
	UserID     string     `json:"user_id"`
	UserName   string     `json:"user_name"`
	TargetID   string     `json:"target_id"`
	TargetName string     `json:"target_name"`
	Login      string     `json:"login"`
	Reason     string     `json:"reason"`
	Duration   Duration   `json:"duration"`
	Policy     string     `json:"policy"`
	Status     string     `json:"status"`
	Approvals  []Approval `json:"approvals"`
	Required   int        `json:"required"`
	CreatedAt  time.Time  `json:"created_at"`
	DecidedAt  *time.Time `json:"decided_at,omitempty"`
	GrantID    string     `json:"grant_id,omitempty"`
}

type Approval struct {
	UserID   string    `json:"user_id"`
	UserName string    `json:"user_name"`
	Decision string    `json:"decision"` // approved | denied
	Comment  string    `json:"comment,omitempty"`
	At       time.Time `json:"at"`
}

type Ticket struct {
	ID         string    `json:"id"`
	SecretHash string    `json:"-"` // sha256 hex of the secret
	TargetID   string    `json:"target_id"`
	Login      string    `json:"login"`
	Label      string    `json:"label"` // who it is for
	ValidUntil time.Time `json:"valid_until"`
	UsesLeft   int       `json:"uses_left"`
	CreatedBy  string    `json:"created_by"`
	CreatedAt  time.Time `json:"created_at"`
}

// Duration is a time.Duration that (un)marshals as a Go duration string ("4h", "30m").
type Duration time.Duration

func (d Duration) D() time.Duration { return time.Duration(d) }

func (d Duration) String() string {
	if d == 0 {
		return ""
	}
	return time.Duration(d).String()
}

func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(d.String()) }

func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		var n int64
		if err2 := json.Unmarshal(b, &n); err2 != nil {
			return err
		}
		*d = Duration(time.Duration(n) * time.Second)
		return nil
	}
	return d.parse(s)
}

func (d Duration) MarshalYAML() (any, error) { return d.String(), nil }

func (d *Duration) UnmarshalYAML(unmarshal func(any) error) error {
	var s string
	if err := unmarshal(&s); err != nil {
		return err
	}
	return d.parse(s)
}

func (d *Duration) parse(s string) error {
	if s == "" {
		*d = 0
		return nil
	}
	// support "d" suffix for days
	if strings.HasSuffix(s, "d") {
		var n int
		if _, err := fmt.Sscanf(s, "%dd", &n); err == nil {
			*d = Duration(time.Duration(n) * 24 * time.Hour)
			return nil
		}
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", s, err)
	}
	*d = Duration(v)
	return nil
}

// ByteSize is an int64 byte count that (un)marshals from "1MiB", "512KiB", "0" or a number.
type ByteSize int64

func (b ByteSize) MarshalJSON() ([]byte, error) { return json.Marshal(int64(b)) }

func (b *ByteSize) UnmarshalJSON(p []byte) error {
	var n int64
	if err := json.Unmarshal(p, &n); err == nil {
		*b = ByteSize(n)
		return nil
	}
	var s string
	if err := json.Unmarshal(p, &s); err != nil {
		return err
	}
	return b.parse(s)
}

func (b *ByteSize) UnmarshalYAML(unmarshal func(any) error) error {
	var s string
	if err := unmarshal(&s); err != nil {
		return err
	}
	return b.parse(s)
}

func (b *ByteSize) parse(s string) error {
	s = strings.TrimSpace(s)
	mult := int64(1)
	for _, u := range []struct {
		suf string
		m   int64
	}{{"GiB", 1 << 30}, {"MiB", 1 << 20}, {"KiB", 1 << 10}, {"B", 1}} {
		if strings.HasSuffix(s, u.suf) {
			s = strings.TrimSuffix(s, u.suf)
			mult = u.m
			break
		}
	}
	var n int64
	if _, err := fmt.Sscanf(s, "%d", &n); err != nil {
		return fmt.Errorf("invalid size %q", s)
	}
	*b = ByteSize(n * mult)
	return nil
}
