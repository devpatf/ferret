# Ferret contracts

Binding interfaces between components. **Change this file in the same commit as the code that needs the
change.** The spec (`docs/superpowers/specs/2026-11-28-ferret-v1-design.md`) describes the *why*; this file
the *exact shapes*.

## 1. Package ownership

| Package / path | Owner (work stream) | Notes |
|---|---|---|
| `internal/core`, `internal/store`, `internal/policy`, `internal/secrets`, `internal/config`, `internal/ids`, `internal/sessions`, `internal/buildinfo`, `internal/cli/root.go` | foundation | additive changes by others are OK (new store methods in **new files** `internal/store/<area>.go`) |
| `internal/audit/event.go` | foundation | the Event/Emitter contract; audit stream implements the rest of `internal/audit` |
| `internal/sshd`, `internal/intercept`, `internal/proxy`, `internal/connector`, `internal/ca` | **ssh** | |
| `internal/audit/*` (except event.go), `internal/recording`, `internal/cli/audit.go`, `docs/audit-format.md` | **audit** | |
| `internal/auth`, `internal/api`, `internal/notify`, `internal/jit`, `internal/webui`, `internal/cli/client*.go`, `internal/cli/admin.go`, `internal/cli/apply.go`, `docs/openapi.yaml` | **api** | |
| `web/` | **web** | React SPA |
| `internal/server`, `internal/cli/server.go`, `deploy/`, `test/e2e/` | integration | wires everything |

Rules for all streams:
- Never call `go` directly: `scripts/go build ./...`, `scripts/go test ./...` (machine-wide lock).
- Consumers define **narrow interfaces in their own package** for what they need from other streams
  (Go idiom). Use the exact method signatures from §4 so the integration layer can pass the real types.
- State DB migrations: `internal/store/migrations/state/NNNN_*.sql`, ranges: 0001–0099 foundation,
  0100–0199 api, 0200–0299 audit/recording, 0300–0399 ssh. The audit DB has its own migration set owned by
  the audit stream.
- Every security-relevant action emits an audit event via `audit.Emitter` **before** it takes effect where
  possible; if `Emit` fails, abort (fail-closed).
- JSON is `snake_case`; times RFC 3339 UTC; IDs are prefixed strings (`ids.New`).
- Neutral example data only (public repo): `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`,
  `10.42.42.0/24`, `ferret.example.com`, users alice/bob/carol, hosts db01/cobalt/hydra.
- Tests: table-driven unit tests; tests that need SQLite use a temp dir (`store.OpenState`).

## 2. Data directory

```
<data_dir>/ferret.db            state (store)
<data_dir>/audit.db             audit chain, checkpoints, outbox (audit)
<data_dir>/seal.key             forward-secure seal key (audit), mode 0600
<data_dir>/keys/                encrypted CA/signing keys are stored in settings, not here
<data_dir>/host_ed25519_key     Ferret's own SSH host key (ssh), mode 0600, unencrypted like sshd's
<data_dir>/recordings/YYYY/MM/<recording-id>/   (recording)
```

CA private keys and the audit signing key are stored encrypted (`secrets.Box`) in `settings`
(`ca.user`, `ca.host`, `ca.target`, `audit.signing_key`), purpose strings `ca:user`, `ca:host`,
`ca:target`, `audit:signing`.

## 3. Audit events

Contract: `internal/audit/event.go`. Who emits what:

| Stream | Events |
|---|---|
| ssh | `auth.attempt`, `auth.success`, `auth.failure` (SSH), `cert.issued` (target certs: data.kind=target), `session.started/ended/terminated`, `channel.opened/denied`, `exec`, `sftp.op`, `forward.opened/closed`, `policy.decision` (denials), `hostkey.mismatch`, `grant.used`, `ticket.used` |
| audit | `audit.checkpoint`, `audit.verify.result`, `audit.sink.lag`, `audit.retention.pruned`, `audit.exported`, `seal.rotated`, `key.rotated` (signing key), `recording.checkpoint`, `recording.sealed`, `system.started/stopped` (via integration) |
| api | web `auth.*`, `auth.breakglass`, `auth.logout`, `auth.approval`, `cert.issued` (user certs), `cert.revoked`, `recording.viewed`, `session.watched`, `session.terminated` (by admin), `request.*`, `grant.revoked/expired`, `ticket.created`, `config.changed`, `user.changed`, `role.changed`, `policy.changed`, `target.changed`, `hostkey.pinned`, `token.changed`, `dualcontrol` |

`data` must never contain secrets. For config diffs use `{"before": …, "after": …}` with secret fields
replaced by `"<redacted:sha256:<first 12 hex>>"`.

## 4. Go APIs between streams

### 4.1 audit (implemented by **audit**, consumed by api/ssh/integration)

```go
package audit

type Options struct {
    Path        string          // audit.db
    SealKeyPath string          // seal.key
    Box         *secrets.Box    // to encrypt the signing key in settings
    Settings    SettingsStore   // Get/SetSetting from *store.Store
    Alerter     Alerter         // may be nil
    Logger      *slog.Logger
    Now         func() time.Time
}
type SettingsStore interface {
    GetSetting(ctx context.Context, key string, v any) error // store.ErrNotFound if unset
    SetSetting(ctx context.Context, key string, v any) error
}
type Alerter interface { Alert(ctx context.Context, severity, title, body string) }

func Open(ctx context.Context, o Options) (*Log, error)    // creates audit.db/seal.key on first start
func (l *Log) Emit(ctx context.Context, e Event) (Event, error)
func (l *Log) Run(ctx context.Context) error               // background: checkpoints, sinks, verify, retention
func (l *Log) Close() error
func (l *Log) DeliveryHealthy() bool                        // DeliveryGate
func (l *Log) Status(ctx context.Context) (*IntegrityStatus, error)
func (l *Log) Verify(ctx context.Context, full bool) (*VerifyResult, error)
func (l *Log) Query(ctx context.Context, f Filter) (events []Event, nextCursor string, err error)
func (l *Log) Get(ctx context.Context, seq int64) (*Event, error)
func (l *Log) Checkpoints(ctx context.Context, cursor string, limit int) ([]Checkpoint, string, error)
func (l *Log) Export(ctx context.Context, o ExportOptions, w io.Writer) error   // tar bundle
func (l *Log) Subscribe() (<-chan Event, func())          // new events (for SSE)
func (l *Log) SealSetup() (verificationKey string, firstTime bool) // K_0 shown once at init
func (l *Log) Sinks(ctx context.Context) ([]SinkStatus, error)
func (l *Log) ConfigureSinks(ctx context.Context, cfg []SinkConfig) error       // validated, emits config.changed by caller

type Filter struct {
    Types []string; Actor, Target, Session, Severity, Outcome, Q string
    From, To time.Time; Cursor string; Limit int
}
type IntegrityStatus struct {
    Head          ChainPos     `json:"head"`
    LastCheckpoint *Checkpoint `json:"last_checkpoint"`
    SealEpoch     int64        `json:"seal_epoch"`
    NextEpochAt   time.Time    `json:"next_epoch_at"`
    SealFingerprint string     `json:"seal_fingerprint"`      // fingerprint of K_0 (not K_0)
    SigningKey    string       `json:"signing_key"`           // ed25519 public key (base64)
    LastVerify    *VerifyResult `json:"last_verify"`
    Sinks         []SinkStatus `json:"sinks"`
    DeliveryHealthy bool       `json:"delivery_healthy"`
    Broken        bool         `json:"broken"`                // a verification found a break
    EventsTotal   int64        `json:"events_total"`
    OldestSeq     int64        `json:"oldest_seq"`
}
type ChainPos struct { Seq int64 `json:"seq"`; Hash string `json:"hash"`; TS time.Time `json:"ts"` }
type Checkpoint struct {
    Seq int64 `json:"seq"`; Hash string `json:"hash"`; TS time.Time `json:"ts"`; Epoch int64 `json:"epoch"`
    KeyID string `json:"key_id"`; Signature string `json:"signature"`
    TSA *TSAInfo `json:"tsa,omitempty"`; Delivered map[string]bool `json:"delivered"`
}
type TSAInfo struct { URL string `json:"url"`; Time time.Time `json:"time"`; Token string `json:"token"` } // token base64 DER
type VerifyResult struct {
    OK bool `json:"ok"`; Full bool `json:"full"`; From int64 `json:"from"`; To int64 `json:"to"` // seq range
    Checked int64 `json:"checked"`; At time.Time `json:"at"`; Took time.Duration `json:"took_ns"`
    Error string `json:"error,omitempty"`; BrokenAt int64 `json:"broken_at,omitempty"`
}
type SinkConfig struct {
    ID string `json:"id"`; Kind string `json:"kind"` // syslog | webhook | file | s3
    Name string `json:"name"`; Required bool `json:"required"` // counts for require_audit_delivery
    Enabled bool `json:"enabled"`
    Options map[string]any `json:"options"` // kind specific; secrets via "<field>_enc" handled by audit
}
type SinkStatus struct {
    ID, Kind, Name string; Required, Enabled, Healthy bool
    LagEvents int64 `json:"lag_events"`; LagSeconds float64 `json:"lag_seconds"`
    LastDelivery *time.Time `json:"last_delivery"`; LastError string `json:"last_error,omitempty"`
    Detail map[string]any `json:"detail,omitempty"` // e.g. s3 bucket, object lock mode/retention
}
type ExportOptions struct { From, To time.Time; IncludeRecordings bool; RecordingsDir string }
```
(JSON tags in the real code are proper per-field tags; the shapes above are normative.)

Additional (additive) audit API used by the CLI, integration and api:

```go
func (l *Log) Checkpoint(ctx context.Context) (*Checkpoint, error)        // force a checkpoint now (nil: nothing new)
func (l *Log) CoveringCheckpoint(ctx context.Context, seq int64) (*Checkpoint, error) // for GET /audit/events/{seq}
func (l *Log) RotateSigningKey(ctx context.Context) error                 // key.rotated, new key endorsed by the old one (gated by caller)
func (l *Log) SigningPublicKey() (pub, keyID string)
func (l *Log) Prune(ctx context.Context) (*PruneResult, error)            // retention (also run hourly by Run)
func (l *Log) RecordingAnchors(ctx context.Context, recordingID string) ([]Event, error) // recording.AnchorSource; ErrChainBroken while broken
func ContextWithActor(ctx context.Context, a Actor) context.Context       // actor for audit.exported / key.rotated
func ExportDB(ctx context.Context, dbPath string, o ExportOptions, w io.Writer) error   // offline, read-only
func VerifyDB(ctx context.Context, path string, o VerifyOptions) (*Report, error)       // offline
func VerifyBundleDir(ctx context.Context, dir string, o VerifyOptions) (*Report, *BundleManifest, error)
func ExtractBundle(r io.Reader, dir string) error
func FetchS3(ctx context.Context, loc S3Location, o FetchOptions) (*ExternalCopy, error) // --against: all versions, oldest used
func (c *ExternalCopy) Apply(o *VerifyOptions)                    // checkpoints, events, findings of the copy
func SeqRange(ctx context.Context, path string) (first, last int64, err error)
func ReadBundleManifest(dir string) (*BundleManifest, error)
```

Event semantics: the writer always assigns `ts` (its own clock, monotonic within the chain); a non-zero
`TS` passed to `Emit` is kept as `data.occurred_at`. Formats: `docs/audit-format.md`.

### 4.2 recording (implemented by **audit**, consumed by ssh/api)

```go
package recording
type Options struct {
    Dir     string
    Audit   audit.Emitter
    Anchors AnchorSource // optional; defaults to Audit if it implements AnchorSource (*audit.Log does)
    Logger  *slog.Logger
    Now     func() time.Time
}
type AnchorSource interface { // implemented by *audit.Log
    RecordingAnchors(ctx context.Context, recordingID string) ([]audit.Event, error) // recording.checkpoint/.sealed, oldest first
}
func New(o Options) (*Store, error)
func (s *Store) Start(ctx context.Context, meta core.SessionMeta) (core.Recording, error) // core.Recorder
func (s *Store) Open(ctx context.Context, id string) (io.ReadCloser, error)       // asciicast v2 (decompressed, concatenated chunks)
func (s *Store) Events(ctx context.Context, id string) (io.ReadCloser, error)     // events.jsonl
func (s *Store) Info(ctx context.Context, id string) (*Info, error)
func (s *Store) Verify(ctx context.Context, id string) (*VerifyResult, error)
func (s *Store) Search(ctx context.Context, q string, limit int) ([]SearchHit, error)
func (s *Store) Prune(ctx context.Context, olderThan time.Time) (int, error)
func (s *Store) Close() error                                                    // closes index.db
func VerifyDir(dir string) (*VerifyResult, *Manifest, error)                       // offline, chunk chains only (Status "unanchored")
func VerifyAnchored(dir string, anchors []Anchor) (*VerifyResult, *Manifest, error) // offline, chunks + audit anchors
func VerifyManifest(m *Manifest, anchors []Anchor) *VerifyResult                   // manifest only + audit anchors
func AnchorFromEvent(e audit.Event) (Anchor, bool)
func AnchorFromSeal(id string, s audit.RecSeal) Anchor
type Info struct { ID, SessionID string; Started time.Time; Ended *time.Time; Bytes int64; Chunks int; Duration float64; Head string; Sealed bool }
type VerifyResult struct {
    OK     bool   // only for Status "sealed"
    Status string // sealed | partial (only up to the last recording.checkpoint, e.g. running) | unverified (no anchor) | failed
    Chunks int; Head string
    SealedSeq int64 // seq of the matching recording.sealed event in the audit chain (never from the manifest)
    AnchorSeq int64 // seq of the event the recording was compared with
    Error string
}
type SearchHit struct { RecordingID, SessionID string; Offset float64; Snippet string }
```
Recording events (`recording.checkpoint` every 5 min, `recording.sealed` on Close) are emitted by the
recording package through `audit.Emitter`. `Store.Verify` looks them up again through `AnchorSource` and
compares head, events head, chunk counts and sizes; the manifest is not authenticated and never decides
the result. `*audit.Log` additionally provides `RecordingAnchors` (returns `audit.ErrChainBroken` while the
last audit verification failed). A failed write makes `Output`/`Event` return an error → the ssh
layer terminates the session.

### 4.3 ca (implemented by **ssh**, consumed by api)

```go
package ca
func Open(ctx context.Context, settings SettingsStore, box *secrets.Box, certs CertStore) (*Authority, error)
func (a *Authority) UserCAPublicKey() ssh.PublicKey
func (a *Authority) HostCAPublicKey() ssh.PublicKey
func (a *Authority) TargetCAPublicKey() ssh.PublicKey    // what targets put into TrustedUserCAKeys
func (a *Authority) IssueUserCert(ctx context.Context, id *core.Identity, pub ssh.PublicKey, ttl time.Duration) (*ssh.Certificate, error)
func (a *Authority) IssueTargetCert(pub ssh.PublicKey, login, sessionID string, perms core.Permissions, sourceAddrs []string, ttl time.Duration) (*ssh.Certificate, error)
func (a *Authority) IssueHostCert(pub ssh.PublicKey, principals []string, ttl time.Duration) (*ssh.Certificate, error)
func (a *Authority) Revoked(serial uint64) bool
func (a *Authority) RevokeUser(ctx context.Context, userID string) ([]uint64, error)
func (a *Authority) Rotate(ctx context.Context, which string) error            // "user" | "host" | "target"
func KnownHostsLine(hostCA ssh.PublicKey, jumpSuffix string) string            // "@cert-authority *.ferret ssh-ed25519 …"
```

### 4.4 sshd (implemented by **ssh**, consumed by api/integration)

```go
package sshd
type Options struct {
    Config     *config.Config
    Store      *store.Store
    Authz      *policy.Engine          // incl. AuthorizeTicket
    Audit      audit.Emitter
    Delivery   audit.DeliveryGate
    Recorder   core.Recorder
    Registry   core.SessionRegistry
    CA         *ca.Authority
    Approvals  Approvals               // browser confirmation, see 4.5
    Box        *secrets.Box
    Logger     *slog.Logger
    // optional
    Limits     Limits                  // brute-force protection; zero fields = defaults
    Now        func() time.Time
    DialTarget func(ctx context.Context, network, addr string) (net.Conn, error) // default net.Dialer
}
func New(o Options) (*Server, error)   // loads/creates <data_dir>/host_ed25519_key, issues the host cert
func (s *Server) Serve(ctx context.Context, ln net.Listener) error
func (s *Server) OpenTerminal(ctx context.Context, id *core.Identity, target, login string, cols, rows int) (core.Terminal, error)
func (s *Server) TestTarget(ctx context.Context, t *core.Target) (*TargetTest, error)         // host key only, never authenticates
func (s *Server) TestTargetLogin(ctx context.Context, t *core.Target, login string) (*TargetTest, error) // + auth as login, only if the host key is already trusted
func (s *Server) HostPublicKey() ssh.PublicKey
type Limits struct {
    IPFailures, UserFailures int; Window, Lockout time.Duration  // defaults 30, 10, 10m, 5m (doubling up to 1h)
    ApprovalsPerIP, ApprovalsTotal int                           // browser logins started per window: 10 per source, 300 in total
    MaxPendingApprovalsPerIP, MaxPendingApprovals int            // concurrently pending browser logins: 3 per source, 64 in total
    MaxUnauthPerIP, MaxUnauth int                                // defaults 16, 512
    HandshakeTimeout time.Duration                               // default 30s (extended only while holding a pending-approval slot)
}
// All per-source limits count IPv6 sources by their /64. Refusals by a limit are audited as
// auth.failure (outcome denied): the first per source and reason, then at most once a minute with
// data.suppressed = refusals since the last event.
type TargetTest struct {
    Reachable bool `json:"reachable"`; Error string `json:"error,omitempty"`
    HostKeyType string `json:"host_key_type"`; Fingerprint string `json:"fingerprint"`; Randomart string `json:"randomart"`
    Pinned bool `json:"pinned"`; Mismatch bool `json:"mismatch"`; AuthOK *bool `json:"auth_ok,omitempty"`; Banner string `json:"banner,omitempty"`
}
```

Behaviour the other streams can rely on:
- SSH user name grammar `[<login>@]<target>`; a name without `@` that is not a target (e.g. the local
  user name sent by `ProxyJump`) selects the target picker / pure jump mode.
- User certificates (`ca.IssueUserCert`): principals = `[user id]`, KeyId = `<user id>:<serial>`, the
  identity's acr/amr are carried in the extensions `acr@ferret` / `amr@ferret`.
- `Session.Terminate` (registry) shows the reason in the user's terminal; the caller audits
  `session.terminated`, the ssh layer then writes `session.ended` with `data.terminated=true`.
  Internal terminations (idle, max duration, recording/audit failure) are audited by the ssh layer
  as `session.terminated` with `data.by="system"`.
- `cert.issued` for target certificates carries `data.kind="target"`, `serial` (decimal string),
  `principals`, `valid_before`, `extensions`, `source_address`.
- `sftp.op` data: `op` (open|read|write|remove|rename|mkdir|rmdir|setstat|symlink|hardlink|copy|upload|download),
  `path`, `target`, `bytes_read`, `bytes_written`, `sha256` (sequential whole-file transfers), `copied`
  (write target of a server-side `copy-data`, no hash), `outcome`; legacy scp events have `protocol="scp"`.
  Ferret forwards only SFTP v3 requests and the extended requests it parses (`posix-rename@openssh.com`,
  `hardlink@openssh.com`, `lsetstat@openssh.com`, `copy-data`, `fsync@openssh.com`, `statvfs@openssh.com`,
  `fstatvfs@openssh.com`, `limits@openssh.com`, `expand-path@openssh.com`, `home-directory`,
  `users-groups-by-id@openssh.com`) and filters the server's VERSION advertisement accordingly. Any other
  extended request or unknown packet type is answered by Ferret with `SSH_FX_OP_UNSUPPORTED` and audited
  as `op="extended"` (`name`) / `op="unsupported"` (`type`) with outcome `denied` (the first 32 per channel,
  then one summary with `suppressed`). A request id reused while still pending, more than 8192
  outstanding requests or 4096 open files is a protocol violation: `op="protocol_violation"` (`reason`),
  then the session is terminated (`session.terminated`, `by="system"`).
- Store additions (ssh): `(*store.Store).FindTicketByHash(ctx, secretHash)` in `internal/store/ssh_tickets.go`.

### 4.5 auth → ssh: browser confirmation (implemented by **api** in `internal/auth`)

```go
type Approvals interface {
    Begin(ctx context.Context, req core.LoginApprovalRequest) (*core.LoginApproval, error)
    // Wait blocks until approved (returns the approving identity), denied/expired (error) or ctx done.
    Wait(ctx context.Context, id string) (*core.Identity, error)
    Cancel(id string)
}
```
For `Purpose == confirm`, only `req.UserID` may approve, and the approval requires a fresh passkey assertion
or an SSO login not older than 2 minutes. For `Purpose == login` the approval requires a passkey
assertion, or a session authenticated at most 5 minutes ago either locally with a second factor
(password+TOTP login or re-auth, passkey) or by SSO. An SSO authentication only counts as fresh if the
IdP asserted `auth_time` (SPA: `/auth/oidc/{p}/start?reauth=1&return_to=/a/<CODE>`). If the browser's
address differs from the SSH source address, the user has to confirm the SSH source address
explicitly (`acknowledge_source_ip`, §5); `security.require_same_ip` rejects such approvals outright.
URL format: `<public_url>/a/<CODE>`.

### 4.6 jit (implemented by **api**), consumed by ssh for messages only

The ssh layer, on `Decision.NeedsApproval`, tells the user:
`Access to <login>@<target> requires approval. Request it with: ferret request <target> --login <login> --for 2h --reason "…"`
and the portal URL `<public_url>/targets`.

## 5. HTTP API (`/api/v1`, implemented by **api**, consumed by **web** and the CLI)

Authentication: cookie `ferret_session` (HttpOnly, Secure unless `dev`, SameSite=Strict, Path=/) or
`Authorization: Bearer fer_<secret>`. State-changing requests with cookies need header `X-CSRF-Token`
(value from `GET /api/v1/me`). Errors: `{"error":{"code":"forbidden","message":"…"}}` with codes
`bad_request, unauthorized, forbidden, not_found, conflict, reauth_required, mfa_required, rate_limited,
pending_dual_control, internal`. Lists: `{"items":[…],"next_cursor":"…"}` with `?cursor=&limit=`.

Roles: **admin** = configuration; **auditor** = audit, integrity, recordings, sessions (read), export;
**user** = portal/profile; approvers are determined by policy `require_approval.approvers`. **admin and
auditor are mutually exclusive** on one user (directly or via groups): requests that would combine them
answer `400 bad_request`; an account that holds both anyway (e.g. via IdP groups) gets neither, and an IdP
`role_map` result with both grants neither (high-severity `role.changed`, admins/auditors notified). Admins see
recordings only if setting `security.admins_view_recordings` is true. Endpoints marked **R** require a
re-auth within 10 minutes (`reauth_required` otherwise).

### Auth & profile
| Method | Path | Body → Response |
|---|---|---|
| GET | `/api/v1/system` | → `{version, ssh_host, jump_suffix, public_url, providers:[{id,name}], local_login: bool, passkey_login: bool, setup_required: bool}` (public) |
| POST | `/api/v1/auth/login` | `{username,password}` → `Me` or `{mfa_required:true, mfa_token, methods:["totp","webauthn"], webauthn?: {public_key, flow_id}}` (`webauthn` = request options for the user's security keys, present when `methods` contains `webauthn`) |
| POST | `/api/v1/auth/mfa` | `{mfa_token, totp?: "123456", webauthn?: <assertion JSON>}` → `Me` |
| POST | `/api/v1/auth/webauthn/begin` | session; `{}` → `{public_key, flow_id}` (request options for the logged-in user, used for re-auth and approvals) |
| POST | `/api/v1/auth/passkey/begin` | `{}` → WebAuthn request options (`{public_key:…, flow_id}`) |
| POST | `/api/v1/auth/passkey/finish` | `{flow_id, credential}` → `Me`. **Local accounts only**: passkeys of SSO accounts are rejected here (`401`) and only usable inside an SSO session (approvals, step-up) |
| GET | `/auth/oidc/{provider}/start?return_to=&reauth=1` | → 302 to IdP |
| GET | `/auth/oidc/{provider}/callback` | → 302 to `return_to` (same-origin path only) |
| POST | `/auth/oidc/{provider}/backchannel-logout` | logout_token (form) |
| POST | `/api/v1/auth/logout` | → 204 |
| POST | `/api/v1/auth/reauth` | `{password?, totp?, webauthn?}` → `Me` (local) ; SSO users use `/auth/oidc/{p}/start?reauth=1` (the IdP must return a fresh `auth_time`, otherwise the callback redirects to `/login?error=reauth_not_fresh`) |
| GET | `/api/v1/me` | → `Me = {user:User, groups:[], roles:[], method, auth_time, csrf_token, mfa:{totp:bool, passkeys:int}, approver: bool, mfa_enrollment_required: bool}` |
| GET/POST/DELETE | `/api/v1/me/keys[/{id}]` | POST `{public_key, comment, expires_at?, sso_freshness_days?}` → SSHKey |
| GET | `/api/v1/me/mfa` | → `[{id, kind, name, created_at, last_used_at}]` |
| POST | `/api/v1/me/mfa/totp/begin` **R** → `{secret, otpauth_url, enroll_id}`; `/totp/finish` **R** `{enroll_id, code}` | **R** does not apply to MFA-enrollment sessions |
| POST | `/api/v1/me/mfa/webauthn/begin` **R** → options+`flow_id`; `/webauthn/finish` **R** `{flow_id, name, credential}` | **R** does not apply to MFA-enrollment sessions |
| DELETE | `/api/v1/me/mfa/{id}` **R** | |
| GET/POST/DELETE | `/api/v1/me/tokens[/{id}]` **R**(POST) | POST `{name, scopes[], expires_in}` → `{token:{…}, secret:"fer_…"}` (secret once). Scopes: `read, targets:write, policies:write, users:write, audit:read, audit:export, requests:decide, metrics` (`cli` is rejected with `400`: it is only issued by `ferret login`, 8 h); a token never exceeds its user's roles and never satisfies **R** |
| GET | `/api/v1/me/ssh-config` | → `text/plain` ssh_config snippet + known_hosts line |

`<assertion JSON>` everywhere is `{flow_id, credential}` where `credential` is the
`PublicKeyCredential` JSON (`id, rawId, type, response:{authenticatorData, clientDataJSON, signature, userHandle}`,
base64url) and `flow_id` comes from the matching `…/begin` call.

**MFA enrollment:** a local admin or auditor without a second factor gets a restricted session after the password
step (`Me.mfa_enrollment_required = true`). That session may only call `GET /api/v1/me`, `/api/v1/me/mfa/*`
(begin/finish) and `POST /api/v1/auth/logout`; everything else returns `403 mfa_required`. Finishing an
enrollment upgrades the session (new cookie, new CSRF token, returned as `Me`).

### First-run setup (only while no user exists, `system.setup_required`)
| Method | Path | Body → Response |
|---|---|---|
| POST | `/api/v1/setup/begin` | `{token, username}` → `{setup_id, totp:{secret, otpauth_url}, webauthn:{public_key, flow_id}}` |
| POST | `/api/v1/setup/finish` | `{token, setup_id, password, totp?: "123456", webauthn?: <assertion of a *registration*: {flow_id, credential}>}` → `Me` (creates the first admin, logs in) |

The setup token is printed in the server log as `<public_url>/setup?token=…` (web route `/setup`).
While `setup_required` is true, SSO logins are rejected (`/auth/oidc/{p}/start` and the callback redirect
to `/login?error=…`) so that no SSO user can be provisioned before the first local administrator exists.

### Portal
| GET | `/api/v1/my/targets` | → list of `{target:{id,name,description,tags}, logins:[], access:"allowed"\|"approval"\|"mfa", policy, ssh_command, jump_command, grant_until?}` |
| GET/POST | `/api/v1/my/requests` | POST `{target, login, duration:"2h", reason}` → AccessRequest |
| POST | `/api/v1/my/requests/{id}/cancel` | |
| GET | `/api/v1/approvals/{code}` | → `{id, purpose, code, status, source_ip, client_version, target, login, key_fp, via, expires_at, user?:{name}, same_ip}` (logged-in user only; for confirm only the bound user, others get 404; `status`: pending\|approved\|denied\|expired\|canceled; code is case-insensitive, dash optional) |
| POST | `/api/v1/approvals/{code}/approve` | `{webauthn?: <assertion JSON>, acknowledge_source_ip?: "203.0.113.9"}` → 204 / `403 reauth_required` (confirm: needs the assertion — from `/api/v1/auth/webauthn/begin` — or an SSO login ≤ 2 min old; login: the assertion, or a password+second-factor/passkey authentication or an SSO login with IdP `auth_time` ≤ 5 min old, see §4.5) / `400 bad_request` when `same_ip` is false and `acknowledge_source_ip` is missing or differs from the approval's `source_ip` (login only; the SPA shows the SSH source address and lets the user type or confirm it) |
| POST | `/api/v1/approvals/{code}/deny` | → 204 (alerts admins: "this wasn't me") |

### Requests & tickets
| GET | `/api/v1/requests?status=` | approver/admin → AccessRequest[] (only those the caller may decide, admins all) |
| POST | `/api/v1/requests/{id}/decide` | `{decision:"approved"\|"denied", comment}` (no self-approval) |
| GET | `/api/v1/grants?history=1&user_id=` ; POST `/api/v1/grants/{id}/revoke` `{reason}` | own grants; admins/auditors all or `user_id`; `history=1` includes revoked/expired. Revoke: admins, the grant's user, approvers of its request |
| GET/POST/DELETE | `/api/v1/tickets[/{id}]` admin | POST `{target, login, label, valid_for:"24h", uses:1}` → `{ticket, secret}` (once) |

### Sessions & recordings
| GET | `/api/v1/sessions?active=&user=&target=&cursor=&limit=` | auditor/admin (users: own) → Session[] with `live: bool` |
| GET | `/api/v1/sessions/{id}` | → `{session, recording?: recording.Info, live: bool, can_view_recording: bool}` (`recording` and watching only if `can_view_recording`) |
| POST | `/api/v1/sessions/{id}/terminate` | admin `{reason}` (required) |
| GET (WS) | `/api/v1/sessions/{id}/live` | auditor/admin; binary frames = terminal output; emits `session.watched` |
| GET | `/api/v1/sessions/{id}/recording` | → `application/x-asciicast` (emits `recording.viewed`) |
| GET | `/api/v1/sessions/{id}/recording/events` | → `application/x-ndjson` |
| GET | `/api/v1/sessions/{id}/recording/verify` | → recording.VerifyResult |
| GET | `/api/v1/recordings/search?q=` | → SearchHit[] |
| GET (WS) | `/api/v1/terminal?target=&login=&cols=&rows=` | user; binary = data both ways; text JSON client→server `{"type":"resize","cols":…,"rows":…}`; server→client `{"type":"session","id":…}`, `{"type":"exit","reason":…}` |

### Audit & integrity (auditor; admins read-only for integrity status)
| GET | `/api/v1/audit/events?type=&actor=&target=&session=&severity=&outcome=&from=&to=&q=&cursor=&limit=` | → Event[] |
| GET | `/api/v1/audit/events/{seq}` | → `{event: Event, checkpoint?: Checkpoint}` (first checkpoint with `seq >=` the event) |
| POST | `/api/v1/audit/export` **R** | `{from, to, include_recordings}` → `application/x-tar` |
| GET | `/api/v1/integrity` | → IntegrityStatus |
| POST | `/api/v1/integrity/verify` | `{full}` → VerifyResult |
| GET | `/api/v1/integrity/checkpoints?cursor=` | → Checkpoint[] |

### Configuration (admin)
| CRUD | `/api/v1/targets[/{id}]` | Target JSON (+ `secret` write-only field for key/password auth, `secret_set: bool` in responses) |
| POST | `/api/v1/targets/{id}/test` | → sshd.TargetTest |
| POST | `/api/v1/targets/{id}/pin` | `{fingerprint}` (must equal the last test result) |
| CRUD | `/api/v1/users[/{id}]`, PUT `/api/v1/users/{id}/roles` `{roles:[]}`, POST `/api/v1/users/{id}/disable` \| `/enable` | User + `roles, groups`; POST/PATCH `{name, email, display_name, password?, break_glass?}`; DELETE **R**; disable revokes certs, kills SSH and web sessions, deletes API tokens; a password change ends the user's web sessions (except the caller's own) and API tokens; **privileged changes** (below) |
| CRUD | `/api/v1/groups[/{id}]`, PUT `/members` `{user_ids}`, PUT `/roles` `{roles}` | Group = `{id, name, source, idp_ref, members:[user ids], roles:[], managed_by}`; IdP groups are read-only (409); **privileged changes** (below) |
| GET | `/api/v1/identity-providers`, `/api/v1/identity-providers/{id}/preview?user=` | read-only (from config); preview mapping additionally has `email_verified` |
| CRUD | `/api/v1/policies[/{id}]` | core.Policy; validated by `policy.Validate` |
| POST | `/api/v1/policies/simulate` | `{user, target, login, action, forward_dest?, source_ip?, at?}` → core.Decision (with trace) |
| GET/PATCH | `/api/v1/settings` | GET → `{key: value, …}` for every key of §6 (secrets as `"secret_set": true`); PATCH `{key: value, …}` (+ optional `"_reason"`) → 200 settings, or `202 {proposal, proposals:[…]}` when gated keys need dual control (other keys are applied). Re-auth is per key (§6), not per endpoint: if any changed key needs it the whole request answers `403 reauth_required` and nothing is applied |
| GET | `/api/v1/dual-control?status=` ; POST `/api/v1/dual-control/{id}/approve` **R** \| `/reject` `{comment}` | admin/auditor, not the proposer (approve: see "different person" below, `403 forbidden` otherwise). Proposal: `{id, key, change:{before, after, subject?, staff_changes?}, reason, proposer_id, proposer_name, status, created_at, expires_at, decided_by?, decided_by_name?, decided_at?, comment?}` |
| GET | `/api/v1/ca/target.pub`, `/api/v1/ca/host.pub` | public, `text/plain` authorized_keys line (for provisioning targets) |
| GET | `/api/v1/ca` | → `{user_ca, host_ca, target_ca, known_hosts_line}` ; POST `/api/v1/ca/rotate` **R** `{which}` |
| GET/PUT | `/api/v1/audit/sinks` **R**(PUT) | SinkConfig[] (gated) |

**Privileged changes** (separation of duties, spec §9.7): granting or revoking `admin`/`auditor` – via
PUT `/users/{id}/roles`, PUT `/groups/{id}/roles` (any staff role on a group, even without members) or
PUT `/groups/{id}/members` (members gaining/losing a staff role through the group) – and resetting the
password of another admin/auditor via PATCH `/users/{id}` `{password}`; deleting a staff account (DELETE
`/users/{id}`) or a group carrying a staff role (DELETE `/groups/{id}`). Disabling a staff account stays
immediate (protective) but is always high-severity and notified:
- with `security.dual_control` on they are not applied but answer `202 {proposal, proposals:[proposal]}`
  (PATCH `/users/{id}` additionally returns `user`; its other fields are applied). Proposal keys:
  `user.roles:<user id>`, `group.roles:<group id>`, `group.members:<group id>`, `user.password:<user id>`,
  `user.delete:<user id>`, `group.delete:<group id>`;
  `change` = `{before, after, subject: "roles of user bob", staff_changes: [{user_id, name, before, after}]}`
  (passwords redacted). Optional `?reason=` is stored with the proposal.
- with dual control off they need a re-auth within 10 minutes (`403 reauth_required`; API tokens never
  qualify, so `ferret apply` cannot change staff roles then).
- either way they emit high-severity events and notify all auditors.
Changing one's **own** password via PATCH `/users/{self}` needs a re-auth (**R**).
**Different person:** a proposal can only be approved by an admin/auditor who is not the proposer, was
not created by the proposer and was never granted a staff role by the proposer – and vice versa (the
proposer was not created/promoted by the approver) – and is not one of the accounts the change is about.

**IdP groups** are namespaced by the provider: an IdP group `db-team` of provider `corp` becomes the Ferret
group `corp:db-team` (source `idp`; also in `Me.groups` and for policy subjects), unless the provider's
`group_map` maps it explicitly (then the mapped name is used and unmapped groups are ignored).
`allowed_groups` and `role_map` keep using the raw IdP group names. When a token refresh returns no ID
token, `allowed_groups` and the mappings are re-checked via the userinfo endpoint; if that fails, the
session is ended.

Objects with `managed_by: "file"` (created by `ferret apply`) can only be changed with a bearer token
that sends `managed_by: "file"` (body; for DELETE the query `?managed_by=file`); cookie sessions get
`409 conflict` (read-only in the UI). `{id}` in config paths also accepts the object's name. Updates accept
PUT (full object) and PATCH (only the given fields). Every list endpoint uses the list envelope.

Role details (implementation, see `docs/openapi.yaml`): `GET /settings`, `/ca`, `/audit/sinks` and
`/dual-control` are open to admins and auditors (writes: admins; dual-control decisions: admins and
auditors). `/sessions/{id}/live` follows the same rule as recordings (auditors; admins only with
`security.admins_view_recordings`). `POST /requests/{id}/decide` is only for the policy's approvers (admins
see all requests but decide only if they are approvers). `POST /users` accepts `source: "oidc:<provider>"` to
pre-provision an SSO user, optionally with `subject: "<IdP sub>"`. A pre-provisioned user is linked to
the first SSO login with that subject; without a subject only if the admin set `email` and the IdP
asserts exactly that address with `email_verified: true` – never by name alone (otherwise the login is
rejected as a name conflict). The local part of `email` is used as the user name (when the username
claim is missing) only if `email_verified` is true. Policies: `$user` never expands to a reserved login
(config `reserved_logins`, default `root, toor, admin, administrator`). `PUT /audit/sinks?reason=` and PATCH `/settings` `_reason` are stored with
dual-control proposals. `GET /readyz` → `{ready, db, audit_delivery}`.

### CLI login
| GET | `/cli/login?port=&state=&code_challenge=&code_challenge_method=S256` | browser; redirects to `/login?return_to=…` if not logged in, else serves the SPA consent page |
| POST | `/api/v1/cli/authorize` | session; `{port, state, code_challenge, code_challenge_method}` → `{redirect_url}` (`http://127.0.0.1:<port>/callback?code=&state=`, the SPA navigates there) |
| POST | `/api/v1/cli/exchange` | `{code, code_verifier, public_key}` → `{certificate, valid_before, token, token_expires_at, ssh_host, jump_suffix, known_hosts_line, user}` (token: scope `cli`, 8h) |
| POST | `/api/v1/certs/user` | bearer (`cli`) `{public_key}` → `{certificate, valid_before}`; for SSO users the last SSO login must be ≤ 12 h old (`403 reauth_required` → run `ferret login`). `ferret login` tokens of a user are revoked by an IdP back-channel logout or a failed revalidation |

### Streams & ops
| GET (SSE) | `/api/v1/events` | `event: session.started\|session.ended\|request.created\|request.decided\|integrity\|audit` `data: <json>`; filtered by role |
| GET | `/healthz`, `/readyz` | public |
| GET | `/metrics` | Prometheus; served on `listen.metrics` if configured (then `404` here), otherwise only for admins/auditors (session, or a token with scope `metrics`) |

The SPA is served for every other `GET` path (history routing). Web routes: `/login`, `/a/:code`,
`/targets`, `/terminal`, `/requests`, `/sessions`, `/sessions/:id`, `/audit`, `/audit/:seq`, `/integrity`,
`/config/targets`, `/config/users`, `/config/groups`, `/config/idp`, `/config/policies`, `/config/tickets`,
`/settings`, `/profile`, `/cli/login`, `/setup`.

## 6. Settings keys

| Key | Type | Default | Gated (dual control) |
|---|---|---|---|
| `security.sso_only` | bool | false | yes (turning it **off**) |
| `security.dual_control` | bool | false | yes (turning it **off**) |
| `security.admins_view_recordings` | bool | false | yes (turning it on) |
| `security.require_same_ip` | bool | false | yes (turning it **off**) |
| `security.browser_login` | bool | true | yes (turning it **on**) |
| `retention.recordings_days` | int | 90 | yes (shortening) |
| `retention.audit_days` | int | 365 | yes (shortening) |
| `audit.sinks` | SinkConfig[] | [] | yes (removing/disabling/marking not required; changing `kind` or `options` – destination, credentials – of an enabled or required sink) |
| `audit.tsa_url` | string | "" | yes (removing or changing a configured URL) |
| `notify.webhooks` | `[{id,url,secret_enc,events[]}]` (URLs to link-local/metadata addresses such as 169.254.0.0/16, fe80::/10, fd00:ec2::254 are rejected, also after DNS resolution; private and loopback ranges are allowed) | [] | yes (removing a webhook or changing its URL) |
| `notify.ntfy` | `{url, topic, token_enc}` | null | yes (removing it or changing URL/topic) |
| `ssh.banner` | string | config | no |

Changing any key except `ssh.banner` needs a re-auth (**R**), through every endpoint that changes it
(`PATCH /settings`, `PUT /audit/sinks`). A gated (weakening) change is a dual-control proposal when
`security.dual_control` is on; when it is off it is applied, but always emits a high-severity
`config.changed` (`weakening: true`) and notifies all auditors.

## 7. Embedding the SPA

`internal/webui` (api) embeds `internal/webui/dist`. The web stream's Vite build writes to
`internal/webui/dist/app/` (git-ignored). If `app/index.html` is missing, `webui` serves
`dist/placeholder.html` ("UI not built – run `npm run build` in web/").
