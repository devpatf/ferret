// Shapes of the Go backend (internal/api handlers, internal/core, internal/audit, internal/recording,
// docs/contracts.md §4–§6). JSON is snake_case, times are RFC 3339 UTC. Optional fields mirror the
// `omitempty` tags (absent) or pointer fields (null) of the Go structs.

export type Role = "admin" | "auditor" | "user";

export interface ApiErrorBody {
  error: { code: ErrorCode; message: string };
}
export type ErrorCode =
  | "bad_request"
  | "unauthorized"
  | "forbidden"
  | "not_found"
  | "conflict"
  | "reauth_required"
  | "mfa_required"
  | "rate_limited"
  | "pending_dual_control"
  | "internal";

export interface ListResponse<T> {
  items: T[];
  next_cursor?: string;
}

export interface SystemInfo {
  version: string;
  ssh_host: string;
  jump_suffix: string;
  public_url: string;
  providers: { id: string; name: string }[];
  local_login: boolean;
  passkey_login: boolean;
  setup_required: boolean;
}

export interface User {
  id: string;
  name: string;
  email?: string;
  display_name?: string;
  status: "active" | "disabled" | string;
  source: string;
  created_at: string;
  last_sso_at?: string;
  break_glass: boolean;
  /** effective roles (direct and via groups) and group names; only in /users responses (UserView) */
  roles?: string[];
  groups?: string[];
}

export interface Me {
  user: User;
  groups: string[];
  roles: string[];
  method: string;
  auth_time: string;
  csrf_token: string;
  mfa: { totp: boolean; passkeys: number };
  approver: boolean;
  /** restricted session (local admin without a second factor): may only enroll MFA and log out */
  mfa_enrollment_required: boolean;
}

/** WebAuthn options sent by the server (…/begin): the browser options plus our flow id. */
export interface FlowOptions {
  public_key: Record<string, unknown>;
  flow_id: string;
}

export interface MfaRequired {
  mfa_required: true;
  mfa_token: string;
  methods: ("totp" | "webauthn")[];
  /** request options for the user's security keys (present when methods contains "webauthn") */
  webauthn?: FlowOptions;
}

export interface TotpEnrollment {
  secret: string;
  otpauth_url: string;
  enroll_id: string;
}

/** POST /api/v1/setup/begin; webauthn is null when passkeys are unavailable (public_url is an IP). */
export interface SetupBegin {
  setup_id: string;
  totp: TotpEnrollment;
  webauthn: FlowOptions | null;
}

export interface Group {
  id: string;
  name: string;
  source: "local" | "idp" | string;
  idp_ref?: string;
  /** member user ids */
  members: string[];
  roles: string[];
  managed_by: "ui" | "file" | string;
}

export interface SSHKey {
  id: string;
  user_id: string;
  fingerprint: string;
  public_key: string;
  comment?: string;
  created_at: string;
  expires_at?: string;
  sso_freshness_days?: number;
  last_used_at?: string;
}

export interface MfaDevice {
  id: string;
  kind: "totp" | "webauthn" | string;
  name: string;
  created_at: string;
  last_used_at: string | null;
}

export interface ApiToken {
  id: string;
  user_id: string;
  name: string;
  scopes: string[];
  created_at: string;
  expires_at: string | null;
  last_used_at: string | null;
}

export type TargetAuth = "ferret-ca" | "key" | "password";
export interface Target {
  id: string;
  name: string;
  address: string;
  port: number;
  tags: Record<string, string>;
  auth: TargetAuth;
  host_key_pins: string[];
  host_ca?: string;
  description?: string;
  enabled: boolean;
  managed_by: "ui" | "file" | string;
  created_at: string;
  updated_at: string;
  /** write-only private key or password ("" clears it, absent keeps it) */
  secret?: string;
  /** responses only: a key or password is stored */
  secret_set?: boolean;
}

export interface TargetTest {
  reachable: boolean;
  error?: string;
  host_key_type: string;
  fingerprint: string;
  randomart: string;
  pinned: boolean;
  mismatch: boolean;
  auth_ok?: boolean;
  banner?: string;
}

export type Access = "allowed" | "approval" | "mfa";
export interface MyTarget {
  target: { id: string; name: string; description?: string; tags: Record<string, string> };
  logins: string[];
  access: Access;
  policy: string;
  ssh_command: string;
  jump_command: string;
  grant_until?: string;
}

export interface Approval {
  user_id: string;
  user_name: string;
  decision: "approved" | "denied";
  comment?: string;
  at: string;
}
export type RequestStatus = "pending" | "approved" | "denied" | "expired" | "revoked" | "canceled";
export interface AccessRequest {
  id: string;
  user_id: string;
  user_name: string;
  target_id: string;
  target_name: string;
  login: string;
  reason: string;
  duration: string;
  policy: string;
  status: RequestStatus;
  approvals: Approval[] | null;
  required: number;
  created_at: string;
  decided_at?: string;
  grant_id?: string;
}

export interface Grant {
  id: string;
  user_id: string;
  target_id: string;
  login: string;
  valid_from: string;
  valid_until: string;
  source: "request" | "ticket";
  request_id?: string;
  revoked_at?: string;
}

export interface Ticket {
  id: string;
  target_id: string;
  login: string;
  label: string;
  valid_until: string;
  uses_left: number;
  /** user id of the creating admin */
  created_by: string;
  created_at: string;
}

export interface LoginApprovalView {
  id: string;
  purpose: "login" | "confirm";
  code: string;
  source_ip: string;
  client_version: string;
  target: string;
  login: string;
  key_fp?: string;
  via: "direct" | "jump" | "web" | string;
  expires_at: string;
  status: "pending" | "approved" | "denied" | "expired" | "canceled" | string;
  user?: { name: string };
  /** the browser's address equals the SSH client's address */
  same_ip: boolean;
}

export interface Session {
  id: string;
  user_id: string;
  user_name: string;
  target_id: string;
  target_name: string;
  login: string;
  client_ip: string;
  client_version: string;
  via: "direct" | "jump" | "web" | string;
  policy: string;
  started_at: string;
  ended_at?: string;
  end_reason?: string;
  recording_id?: string;
  /** only in GET /sessions lists (SessionView) */
  live?: boolean;
}

export interface RecordingInfo {
  id: string;
  session_id: string;
  started: string;
  ended: string | null;
  bytes: number;
  chunks: number;
  duration: number;
  head: string;
  sealed: boolean;
}
export interface RecordingVerify {
  ok: boolean;
  /** sealed | partial (running or crashed, verified up to the last checkpoint) | unverified | failed */
  status?: "sealed" | "partial" | "unverified" | "failed";
  chunks: number;
  head: string;
  sealed_seq: number;
  anchor_seq?: number;
  error?: string;
}
export interface SearchHit {
  recording_id: string;
  session_id: string;
  offset: number;
  snippet: string;
}
export interface SessionDetail {
  session: Session;
  recording?: RecordingInfo;
  live: boolean;
  /** false when the caller's role may neither replay nor watch (admins without security.admins_view_recordings) */
  can_view_recording?: boolean;
}

export interface Actor {
  kind: "user" | "system" | "anonymous" | "ticket" | "token" | string;
  id?: string;
  name?: string;
  ip?: string;
  auth?: string;
  acr?: string;
}
export interface Subject {
  kind: string;
  id?: string;
  name?: string;
  login?: string;
}
export type Severity = "info" | "notice" | "warning" | "high" | "critical";
export type Outcome = "success" | "failure" | "denied" | "pending";
export interface AuditEvent {
  seq: number;
  id: string;
  ts: string;
  type: string;
  severity: Severity | string;
  actor: Actor;
  subject?: Subject;
  session?: string;
  outcome?: Outcome | string;
  data?: Record<string, unknown>;
  epoch: number;
  prev: string;
  hash: string;
  seal: string;
}
/** GET /api/v1/audit/events/{seq}: the event and the first checkpoint covering it */
export interface AuditEventDetail {
  event: AuditEvent;
  checkpoint?: Checkpoint;
}

export interface ChainPos {
  seq: number;
  hash: string;
  ts: string;
}
export interface TSAInfo {
  url: string;
  time: string;
  token: string;
}
export interface Checkpoint {
  seq: number;
  hash: string;
  ts: string;
  epoch: number;
  key_id: string;
  signature: string;
  tsa?: TSAInfo;
  delivered: Record<string, boolean> | null;
}
export interface VerifyResult {
  ok: boolean;
  full: boolean;
  from: number;
  to: number;
  checked: number;
  at: string;
  took_ns: number;
  error?: string;
  broken_at?: number;
}
export interface SinkStatus {
  id: string;
  kind: "syslog" | "webhook" | "file" | "s3" | string;
  name: string;
  required: boolean;
  enabled: boolean;
  healthy: boolean;
  lag_events: number;
  lag_seconds: number;
  last_delivery: string | null;
  last_error?: string;
  detail?: Record<string, unknown>;
}
export interface SinkConfig {
  id: string;
  kind: "syslog" | "webhook" | "file" | "s3" | string;
  name: string;
  required: boolean;
  enabled: boolean;
  options: Record<string, unknown>;
}
export interface IntegrityStatus {
  head: ChainPos;
  last_checkpoint: Checkpoint | null;
  seal_epoch: number;
  next_epoch_at: string;
  seal_fingerprint: string;
  signing_key: string;
  last_verify: VerifyResult | null;
  sinks: SinkStatus[] | null;
  delivery_healthy: boolean;
  broken: boolean;
  events_total: number;
  oldest_seq: number;
}

// Policies (core.Policy)
export interface Subjects {
  users?: string[];
  groups?: string[];
  roles?: string[];
}
export interface TargetSelector {
  names?: string[];
  tags?: Record<string, string>;
}
export interface Permissions {
  shell: boolean;
  exec: boolean;
  sftp: boolean;
  local_forward?: string[];
  remote_forward: boolean;
  agent_forward: boolean;
}
export interface TimeWindows {
  tz: string;
  windows: string[];
}
export interface ApprovalSpec {
  approvers: Subjects;
  max_duration: string;
  count?: number;
}
export interface Conditions {
  time?: TimeWindows;
  source_cidrs?: string[];
  require_acr?: string;
  require_confirm?: boolean;
  require_approval?: ApprovalSpec;
  require_audit_delivery?: boolean;
  max_session?: string;
  idle_timeout?: string;
  disallow_browser_login?: boolean;
}
export interface RecordingSpec {
  mode: "full" | "metadata" | string;
  capture_input: boolean;
  capture_exec_output: number;
}
export interface Policy {
  id: string;
  name: string;
  description?: string;
  priority: number;
  effect: "allow" | "deny";
  subjects: Subjects;
  targets: TargetSelector;
  logins: string[];
  permissions: Permissions;
  conditions: Conditions;
  recording: RecordingSpec;
  enabled: boolean;
  managed_by: string;
  created_at?: string;
  updated_at?: string;
}
export interface TraceStep {
  policy: string;
  effect: string;
  matched: boolean;
  failed?: string[];
  note?: string;
}
export interface Decision {
  allowed: boolean;
  policy?: string;
  reasons?: string[];
  needs_approval?: ApprovalSpec;
  needs_mfa?: boolean;
  require_confirm?: boolean;
  require_audit_delivery?: boolean;
  disallow_browser_login?: boolean;
  permissions: Permissions;
  recording: RecordingSpec;
  /** Go time.Duration → nanoseconds */
  max_session?: number;
  idle_timeout?: number;
  grant_id?: string;
  trace?: TraceStep[];
}
export interface SimulateRequest {
  user: string;
  target: string;
  login: string;
  action: string;
  forward_dest?: string;
  source_ip?: string;
  at?: string;
}

/** GET /api/v1/identity-providers (read-only, from ferret.yaml) */
export interface IdentityProvider {
  id: string;
  name: string;
  issuer: string;
  client_id: string;
  scopes: string[] | null;
  groups_claim: string;
  username_claim: string;
  /** IdP group → Ferret group (empty: groups are taken as-is) */
  group_map: Record<string, string> | null;
  /** IdP group → Ferret role */
  role_map: Record<string, string> | null;
  /** if set, sign-in requires membership in one of them */
  allowed_groups: string[];
  auto_create: boolean;
}
/** auth.Mapping: the claims run through the provider's mapping */
export interface ClaimMapping {
  username: string;
  email?: string;
  /** the IdP marked the email as verified (only then it links pre-provisioned accounts) */
  email_verified?: boolean;
  display_name?: string;
  idp_groups: string[];
  groups: string[];
  roles: string[];
  allowed: boolean;
  denied_reason?: string;
}
/** GET /api/v1/identity-providers/{id}/preview?user= : the stored claims of the user's last login */
export interface ClaimPreview {
  claims: Record<string, unknown>;
  mapping: ClaimMapping;
}

export type SettingsMap = Record<string, unknown>;
/** store.Proposal (dual control); `change` is redacted */
export interface Proposal {
  id: string;
  key: string;
  /** privileged changes add subject ("roles of user bob") and the staff role changes per user */
  change: { before: unknown; after: unknown; subject?: string; staff_changes?: { user_id: string; name: string; before: string[]; after: string[] }[] };
  reason?: string;
  proposer_id: string;
  proposer_name: string;
  status: "pending" | "approved" | "rejected" | "expired" | string;
  created_at: string;
  expires_at: string;
  decided_by?: string;
  decided_by_name?: string;
  decided_at?: string;
  comment?: string;
}
/** 202 answer of PATCH /settings and PUT /audit/sinks when gated keys need a second person */
export interface ProposalAccepted {
  proposal: Proposal;
  proposals: Proposal[];
}

export interface CAKeys {
  user_ca: string;
  host_ca: string;
  target_ca: string;
  known_hosts_line: string;
}

/** notify.webhooks entry: GET shows secret_set, PATCH takes secret (absent = keep, "" = clear) */
export interface WebhookConfig {
  id: string;
  url: string;
  events: string[];
  secret_set?: boolean;
  secret?: string;
}
/** notify.ntfy: GET shows token_set, PATCH takes token (absent = keep, "" = clear) */
export interface NtfyConfig {
  url: string;
  topic: string;
  token_set?: boolean;
  token?: string;
}
