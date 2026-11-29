// Dev-only mock of the Ferret API (vite --mode mock). Shapes follow docs/contracts.md; data is neutral.
import type { IncomingMessage, ServerResponse } from "node:http";
import type { Plugin } from "vite";
import { WebSocketServer, type WebSocket } from "ws";
import * as F from "./fixtures.ts";

type Req = IncomingMessage & { body?: unknown };
type Handler = (req: Req, res: ServerResponse, p: Record<string, string>, q: URLSearchParams) => unknown | Promise<unknown>;

// admin and auditor are mutually exclusive; MOCK_ROLES=auditor shows the audit pages
const state = { loggedIn: process.env.MOCK_LOGGED_OUT !== "1", roles: (process.env.MOCK_ROLES ?? "admin").split(","), reauthAt: Date.now(), enroll: false };
const sse = new Set<ServerResponse>();

function send(res: ServerResponse, status: number, body?: unknown, type = "application/json") {
  res.statusCode = status;
  if (body === undefined) return res.end();
  res.setHeader("Content-Type", type);
  res.end(typeof body === "string" ? body : JSON.stringify(body));
}
const err = (res: ServerResponse, status: number, code: string, message: string, extra?: object) => send(res, status, { error: { code, message, ...extra } });
const list = <T,>(items: T[]) => ({ items, next_cursor: "" });

function me() {
  const u = F.users[0]!;
  return {
    user: { ...u, roles: undefined, groups: undefined },
    groups: u.groups,
    roles: state.roles,
    method: "oidc",
    auth_time: new Date(Date.now() - 6 * 60_000).toISOString(),
    csrf_token: "mock-csrf-token",
    mfa: { totp: false, passkeys: 2 },
    approver: true,
    mfa_enrollment_required: state.enroll,
  };
}

function passkeyOptions(flow_id: string) {
  return { flow_id, public_key: { publicKey: { challenge: "Y2hhbGxlbmdl", rpId: "localhost", timeout: 60000, userVerification: "required", allowCredentials: [] } } };
}

function proposal(key: string, before: unknown, after: unknown) {
  const now = Date.now();
  const p: F.MockProposal = { id: "dc_" + now, key, change: { before, after }, proposer_id: "u_alice", proposer_name: "alice", status: "pending", created_at: new Date(now).toISOString(), expires_at: new Date(now + 7 * 86400_000).toISOString() };
  F.proposals.unshift(p);
  return p;
}

function broadcast(event: string, data: unknown) {
  for (const r of sse) r.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
}

let feed = 0;
setInterval(() => {
  if (!sse.size) return;
  const tpl = F.LIVE_FEED[feed++ % F.LIVE_FEED.length]!;
  const e = F.appendEvent(tpl, Date.now());
  broadcast("audit", e);
}, 7000).unref();

const routes: [string, string, Handler][] = [];
const on = (method: string, path: string, h: Handler) => routes.push([method, path, h]);
function match(pattern: string, path: string): Record<string, string> | null {
  const a = pattern.split("/");
  const b = path.split("/");
  if (a.length !== b.length) return null;
  const p: Record<string, string> = {};
  for (let i = 0; i < a.length; i++) {
    if (a[i]!.startsWith(":")) p[a[i]!.slice(1)] = decodeURIComponent(b[i]!);
    else if (a[i] !== b[i]) return null;
  }
  return p;
}

const V = "/api/v1";
on("GET", `${V}/system`, () => F.system);
on("GET", `${V}/me`, (_q, res) => (state.loggedIn ? me() : err(res, 401, "unauthorized", "not signed in")));
on("POST", `${V}/auth/login`, (req, res) => {
  const b = req.body as { username?: string; password?: string };
  if (b.password === "wrong") return err(res, 401, "unauthorized", "invalid credentials");
  if (b.username === "mfa") return { mfa_required: true, mfa_token: "mfa_tok", methods: ["totp", "webauthn"], webauthn: passkeyOptions("flow_mfa") };
  state.loggedIn = true;
  // a local admin without a second factor gets a restricted enrollment session (user name "newadmin")
  state.enroll = b.username === "newadmin";
  return me();
});
on("POST", `${V}/auth/mfa`, () => ((state.loggedIn = true), me()));
on("POST", `${V}/auth/passkey/begin`, () => passkeyOptions("flow_1"));
on("POST", `${V}/auth/webauthn/begin`, () => passkeyOptions("flow_session"));
on("POST", `${V}/auth/passkey/finish`, () => ((state.loggedIn = true), me()));
on("POST", `${V}/auth/logout`, () => {
  state.loggedIn = false;
});
on("POST", `${V}/auth/reauth`, () => ((state.reauthAt = Date.now()), me()));
on("POST", `${V}/setup/begin`, (req, res) => {
  const b = req.body as { token?: string; username?: string };
  if (!b.token) return err(res, 403, "forbidden", "forbidden");
  return { setup_id: "setup_1", totp: { secret: "JBSWY3DPEHPK3PXP", otpauth_url: "otpauth://totp/Ferret:admin?secret=JBSWY3DPEHPK3PXP&issuer=Ferret", enroll_id: "" }, webauthn: null };
});
on("POST", `${V}/setup/finish`, () => ((state.loggedIn = true), me()));
on("GET", `${V}/me/keys`, () => list(F.sshKeys));
on("POST", `${V}/me/keys`, (req) => {
  const b = req.body as { public_key: string; comment?: string };
  const k = { id: "k_" + Date.now(), user_id: "u_alice", fingerprint: "SHA256:NewKeyExampleFingerprint0000000000000000000", public_key: b.public_key, comment: b.comment, created_at: new Date().toISOString() };
  F.sshKeys.push(k as (typeof F.sshKeys)[number]);
  return k;
});
on("DELETE", `${V}/me/keys/:id`, (_r, _s, p) => {
  const i = F.sshKeys.findIndex((k) => k.id === p.id);
  if (i >= 0) F.sshKeys.splice(i, 1);
});
on("GET", `${V}/me/mfa`, () => F.mfa);
on("POST", `${V}/me/mfa/totp/begin`, () => ({ secret: "JBSWY3DPEHPK3PXP", otpauth_url: "otpauth://totp/Ferret:alice?secret=JBSWY3DPEHPK3PXP&issuer=Ferret", enroll_id: "en_1" }));
on("POST", `${V}/me/mfa/totp/finish`, () => {
  const f = { id: "m_t", kind: "totp", name: "Authenticator app", created_at: new Date().toISOString(), last_used_at: null };
  F.mfa.push(f);
  // finishing an enrollment upgrades a restricted session and answers with the new Me
  if (state.enroll) return ((state.enroll = false), me());
  return f;
});
on("POST", `${V}/me/mfa/webauthn/begin`, () => ({ flow_id: "f2", public_key: { challenge: "Y2hhbGxlbmdl", rp: { name: "Ferret" }, user: { id: "dWFsaWNl", name: "alice", displayName: "Alice" }, pubKeyCredParams: [{ type: "public-key", alg: -7 }] } }));
on("POST", `${V}/me/mfa/webauthn/finish`, () => {
  const f = { id: "m_w" + Date.now(), kind: "webauthn", name: "Passkey", created_at: new Date().toISOString(), last_used_at: null };
  F.mfa.push(f);
  if (state.enroll) return ((state.enroll = false), me());
  return f;
});
on("DELETE", `${V}/me/mfa/:id`, (_r, res) => (Date.now() - state.reauthAt > 600_000 ? err(res, 403, "reauth_required", "re-authentication required") : undefined));
on("GET", `${V}/me/tokens`, () => list(F.tokens));
on("POST", `${V}/me/tokens`, (req, res) => {
  if (Date.now() - state.reauthAt > 600_000) return err(res, 403, "reauth_required", "re-authentication required");
  const b = req.body as { name: string; scopes: string[] };
  const tok = { id: "tok_" + Date.now(), user_id: "u_alice", name: b.name, scopes: b.scopes, created_at: new Date().toISOString(), expires_at: new Date(Date.now() + 90 * 86400_000).toISOString(), last_used_at: null };
  F.tokens.push(tok as (typeof F.tokens)[number]);
  return { token: tok, secret: "fer_EXAMPLE0nlyShownOnce9f3c1ae2b7d4" };
});
on("DELETE", `${V}/me/tokens/:id`, () => undefined);
on("GET", `${V}/me/ssh-config`, (_r, res) =>
  send(res, 200, `# Ferret ssh_config for alice (generated)\nHost *.ferret\n  ProxyJump ferret.example.com\n  User %r\n\nHost ferret.example.com\n  User alice\n  CertificateFile ~/.ssh/ferret-cert.pub\n\n# known_hosts\n${F.ca.known_hosts_line}\n`, "text/plain"),
);
on("GET", `${V}/my/targets`, () => F.myTargets());
on("GET", `${V}/my/requests`, () => list(F.myRequests));
on("POST", `${V}/my/requests`, (req) => {
  const b = req.body as { target: string; login: string; duration: string; reason: string };
  const r = { id: "r_" + Date.now(), user_id: "u_alice", user_name: "alice", target_id: "t", target_name: b.target, login: b.login, reason: b.reason, duration: b.duration, policy: "pci-ledger", status: "pending", approvals: [], required: 1, created_at: new Date().toISOString() };
  F.myRequests.unshift(r);
  broadcast("request.created", r);
  return r;
});
on("POST", `${V}/my/requests/:id/cancel`, (_r, _s, p) => {
  const r = F.myRequests.find((x) => x.id === p.id);
  if (r) r.status = "canceled";
});
on("GET", `${V}/requests`, (_r, _s, _p, q) => list(F.requests.filter((r) => !q.get("status") || q.get("status") === "all" || r.status === q.get("status"))));
on("POST", `${V}/requests/:id/decide`, (req, _s, p) => {
  const r = F.requests.find((x) => x.id === p.id);
  const b = req.body as { decision: string; comment?: string };
  if (r) {
    r.approvals = [...(r.approvals ?? []), { user_id: "u_alice", user_name: "alice", decision: b.decision, comment: b.comment, at: new Date().toISOString() }] as typeof r.approvals;
    r.status = b.decision;
    (r as Record<string, unknown>).decided_at = new Date().toISOString();
    broadcast("request.decided", r);
  }
  return r;
});
on("GET", `${V}/grants`, () => list(F.grants));
on("POST", `${V}/grants/:id/revoke`, () => undefined);
on("GET", `${V}/approvals/:code`, (_r, res, p) =>
  p.code.toUpperCase() === "KQ7M-4X2D"
    ? { id: "ap_1", purpose: "login", code: "KQ7M-4X2D", source_ip: "198.51.100.7", client_version: "SSH-2.0-OpenSSH_9.9", target: "db01", login: "root", key_fp: F.sshKeys[0]!.fingerprint, via: "jump", expires_at: new Date(Date.now() + 112_000).toISOString(), status: "pending", user: { name: "alice" }, same_ip: process.env.MOCK_OTHER_IP !== "1" }
    : err(res, 404, "not_found", "unknown code"),
);
on("POST", `${V}/approvals/:code/approve`, (req, res) => {
  // MOCK_OTHER_IP=1 simulates a browser on another address than the SSH client
  const ack = (req.body as { acknowledge_source_ip?: string } | undefined)?.acknowledge_source_ip;
  if (process.env.MOCK_OTHER_IP === "1" && ack !== "198.51.100.7") return err(res, 400, "bad_request", "confirm the SSH source address (acknowledge_source_ip) to approve");
  return undefined;
});
on("POST", `${V}/approvals/:code/deny`, () => undefined);
on("GET", `${V}/tickets`, () => list(F.tickets));
on("POST", `${V}/tickets`, (req) => {
  const b = req.body as { target: string; login: string; label: string; valid_for: string; uses: number };
  const tk = { id: "tk_" + Date.now(), target_id: b.target, target_name: F.targets.find((t) => t.id === b.target || t.name === b.target)?.name ?? b.target, login: b.login, label: b.label, valid_until: new Date(Date.now() + 86400_000).toISOString(), uses_left: b.uses, created_by: "alice", created_at: new Date().toISOString() };
  F.tickets.unshift(tk);
  return { ticket: tk, secret: "FT-7Q4M-2XRD-9KLP-EXAMPLE" };
});
on("DELETE", `${V}/tickets/:id`, (_r, _s, p) => {
  const i = F.tickets.findIndex((x) => x.id === p.id);
  if (i >= 0) F.tickets.splice(i, 1);
});
on("GET", `${V}/sessions`, (_r, _s, _p, q) => {
  let s = F.sessions;
  if (q.get("active") === "true") s = s.filter((x) => x.live);
  if (q.get("active") === "false") s = s.filter((x) => !x.live);
  if (q.get("user")) s = s.filter((x) => x.user_name.includes(q.get("user")!));
  if (q.get("target")) s = s.filter((x) => x.target_name.includes(q.get("target")!));
  return list(q.get("active") === "true" ? s : s.filter((x) => !x.live || q.get("active") !== "false"));
});
on("GET", `${V}/sessions/:id`, (_r, res, p) => {
  const s = F.sessions.find((x) => x.id === p.id);
  if (!s) return err(res, 404, "not_found", "no such session");
  // the detail carries core.Session (no "live" inside) plus live and recording.Info
  const { live, ...session } = s;
  return { session, live, can_view_recording: true, recording: s.recording_id ? { id: s.recording_id, session_id: s.id, started: s.started_at, ended: s.ended_at ?? null, bytes: 49_356, chunks: 2, duration: 204.4, head: "9f3c1ae2b7d40c51e9a2f6b8c3d1e0f7a4b5c6d7e8f90123456789abcdef0e21a", sealed: !s.live } : undefined };
});
on("POST", `${V}/sessions/:id/terminate`, (_r, _s, p) => {
  const s = F.sessions.find((x) => x.id === p.id);
  if (s) {
    s.live = false;
    (s as Record<string, unknown>).ended_at = new Date().toISOString();
    (s as Record<string, unknown>).end_reason = "terminated by admin";
    broadcast("session.ended", s);
  }
});
on("GET", `${V}/sessions/:id/recording`, (_r, res, p) => send(res, 200, F.castFor(p.id), "application/x-asciicast"));
on("GET", `${V}/sessions/:id/recording/events`, (_r, res) => send(res, 200, F.eventsFor(), "application/x-ndjson"));
on("GET", `${V}/sessions/:id/recording/verify`, (_r, _s, p) => ({ ok: true, chunks: 2, head: "9f3c1ae2b7d40c51e9a2f6b8c3d1e0f7a4b5c6d7e8f90123456789abcdef0e21a", sealed_seq: p.id === "s_2Xk7Lm" ? 0 : 48_200, error: "" }));
on("GET", `${V}/recordings/search`, (_r, _s, _p, q) => {
  const term = (q.get("q") ?? "").toLowerCase();
  if (!term) return [];
  const hits = [
    { recording_id: "rec_7Hc2Qm", session_id: "s_7Hc2Qm", offset: 4.2, snippet: "grep max_client_conn /etc/pgbouncer/pgbouncer.ini" },
    { recording_id: "rec_7Hc2Qm", session_id: "s_7Hc2Qm", offset: 44.1, snippet: "max_client_conn = 800" },
    { recording_id: "rec_7Hc2Qm", session_id: "s_7Hc2Qm", offset: 70.2, snippet: "systemctl restart pgbouncer" },
    { recording_id: "rec_1Cb8Nu", session_id: "s_1Cb8Nu", offset: 12.5, snippet: "tail -f /var/log/nginx/error.log" },
  ];
  return list(hits.filter((h) => h.snippet.toLowerCase().includes(term)));
});
on("GET", `${V}/audit/events`, (_r, _s, _p, q) => {
  const types = q.getAll("type");
  const cursor = Number(q.get("cursor") || 0);
  const limit = Number(q.get("limit") || 100);
  const qq = (q.get("q") ?? "").toLowerCase();
  let ev = [...F.chain].reverse();
  if (types.length) ev = ev.filter((e) => types.includes(e.type));
  for (const k of ["severity", "outcome"] as const) if (q.get(k)) ev = ev.filter((e) => e[k] === q.get(k));
  if (q.get("actor")) ev = ev.filter((e) => e.actor.name === q.get("actor"));
  if (q.get("from")) ev = ev.filter((e) => e.ts >= q.get("from")!);
  if (qq) ev = ev.filter((e) => JSON.stringify(e).toLowerCase().includes(qq));
  if (cursor) ev = ev.filter((e) => e.seq < cursor);
  const page = ev.slice(0, limit);
  return { items: page, next_cursor: ev.length > limit ? String(page[page.length - 1]!.seq) : "" };
});
on("GET", `${V}/audit/events/:seq`, (_r, res, p) => {
  const e = F.chain.find((x) => x.seq === Number(p.seq));
  if (!e) return err(res, 404, "not_found", "no such event");
  const checkpoint = F.checkpoints.find((c) => c.seq >= e.seq);
  return checkpoint ? { event: e, checkpoint } : { event: e };
});
on("POST", `${V}/audit/export`, (_r, res) => {
  if (Date.now() - state.reauthAt > 600_000) return err(res, 403, "reauth_required", "re-authentication required");
  res.setHeader("Content-Disposition", 'attachment; filename="ferret-audit-export.tar"');
  return send(res, 200, "mock tar", "application/x-tar");
});
on("GET", `${V}/integrity`, () => F.integrity());
on("POST", `${V}/integrity/verify`, async (req) => {
  await new Promise((r) => setTimeout(r, 900));
  const head = F.chain[F.chain.length - 1]!;
  const v = { ok: !F.integrityState.broken, full: !!(req.body as { full?: boolean }).full, from: F.chain[0]!.seq, to: head.seq, checked: F.chain.length, at: new Date().toISOString(), took_ns: 870_000_000, ...(F.integrityState.broken ? { broken_at: 48_092, error: "hash mismatch" } : {}) };
  F.setLastVerify(v as typeof F.lastVerify);
  return v;
});
on("GET", `${V}/integrity/checkpoints`, () => list([...F.checkpoints].reverse().slice(0, 48)));
on("GET", `${V}/targets`, () => list(F.targets));
on("POST", `${V}/targets`, (req) => {
  const b = req.body as (typeof F.targets)[number];
  const t = { ...b, id: "t_" + Date.now(), host_key_pins: [], managed_by: "ui", created_at: new Date().toISOString(), updated_at: new Date().toISOString() };
  F.targets.push(t);
  return t;
});
on("PUT", `${V}/targets/:id`, (req, _s, p) => {
  const i = F.targets.findIndex((x) => x.id === p.id);
  if (i >= 0) F.targets[i] = { ...F.targets[i]!, ...(req.body as object), updated_at: new Date().toISOString() };
  return F.targets[i];
});
on("DELETE", `${V}/targets/:id`, (_r, _s, p) => {
  const i = F.targets.findIndex((x) => x.id === p.id);
  if (i >= 0) F.targets.splice(i, 1);
});
on("POST", `${V}/targets/:id/test`, async (_r, _s, p) => {
  await new Promise((r) => setTimeout(r, 600));
  const t = F.targets.find((x) => x.id === p.id)!;
  const fp = F.fingerprint(t.name);
  return { reachable: true, host_key_type: "ssh-ed25519", fingerprint: fp, randomart: F.randomart("hostkey-" + t.name), pinned: t.host_key_pins.includes(fp), mismatch: false, auth_ok: true, banner: "Authorized use only." };
});
on("POST", `${V}/targets/:id/pin`, (req, _s, p) => {
  const t = F.targets.find((x) => x.id === p.id)!;
  t.host_key_pins = [(req.body as { fingerprint: string }).fingerprint];
});
on("GET", `${V}/users`, () => list(F.users));
on("POST", `${V}/users`, (req) => {
  const u = { ...(req.body as object), id: "u_" + Date.now(), status: "active", source: "local", created_at: new Date().toISOString(), break_glass: false, roles: [], groups: [] } as unknown as F.MockUser;
  F.users.push(u);
  return u;
});
on("PUT", `${V}/users/:id`, (req, _s, p) => Object.assign(F.users.find((x) => x.id === p.id)!, req.body));
on("PUT", `${V}/users/:id/roles`, (req, res, p) => {
  const u = F.users.find((x) => x.id === p.id)!;
  const roles = (req.body as { roles: string[] }).roles;
  if (roles.includes("admin") && roles.includes("auditor")) return err(res, 400, "bad_request", `the roles admin and auditor are mutually exclusive (user ${u.name} would hold both)`);
  const staff = (r: string[]) => r.filter((x) => x === "admin" || x === "auditor").join();
  // granting or revoking admin/auditor is a privileged change: a proposal while dual control is on
  if (staff(roles) !== staff(u.roles) && F.settings["security.dual_control"]) {
    const pr = proposal(`user.roles:${u.id}`, u.roles, roles);
    Object.assign(pr.change, { subject: `roles of user ${u.name}`, staff_changes: [{ user_id: u.id, name: u.name, before: u.roles, after: roles }] });
    return send(res, 202, { proposal: pr, proposals: [pr] });
  }
  u.roles = roles;
  return { roles };
});
on("POST", `${V}/users/:id/disable`, (_r, _s, p) => {
  F.users.find((x) => x.id === p.id)!.status = "disabled";
});
on("DELETE", `${V}/users/:id`, (_r, res, p) => {
  if (Date.now() - state.reauthAt > 600_000) return err(res, 403, "reauth_required", "re-authentication required");
  const i = F.users.findIndex((x) => x.id === p.id);
  if (i >= 0) F.users.splice(i, 1);
});
on("GET", `${V}/groups`, () => list(F.groups));
on("POST", `${V}/groups`, (req) => {
  const g = { ...(req.body as object), id: "g_" + Date.now(), source: "local", members: [], roles: [] } as unknown as F.MockGroup;
  F.groups.push(g);
  return g;
});
on("PUT", `${V}/groups/:id/members`, (req, _s, p) => Object.assign(F.groups.find((x) => x.id === p.id)!, { members: (req.body as { user_ids: string[] }).user_ids }));
on("PUT", `${V}/groups/:id/roles`, (req, _s, p) => Object.assign(F.groups.find((x) => x.id === p.id)!, { roles: (req.body as { roles: string[] }).roles }));
on("PUT", `${V}/groups/:id`, (req, _s, p) => Object.assign(F.groups.find((x) => x.id === p.id)!, req.body));
on("DELETE", `${V}/groups/:id`, (_r, _s, p) => {
  const i = F.groups.findIndex((x) => x.id === p.id);
  if (i >= 0) F.groups.splice(i, 1);
});
on("GET", `${V}/identity-providers`, () => list(F.idps));
on("GET", `${V}/identity-providers/:id/preview`, (_r, res, _p, q) => {
  const u = F.users.find((x) => x.name === q.get("user") || x.email === q.get("user"));
  if (!u) return err(res, 404, "not_found", "no login of this user yet");
  const claimGroups = u.name === "alice" ? ["sre", "oncall", "db-owners", "ferret-admins", "staff"] : u.groups;
  const p = F.idps[0]!;
  const gm = p.group_map as Record<string, string>;
  const rm = p.role_map as Record<string, string>;
  return {
    claims: { sub: "8d1c" + u.id, preferred_username: u.name, email: u.email, email_verified: true, groups: claimGroups, acr: "mfa", amr: ["pwd", "hwk"] },
    mapping: {
      username: u.name,
      email: u.email,
      display_name: u.display_name,
      idp_groups: claimGroups,
      groups: [...new Set(claimGroups.map((g) => gm[g]).filter(Boolean))].sort(),
      roles: [...new Set(claimGroups.map((g) => rm[g]).filter(Boolean))].sort(),
      allowed: true,
    },
  };
});
on("GET", `${V}/policies`, () => list(F.policies));
on("POST", `${V}/policies`, (req) => {
  const p = { ...(req.body as (typeof F.policies)[number]), id: "p_" + Date.now(), managed_by: "ui" };
  F.policies.push(p);
  return p;
});
on("PUT", `${V}/policies/:id`, (req, _s, p) => {
  const i = F.policies.findIndex((x) => x.id === p.id);
  F.policies[i] = { ...F.policies[i]!, ...(req.body as object) };
  return F.policies[i];
});
on("DELETE", `${V}/policies/:id`, (_r, _s, p) => {
  const i = F.policies.findIndex((x) => x.id === p.id);
  if (i >= 0) F.policies.splice(i, 1);
});
on("POST", `${V}/policies/simulate`, (req) => simulate(req.body as Record<string, string>));
on("GET", `${V}/settings`, () => F.settings);
on("PATCH", `${V}/settings`, (req, res) => {
  const b = req.body as Record<string, unknown>;
  const gated = Object.entries(b).find(([k, v]) => (k === "retention.recordings_days" || k === "retention.audit_days") && Number(v) < Number(F.settings[k]));
  if (gated && F.settings["security.dual_control"]) {
    const p = proposal(gated[0], F.settings[gated[0]], gated[1]);
    return send(res, 202, { proposal: p, proposals: [p] });
  }
  Object.assign(F.settings, b);
  return F.settings;
});
on("GET", `${V}/dual-control`, () => list(F.proposals));
on("POST", `${V}/dual-control/:id/approve`, (_r, res, p) => {
  const x = F.proposals.find((y) => y.id === p.id);
  if (x && x.proposer_id === "u_alice") return err(res, 403, "forbidden", "a second person must decide this proposal");
  if (x) Object.assign(x, { status: "approved", decided_by: "u_alice", decided_by_name: "alice", decided_at: new Date().toISOString() });
  return x;
});
on("POST", `${V}/dual-control/:id/reject`, (_r, _s, p) => {
  const x = F.proposals.find((y) => y.id === p.id);
  if (x) Object.assign(x, { status: "rejected", decided_by: "u_alice", decided_by_name: "alice", decided_at: new Date().toISOString() });
  return x;
});
on("GET", `${V}/ca`, () => F.ca);
on("POST", `${V}/ca/rotate`, (_r, res) => (Date.now() - state.reauthAt > 600_000 ? err(res, 403, "reauth_required", "re-authentication required") : undefined));
on("GET", `${V}/audit/sinks`, () => list(F.settings["audit.sinks"] as unknown[]));
on("PUT", `${V}/audit/sinks`, (req, res) => {
  if (Date.now() - state.reauthAt > 600_000) return err(res, 403, "reauth_required", "re-authentication required");
  const p = proposal("audit.sinks", F.settings["audit.sinks"], req.body);
  return send(res, 202, { proposal: p, proposals: [p] });
});
on("POST", `${V}/cli/authorize`, () => ({ redirect_url: "http://127.0.0.1:53682/callback?code=mock&state=x" }));

function simulate(b: Record<string, string>) {
  const user = F.users.find((u) => u.name === b.user);
  const target = F.targets.find((t) => t.name === b.target);
  const trace: { policy: string; effect: string; matched: boolean; failed?: string[]; note?: string }[] = [];
  let decision: Record<string, unknown> | null = null;
  const sorted = [...F.policies].sort((a, z) => z.priority - a.priority);
  for (const p of sorted) {
    const subj = (p.subjects.groups ?? []).some((g) => user?.groups.includes(g)) || (p.subjects as { roles?: string[] }).roles?.some((r) => user?.roles.includes(r));
    const tsel = p.targets as { names?: string[]; tags?: Record<string, string> };
    const tmatch = !!target && ((tsel.names ?? []).includes(target.name) || Object.entries(tsel.tags ?? {}).every(([k, v]) => k in target.tags && (v === "*" || (target.tags as Record<string, string>)[k] === v)) && Object.keys(tsel.tags ?? {}).length > 0);
    const lmatch = p.logins.includes(b.login!) || p.logins.includes("*");
    if (!subj || !tmatch || !lmatch) {
      trace.push({ policy: p.name, effect: p.effect, matched: false, note: !subj ? `${b.user} is not in ${[...(p.subjects.groups ?? []), ...((p.subjects as { roles?: string[] }).roles ?? [])].join(", ")}` : !tmatch ? `target ${b.target} not selected` : `login ${b.login} not in ${p.logins.join(", ")}` });
      continue;
    }
    if (p.effect === "deny") {
      trace.push({ policy: p.name, effect: p.effect, matched: true, note: "deny rule matched" });
      decision = { allowed: false, policy: p.name, reasons: [`denied by ${p.name}`] };
      break;
    }
    const failed: string[] = [];
    const c = p.conditions as { source_cidrs?: string[]; require_approval?: { approvers: object; max_duration: string; count?: number }; time?: { windows: string[] } };
    if (c.source_cidrs && b.source_ip && !c.source_cidrs.some((cidr) => b.source_ip!.startsWith(cidr.split(".").slice(0, 3).join(".")))) failed.push(`source ${b.source_ip} is outside ${c.source_cidrs.join(", ")}`);
    if (c.time && b.at) {
      const h = new Date(b.at).getUTCHours();
      if (h < 6 || h >= 23) failed.push("outside the time window * 06:00-23:00 (UTC)");
    }
    if (failed.length) {
      trace.push({ policy: p.name, effect: p.effect, matched: true, failed });
      continue;
    }
    if (c.require_approval) {
      trace.push({ policy: p.name, effect: p.effect, matched: true, failed: ["requires an approved access request"] });
      decision = { allowed: false, policy: p.name, needs_approval: c.require_approval, reasons: ["approval required"], permissions: p.permissions, recording: p.recording };
      break;
    }
    trace.push({ policy: p.name, effect: p.effect, matched: true, note: "all conditions hold" });
    decision = { allowed: true, policy: p.name, permissions: p.permissions, recording: p.recording, require_confirm: (p.conditions as { require_confirm?: boolean }).require_confirm, max_session: 4 * 3600e9, idle_timeout: 1800e9 };
    break;
  }
  return { ...(decision ?? { allowed: false, reasons: ["no rule allows this access (default deny)"] }), permissions: (decision?.permissions as object) ?? { shell: false, exec: false, sftp: false, remote_forward: false, agent_forward: false }, recording: (decision?.recording as object) ?? { mode: "full", capture_input: false, capture_exec_output: 0 }, trace };
}

async function readBody(req: Req) {
  if (req.method === "GET" || req.method === "HEAD") return;
  const chunks: Buffer[] = [];
  for await (const c of req) chunks.push(c as Buffer);
  const raw = Buffer.concat(chunks).toString("utf8");
  try {
    req.body = raw ? JSON.parse(raw) : {};
  } catch {
    req.body = raw;
  }
}

function terminalSocket(ws: WebSocket, url: URL) {
  const target = url.searchParams.get("target") ?? "db01";
  const login = url.searchParams.get("login") ?? "root";
  const prompt = `\x1b[32m${login}@${target}\x1b[0m:~${login === "root" ? "#" : "$"} `;
  ws.send(JSON.stringify({ type: "session", id: "s_" + Math.random().toString(36).slice(2, 8) }));
  ws.send(Buffer.from(`\x1b[38;5;147mFerret\x1b[0m\x1b[2m · connected to ${target} as ${login}\r\nThis session is recorded. Certificate valid 5 min, renewed while you are active.\x1b[0m\r\n\r\nWelcome to Ubuntu 24.04.1 LTS (GNU/Linux 6.8.0-49-generic x86_64)\r\n\x1b[2mLast login: Sat Nov 28 14:21:12 2026 from 192.0.2.2\x1b[0m\r\n${prompt}`));
  let line = "";
  ws.on("message", (data, isBinary) => {
    if (!isBinary) return; // resize JSON
    const s = data.toString();
    for (const ch of s) {
      if (ch === "\r") {
        const cmd = line.trim();
        line = "";
        if (cmd === "exit") {
          ws.send(Buffer.from("\r\nlogout\r\n"));
          ws.send(JSON.stringify({ type: "exit", reason: "exit status 0" }));
          ws.close(1000);
          return;
        }
        ws.send(Buffer.from(`\r\n${cmd ? `\x1b[2m(mock: “${cmd}” is not sent anywhere)\x1b[0m\r\n` : ""}${prompt}`));
      } else if (ch === "\x7f") {
        if (line) {
          line = line.slice(0, -1);
          ws.send(Buffer.from("\b \b"));
        }
      } else {
        line += ch;
        ws.send(Buffer.from(ch));
      }
    }
  });
}

function liveSocket(ws: WebSocket) {
  const cast = F.castFor("s_8Kd4Vb").split("\n").slice(1).filter(Boolean).map((l) => JSON.parse(l) as [number, string, string]);
  ws.send(JSON.stringify({ type: "resize", cols: 100, rows: 26 }));
  const start = Date.now();
  let i = 0;
  const timer = setInterval(() => {
    const el = (Date.now() - start) / 1000;
    while (i < cast.length && cast[i]![0] / 1.5 <= el) ws.send(Buffer.from(cast[i++]![2]));
    if (i >= cast.length) clearInterval(timer);
  }, 50);
  ws.on("close", () => clearInterval(timer));
}

export function mockApi(): Plugin {
  return {
    name: "ferret-mock-api",
    configureServer(server) {
      const wss = new WebSocketServer({ noServer: true });
      server.httpServer?.on("upgrade", (req, socket, head) => {
        const url = new URL(req.url ?? "/", "http://x");
        if (url.pathname === `${V}/terminal`) wss.handleUpgrade(req, socket, head, (ws) => terminalSocket(ws, url));
        else if (/^\/api\/v1\/sessions\/[^/]+\/live$/.test(url.pathname)) wss.handleUpgrade(req, socket, head, (ws) => liveSocket(ws));
      });
      server.middlewares.use(async (req: Req, res, next) => {
        const url = new URL(req.url ?? "/", "http://x");
        if (url.pathname.startsWith("/auth/oidc/")) {
          state.loggedIn = true;
          res.statusCode = 302;
          res.setHeader("Location", url.searchParams.get("return_to") || "/targets");
          return res.end();
        }
        if (url.pathname === `${V}/events`) {
          res.writeHead(200, { "Content-Type": "text/event-stream", "Cache-Control": "no-cache", Connection: "keep-alive" });
          res.write(": connected\n\n");
          sse.add(res);
          req.on("close", () => sse.delete(res));
          return;
        }
        if (url.pathname === "/__mock/break") {
          F.integrityState.broken = url.searchParams.get("on") !== "0";
          broadcast("integrity", {});
          return send(res, 200, { broken: F.integrityState.broken });
        }
        if (url.pathname === "/__mock/stale") {
          state.reauthAt = 0;
          return send(res, 200, { stale: true });
        }
        if (url.pathname === "/__mock/role") {
          state.roles = (url.searchParams.get("roles") ?? "admin,auditor").split(",");
          return send(res, 200, { roles: state.roles });
        }
        if (!url.pathname.startsWith("/api/")) return next();
        await readBody(req);
        for (const [m, pattern, h] of routes) {
          if (m !== req.method) continue;
          const p = match(pattern, url.pathname);
          if (!p) continue;
          if (m !== "GET" && !url.pathname.startsWith(`${V}/auth/`) && req.headers["x-csrf-token"] !== "mock-csrf-token") return err(res, 403, "forbidden", "missing CSRF token");
          await new Promise((r) => setTimeout(r, 120 + Math.random() * 180));
          try {
            const out = await h(req, res, p, url.searchParams);
            if (res.writableEnded) return;
            return send(res, out === undefined ? 204 : 200, out ?? undefined);
          } catch (e) {
            return err(res, 500, "internal", String(e));
          }
        }
        return err(res, 404, "not_found", `mock: no route for ${req.method} ${url.pathname}`);
      });
    },
  };
}
