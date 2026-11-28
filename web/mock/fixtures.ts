// Neutral example data in the shapes of the Go backend (internal/api handlers, docs/contracts.md §5); dev mock only.
import { createHash, randomBytes } from "node:crypto";

export const T0 = Date.now();
const iso = (ms: number) => new Date(ms).toISOString();
const ago = (s: number) => iso(T0 - s * 1000);
const sha = (s: string) => createHash("sha256").update(s).digest("hex");
const b64 = (s: string) => createHash("sha256").update(s).digest("base64").replace(/=+$/, "");

export const system = {
  version: "1.0.0",
  ssh_host: "ferret.example.com",
  jump_suffix: ".ferret",
  public_url: "https://ferret.example.com",
  providers: [{ id: "corp", name: "Example SSO" }],
  local_login: true,
  passkey_login: true,
  setup_required: false,
};

export interface MockUser { id: string; name: string; email?: string; display_name?: string; status: string; source: string; created_at: string; last_sso_at?: string; break_glass: boolean; roles: string[]; groups: string[] }
export interface MockGroup { id: string; name: string; source: string; idp_ref?: string; members: string[]; roles: string[]; managed_by: string }
export const users: MockUser[] = [
  { id: "u_alice", name: "alice", email: "alice@example.com", display_name: "Alice Example", status: "active", source: "oidc:corp", created_at: ago(86400 * 200), last_sso_at: ago(360), break_glass: false, roles: ["admin"], groups: ["sre", "oncall", "db-owners"] },
  { id: "u_bob", name: "bob", email: "bob@example.com", display_name: "Bob Example", status: "active", source: "oidc:corp", created_at: ago(86400 * 150), last_sso_at: ago(7500), break_glass: false, roles: ["user"], groups: ["developers"] },
  { id: "u_carol", name: "carol", email: "carol@example.com", display_name: "Carol Example", status: "active", source: "oidc:corp", created_at: ago(86400 * 120), last_sso_at: ago(1080), break_glass: false, roles: ["auditor"], groups: ["auditors"] },
  { id: "u_dave", name: "dave", email: "dave@example.com", status: "active", source: "oidc:corp", created_at: ago(86400 * 40), last_sso_at: ago(1260), break_glass: false, roles: ["user"], groups: ["contractors"] },
  { id: "u_erin", name: "erin", email: "erin@example.com", status: "active", source: "oidc:corp", created_at: ago(86400 * 20), last_sso_at: ago(3000), break_glass: false, roles: ["user"], groups: ["developers", "sre"] },
  { id: "u_breakglass", name: "breakglass", status: "active", source: "local", created_at: ago(86400 * 300), break_glass: true, roles: ["admin"], groups: [] },
  { id: "u_frank", name: "frank", email: "frank@example.com", status: "disabled", source: "oidc:corp", created_at: ago(86400 * 400), break_glass: false, roles: ["user"], groups: [] },
];

export const groups: MockGroup[] = [
  { id: "g_sre", name: "sre", source: "idp", idp_ref: "corp:sre", members: ["u_alice", "u_erin"], roles: [], managed_by: "ui" },
  { id: "g_oncall", name: "oncall", source: "idp", idp_ref: "corp:oncall", members: ["u_alice"], roles: [], managed_by: "ui" },
  { id: "g_dbowners", name: "db-owners", source: "idp", idp_ref: "corp:db-owners", members: ["u_alice"], roles: [], managed_by: "ui" },
  { id: "g_dev", name: "developers", source: "idp", idp_ref: "corp:developers", members: ["u_bob", "u_erin"], roles: [], managed_by: "ui" },
  { id: "g_aud", name: "auditors", source: "idp", idp_ref: "corp:auditors", members: ["u_carol"], roles: ["auditor"], managed_by: "ui" },
  { id: "g_con", name: "contractors", source: "local", members: ["u_dave"], roles: [], managed_by: "ui" },
];

const fp = (n: string) => "SHA256:" + b64("hostkey-" + n).slice(0, 43);
export const targets = [
  { id: "t_db01", name: "db01", address: "192.0.2.11", port: 22, tags: { env: "prod", role: "db" }, auth: "ferret-ca", host_key_pins: [fp("db01")], description: "Primary PostgreSQL", enabled: true, managed_by: "ui", created_at: ago(86400 * 160), updated_at: ago(86400 * 3) },
  { id: "t_db02", name: "db02", address: "192.0.2.12", port: 22, tags: { env: "prod", role: "db" }, auth: "ferret-ca", host_key_pins: [fp("db02")], description: "PostgreSQL replica", enabled: true, managed_by: "ui", created_at: ago(86400 * 160), updated_at: ago(86400 * 30) },
  { id: "t_cobalt", name: "cobalt", address: "192.0.2.21", port: 22, tags: { env: "prod", role: "web" }, auth: "ferret-ca", host_key_pins: [fp("cobalt")], enabled: true, managed_by: "file", created_at: ago(86400 * 90), updated_at: ago(86400 * 9) },
  { id: "t_hydra", name: "hydra", address: "192.0.2.31", port: 22, tags: { env: "staging", role: "k8s" }, auth: "key", host_key_pins: [fp("hydra")], enabled: true, managed_by: "ui", created_at: ago(86400 * 70), updated_at: ago(86400 * 1) },
  { id: "t_runner", name: "build-runner", address: "192.0.2.41", port: 2222, tags: { env: "ci" }, auth: "ferret-ca", host_key_pins: [] as string[], enabled: true, managed_by: "ui", created_at: ago(86400 * 10), updated_at: ago(86400 * 10) },
  { id: "t_ledger", name: "ledger", address: "192.0.2.51", port: 22, tags: { env: "prod", role: "db", pci: "" }, auth: "ferret-ca", host_key_pins: [fp("ledger")], description: "Payments ledger", enabled: true, managed_by: "ui", created_at: ago(86400 * 200), updated_at: ago(86400 * 60) },
];

export function randomart(seed: string): string {
  const hex = sha(seed) + sha(seed + "2");
  const W = 17, H = 9;
  const g = Array.from({ length: H }, () => Array(W).fill(0) as number[]);
  let x = 8, y = 4;
  const sym = " .o+=*BOX@%&#/^";
  for (let i = 0; i < 32; i++) {
    let b = parseInt(hex.substr(i * 2, 2), 16);
    for (let k = 0; k < 4; k++) {
      x = Math.max(0, Math.min(W - 1, x + (b & 1 ? 1 : -1)));
      y = Math.max(0, Math.min(H - 1, y + (b & 2 ? 1 : -1)));
      g[y]![x]!++;
      b >>= 2;
    }
  }
  const rows = g.map((r, yy) => "|" + r.map((c, xx) => (xx === 8 && yy === 4 ? "S" : xx === x && yy === y ? "E" : sym[Math.min(c, sym.length - 1)])).join("") + "|");
  return ["+--[ED25519 256]--+", ...rows, "+----[SHA256]-----+"].join("\n");
}
export const fingerprint = fp;

export const policies = [
  { id: "p_prod_db", name: "prod-db-oncall", description: "On-call SREs on production databases", priority: 100, effect: "allow", subjects: { groups: ["sre"] }, targets: { tags: { env: "prod", role: "db" } }, logins: ["root", "postgres"], permissions: { shell: true, exec: true, sftp: true, local_forward: ["127.0.0.1:5432"], remote_forward: false, agent_forward: false }, conditions: { source_cidrs: ["198.51.100.0/24", "192.0.2.0/24"], require_acr: "mfa", time: { tz: "UTC", windows: ["* 06:00-23:00"] }, max_session: "4h", idle_timeout: "30m" }, recording: { mode: "full", capture_input: false, capture_exec_output: 1048576 }, enabled: true, managed_by: "ui", created_at: ago(86400 * 100), updated_at: ago(86400 * 2) },
  { id: "p_prod_web", name: "prod-web-sre", priority: 90, effect: "allow", subjects: { groups: ["sre"] }, targets: { tags: { env: "prod", role: "web" } }, logins: ["root", "deploy"], permissions: { shell: true, exec: true, sftp: true, remote_forward: false, agent_forward: false }, conditions: { require_acr: "mfa" }, recording: { mode: "full", capture_input: false, capture_exec_output: 1048576 }, enabled: true, managed_by: "file" },
  { id: "p_pci", name: "pci-ledger", description: "Ledger access needs a second person", priority: 80, effect: "allow", subjects: { groups: ["sre", "contractors"] }, targets: { tags: { pci: "*" } }, logins: ["readonly", "root"], permissions: { shell: true, exec: false, sftp: false, remote_forward: false, agent_forward: false }, conditions: { require_acr: "mfa", require_approval: { approvers: { groups: ["db-owners"] }, max_duration: "2h", count: 1 }, require_confirm: true, require_audit_delivery: true }, recording: { mode: "full", capture_input: true, capture_exec_output: 1048576 }, enabled: true, managed_by: "ui" },
  { id: "p_staging", name: "staging-dev", priority: 50, effect: "allow", subjects: { groups: ["developers", "sre"] }, targets: { tags: { env: "staging" } }, logins: ["deploy", "ubuntu"], permissions: { shell: true, exec: true, sftp: true, local_forward: ["*:8443"], remote_forward: false, agent_forward: true }, conditions: {}, recording: { mode: "full", capture_input: false, capture_exec_output: 0 }, enabled: true, managed_by: "ui" },
  { id: "p_ci", name: "ci-runners", priority: 40, effect: "allow", subjects: { groups: ["developers"] }, targets: { names: ["build-runner"] }, logins: ["ubuntu", "deploy"], permissions: { shell: true, exec: true, sftp: true, remote_forward: false, agent_forward: false }, conditions: { disallow_browser_login: false }, recording: { mode: "metadata", capture_input: false, capture_exec_output: 0 }, enabled: true, managed_by: "ui" },
  { id: "p_deny_root_ci", name: "no-root-on-ci", priority: 200, effect: "deny", subjects: { roles: ["user"] }, targets: { names: ["build-runner"] }, logins: ["root"], permissions: { shell: false, exec: false, sftp: false, remote_forward: false, agent_forward: false }, conditions: {}, recording: { mode: "full", capture_input: false, capture_exec_output: 0 }, enabled: true, managed_by: "ui" },
];

export function myTargets() {
  return targets.map((t) => {
    const pol = t.name === "ledger" ? "pci-ledger" : t.tags.env === "staging" ? "staging-dev" : t.name === "build-runner" ? "ci-runners" : t.tags.role === "web" ? "prod-web-sre" : "prod-db-oncall";
    const logins = t.name === "ledger" ? ["readonly", "root"] : t.tags.role === "db" ? ["root", "postgres"] : t.tags.role === "web" ? ["deploy", "root"] : ["deploy", "ubuntu"];
    return {
      target: { id: t.id, name: t.name, description: t.description, tags: t.tags },
      logins,
      access: t.name === "ledger" ? "approval" : t.name === "cobalt" ? "mfa" : "allowed",
      policy: pol,
      ssh_command: `ssh -l ${logins[0]}@${t.name} ferret.example.com`,
      jump_command: `ssh -J ferret.example.com ${logins[0]}@${t.name}`,
      grant_until: t.name === "db02" ? iso(T0 + 5400_000) : undefined,
    };
  });
}

export const requests = [
  { id: "r_1", user_id: "u_dave", user_name: "dave", target_id: "t_ledger", target_name: "ledger", login: "root", reason: "INC-2291 reconcile job stuck, need to restart ledger-sync and check the lock table.", duration: "2h0m0s", policy: "pci-ledger", status: "pending", approvals: [], required: 1, created_at: ago(1320) },
  { id: "r_2", user_id: "u_erin", user_name: "erin", target_id: "t_db01", target_name: "db01", login: "postgres", reason: "Vacuum the events table after the migration", duration: "1h0m0s", policy: "pci-ledger", status: "pending", approvals: [], required: 2, created_at: ago(300) },
  { id: "r_3", user_id: "u_dave", user_name: "dave", target_id: "t_ledger", target_name: "ledger", login: "readonly", reason: "Month-end report check", duration: "2h0m0s", policy: "pci-ledger", status: "approved", approvals: [{ user_id: "u_alice", user_name: "alice", decision: "approved", at: ago(15000) }], required: 1, created_at: ago(15600), decided_at: ago(15000), grant_id: "gr_1" },
  { id: "r_4", user_id: "u_bob", user_name: "bob", target_id: "t_db02", target_name: "db02", login: "postgres", reason: "Look at slow query", duration: "1h0m0s", policy: "pci-ledger", status: "denied", approvals: [{ user_id: "u_alice", user_name: "alice", decision: "denied", comment: "Use the read replica dashboard", at: ago(30000) }], required: 1, created_at: ago(31000), decided_at: ago(30000) },
  { id: "r_5", user_id: "u_dave", user_name: "dave", target_id: "t_ledger", target_name: "ledger", login: "root", reason: "Rotate TLS cert", duration: "30m0s", policy: "pci-ledger", status: "expired", approvals: [], required: 1, created_at: ago(90000) },
];
export const myRequests = [
  { id: "r_10", user_id: "u_alice", user_name: "alice", target_id: "t_ledger", target_name: "ledger", login: "root", reason: "Check replication lag after failover", duration: "1h0m0s", policy: "pci-ledger", status: "pending", approvals: [], required: 1, created_at: ago(600) },
  { id: "r_11", user_id: "u_alice", user_name: "alice", target_id: "t_ledger", target_name: "ledger", login: "readonly", reason: "Quarterly access review", duration: "2h0m0s", policy: "pci-ledger", status: "approved", approvals: [{ user_id: "u_carol", user_name: "carol", decision: "approved", at: ago(86400 * 3) }], required: 1, created_at: ago(86400 * 3 + 600), decided_at: ago(86400 * 3), grant_id: "gr_9" },
];
export const grants = [
  { id: "gr_1", user_id: "u_dave", target_id: "t_ledger", login: "readonly", valid_from: ago(15000), valid_until: iso(T0 + 3600_000), source: "request", request_id: "r_3" },
  { id: "gr_2", user_id: "u_alice", target_id: "t_db02", login: "root", valid_from: ago(1800), valid_until: iso(T0 + 5400_000), source: "request" },
];

export const sessions = [
  { id: "s_8Kd4Vb", user_id: "u_alice", user_name: "alice", target_id: "t_db01", target_name: "db01", login: "root", client_ip: "198.51.100.7", client_version: "SSH-2.0-OpenSSH_9.9", via: "jump", policy: "prod-db-oncall", started_at: ago(190), recording_id: "rec_8Kd4Vb", live: true },
  { id: "s_2Mn7Rc", user_id: "u_erin", user_name: "erin", target_id: "t_runner", target_name: "build-runner", login: "ubuntu", client_ip: "192.0.2.50", client_version: "SSH-2.0-OpenSSH_9.6", via: "direct", policy: "ci-runners", started_at: ago(92), live: true },
  { id: "s_6Yr3Ke", user_id: "u_alice", user_name: "alice", target_id: "t_db02", target_name: "db02", login: "postgres", client_ip: "198.51.100.7", client_version: "ferret-web", via: "web", policy: "prod-db-oncall", started_at: ago(78), recording_id: "rec_6Yr3Ke", live: true },
  { id: "s_7Hc2Qm", user_id: "u_alice", user_name: "alice", target_id: "t_db01", target_name: "db01", login: "root", client_ip: "198.51.100.7", client_version: "SSH-2.0-OpenSSH_9.9", via: "jump", policy: "prod-db-oncall", started_at: ago(678), ended_at: ago(474), end_reason: "exit", recording_id: "rec_7Hc2Qm", live: false },
  { id: "s_9QwT1x", user_id: "u_bob", user_name: "bob", target_id: "t_hydra", target_name: "hydra", login: "deploy", client_ip: "203.0.113.24", client_version: "SSH-2.0-OpenSSH_9.6", via: "jump", policy: "staging-dev", started_at: ago(1359), ended_at: ago(402), end_reason: "exit", recording_id: "rec_9QwT1x", live: false },
  { id: "s_3Lp9Df", user_id: "u_erin", user_name: "erin", target_id: "t_runner", target_name: "build-runner", login: "ubuntu", client_ip: "192.0.2.50", client_version: "SSH-2.0-OpenSSH_9.6", via: "direct", policy: "ci-runners", started_at: ago(3148), ended_at: ago(3017), end_reason: "exit", live: false },
  { id: "s_1Cb8Nu", user_id: "u_alice", user_name: "alice", target_id: "t_cobalt", target_name: "cobalt", login: "root", client_ip: "198.51.100.7", client_version: "SSH-2.0-OpenSSH_9.9", via: "jump", policy: "prod-web-sre", started_at: ago(8986), ended_at: ago(8321), end_reason: "exit", recording_id: "rec_1Cb8Nu", live: false },
  { id: "s_4Gh6Ws", user_id: "u_dave", user_name: "dave", target_id: "t_ledger", target_name: "ledger", login: "readonly", client_ip: "203.0.113.80", client_version: "SSH-2.0-PuTTY_0.81", via: "direct", policy: "pci-ledger", started_at: ago(15420), ended_at: ago(12768), end_reason: "exit", recording_id: "rec_4Gh6Ws", live: false },
  { id: "s_2Xk7Lm", user_id: "u_dave", user_name: "dave", target_id: "t_ledger", target_name: "ledger", login: "root", client_ip: "203.0.113.80", client_version: "SSH-2.0-PuTTY_0.81", via: "direct", policy: "pci-ledger", started_at: ago(86400 * 1 + 7000), ended_at: ago(86400 + 1000), end_reason: "terminated by admin: grant expired", recording_id: "rec_2Xk7Lm", live: false },
];

/** A recorded session similar to the design prototype (pgbouncer maintenance). */
export function castFor(id: string): string {
  const F: [number, string][] = [];
  const out = (t: number, s: string) => F.push([t, s]);
  const typ = (t: number, s: string, sp = 0.075) => {
    [...s].forEach((ch, i) => out(t + i * sp, ch));
    return t + s.length * sp + 0.1;
  };
  const PR = "\x1b[32mroot@db01\x1b[0m:~# ";
  out(0, "Welcome to Ubuntu 24.04.1 LTS (GNU/Linux 6.8.0-49-generic x86_64)\r\n");
  out(0.05, `\x1b[38;5;147mFerret\x1b[0m\x1b[2m · session ${id} is recorded · policy prod-db-oncall\x1b[0m\r\n\r\n`);
  out(0.6, PR);
  let t = typ(1.4, "uptime");
  out(t + 0.2, "\r\n 14:21:14 up 41 days,  3:07,  1 user,  load average: 0.42, 0.37, 0.31\r\n");
  out(2.9, PR);
  t = typ(3.6, 'sudo -u postgres psql -c "select count(*) from pg_stat_activity;"', 0.06);
  out(t + 0.8, "\r\n count \r\n-------\r\n   392\r\n(1 row)\r\n\r\n");
  out(t + 0.9, PR);
  t = typ(t + 4, "grep max_client_conn /etc/pgbouncer/pgbouncer.ini");
  out(t + 0.2, "\r\nmax_client_conn = 400\r\n");
  out(t + 0.3, PR);
  t = typ(44, "grep max_client_conn /etc/pgbouncer/pgbouncer.ini");
  out(t + 0.2, "\r\nmax_client_conn = 800\r\n");
  out(t + 0.3, PR);
  t = typ(70, "systemctl restart pgbouncer");
  out(t + 1.4, "\r\n");
  out(t + 1.45, PR);
  t = typ(78, "systemctl status pgbouncer --no-pager | head -3", 0.06);
  out(t + 0.5, "\r\n\x1b[32m●\x1b[0m pgbouncer.service - connection pooler for PostgreSQL\r\n     Loaded: loaded (/usr/lib/systemd/system/pgbouncer.service; enabled)\r\n     Active: \x1b[32mactive (running)\x1b[0m since Sat 2026-11-28 14:22:24 UTC; 9s ago\r\n");
  out(t + 0.6, PR);
  t = typ(150, "journalctl -u pgbouncer -n 3 --no-pager -o cat", 0.06);
  out(t + 0.6, "\r\nkernel file descriptor limit: 65536 (hard: 524288); max_client_conn: 800\r\nlistening on 127.0.0.1:6432\r\nprocess up: PgBouncer 1.23.1, libevent 2.1.12-stable\r\n");
  out(t + 0.7, PR);
  t = typ(201, "exit");
  out(t + 0.3, "\r\nlogout\r\n");
  out(t + 0.5, "\x1b[2mConnection to db01 closed.\x1b[0m\r\n");
  F.sort((a, b) => a[0] - b[0]);
  const header = { version: 2, width: 100, height: 26, timestamp: Math.floor((T0 - 678_000) / 1000), idle_time_limit: 2, env: { TERM: "xterm-256color", SHELL: "/bin/bash" } };
  return [JSON.stringify(header), ...F.map(([tt, s]) => JSON.stringify([Number(tt.toFixed(3)), "o", s]))].join("\n") + "\n";
}

export function eventsFor(): string {
  return [
    { t: 0, kind: "channel.opened", data: { channel: "shell", pty: "xterm-256color 100×26" } },
    { t: 38.2, kind: "channel.opened", data: { channel: "sftp" } },
    { t: 41.4, kind: "sftp.op", data: { op: "upload", path: "/etc/pgbouncer/pgbouncer.ini", bytes_written: 2150, outcome: "success" } },
    { t: 72, kind: "forward.opened", data: { dest: "127.0.0.1:5432" } },
    { t: 120, kind: "recording.checkpoint", data: { chunk: 1 } },
    { t: 204, kind: "exit", data: { kind: "exit-status", status: 0 } },
  ]
    .map((x) => JSON.stringify(x))
    .join("\n");
}

// ---------- audit chain ----------
export interface Ev {
  seq: number; id: string; ts: string; type: string; severity: string;
  actor: { kind: string; id?: string; name?: string; ip?: string; auth?: string };
  subject?: { kind: string; id?: string; name?: string; login?: string };
  session?: string; outcome?: string; data?: Record<string, unknown>;
  epoch: number; prev: string; hash: string; seal: string;
}
export const chain: Ev[] = [];
export const checkpoints: { seq: number; hash: string; ts: string; epoch: number; key_id: string; signature: string; delivered: Record<string, boolean>; tsa?: { url: string; time: string; token: string } }[] = [];
const FIRST = 43_301;
const EPOCH0 = 1300;

type Tpl = [string, string, Ev["actor"], Ev["subject"] | undefined, Record<string, unknown>, string?, string?];
const alice = { kind: "user", id: "u_alice", name: "alice", ip: "198.51.100.7", auth: "oidc" };
const bob = { kind: "user", id: "u_bob", name: "bob", ip: "203.0.113.24", auth: "cert" };
const carol = { kind: "user", id: "u_carol", name: "carol", ip: "198.51.100.33", auth: "passkey" };
const dave = { kind: "user", id: "u_dave", name: "dave", ip: "203.0.113.80", auth: "cert" };
const erin = { kind: "user", id: "u_erin", name: "erin", ip: "192.0.2.50", auth: "cert" };
const sys = { kind: "system", name: "ferret" };
const anon = { kind: "anonymous", ip: "192.0.2.201" };
const tgt = (name: string, login?: string) => ({ kind: "target", name, login });
const TPL: Tpl[] = [
  ["session.started", "info", bob, tgt("hydra", "deploy"), { policy: "staging-dev" }, "success", "s_9QwT1x"],
  ["channel.opened", "info", bob, tgt("hydra", "deploy"), { channel: "shell" }, "success", "s_9QwT1x"],
  ["request.created", "notice", dave, tgt("ledger", "root"), { reason: "INC-2291 reconcile job stuck", duration: "2h" }, "pending"],
  ["forward.opened", "info", bob, tgt("hydra", "deploy"), { dest: "127.0.0.1:8443" }, "success", "s_9QwT1x"],
  ["auth.success", "info", carol, { kind: "user", name: "carol" }, { method: "passkey", provider: "corp" }, "success"],
  ["recording.viewed", "notice", carol, { kind: "recording", name: "s_3Lp9Df" }, {}, "success"],
  ["policy.changed", "notice", alice, { kind: "policy", name: "prod-db-oncall" }, { before: { source_cidrs: ["198.51.100.0/24"] }, after: { source_cidrs: ["198.51.100.0/24", "192.0.2.0/24"] } }, "success"],
  ["sftp.op", "info", alice, tgt("db01", "root"), { op: "upload", path: "/etc/pgbouncer/pgbouncer.ini", bytes: 2150 }, "success", "s_7Hc2Qm"],
  ["forward.opened", "info", alice, tgt("db01", "root"), { dest: "127.0.0.1:5432" }, "success", "s_7Hc2Qm"],
  ["session.ended", "info", alice, tgt("db01", "root"), { reason: "exit", duration: "3m24s" }, "success", "s_7Hc2Qm"],
  ["recording.sealed", "info", sys, { kind: "recording", name: "rec_7Hc2Qm" }, { head: "9f3c1ae2", chunks: 2 }, "success", "s_7Hc2Qm"],
  ["seal.rotated", "info", sys, { kind: "key", name: "seal" }, { reason: "epoch" }, "success"],
  ["session.ended", "info", bob, tgt("hydra", "deploy"), { reason: "exit" }, "success", "s_9QwT1x"],
  ["audit.sink.lag", "warning", sys, { kind: "sink", name: "webhook" }, { error: "HTTP 503 · attempt 1 of 10" }, "failure"],
  ["auth.failure", "warning", anon, { kind: "user", name: "admin" }, { method: "password", reason: "wrong password" }, "failure"],
  ["auth.failure", "high", anon, { kind: "user", name: "admin" }, { method: "password", reason: "rate limited" }, "denied"],
  ["auth.approval", "info", alice, tgt("db01", "root"), { method: "browser", code: "T4P-9ZL" }, "success"],
  ["cert.issued", "info", sys, { kind: "user", name: "alice" }, { kind: "target", principal: "root", serial: "0x3f1a9c02" }, "success"],
  ["session.started", "info", alice, tgt("db01", "root"), { policy: "prod-db-oncall" }, "success", "s_8Kd4Vb"],
  ["channel.opened", "info", alice, tgt("db01", "root"), { channel: "shell" }, "success", "s_8Kd4Vb"],
  ["session.started", "info", erin, tgt("build-runner", "ubuntu"), { policy: "ci-runners" }, "success", "s_2Mn7Rc"],
  ["exec", "info", erin, tgt("build-runner", "ubuntu"), { command: "systemctl status runner" }, "success", "s_2Mn7Rc"],
  ["policy.decision", "notice", bob, tgt("db01", "postgres"), { reason: "no rule allows postgres@db01 for bob" }, "denied"],
  ["target.changed", "notice", alice, { kind: "target", name: "hydra" }, { before: { address: "192.0.2.30" }, after: { address: "192.0.2.31" } }, "success"],
  ["hostkey.pinned", "notice", alice, { kind: "target", name: "build-runner" }, { fingerprint: fingerprint("build-runner") }, "success"],
];

function seal(prevSeal: string, hash: string, epoch: number) {
  return sha(`seal:${epoch}:${prevSeal}:${hash}`);
}

export function appendEvent(tpl: Tpl, ts: number): Ev {
  const prev = chain.length ? chain[chain.length - 1]! : null;
  const seq = prev ? prev.seq + 1 : FIRST;
  const epoch = EPOCH0 + Math.floor((ts - (T0 - 86400_000 * 2)) / 900_000);
  const [type, severity, actor, subject, data, outcome, session] = tpl;
  const body = { seq, ts: iso(ts), type, severity, actor, subject, session, outcome, data, epoch, prev: prev?.hash ?? sha("genesis") };
  const hash = sha(JSON.stringify(body));
  const e: Ev = { ...body, id: "ev_" + sha(String(seq)).slice(0, 12), hash, seal: seal(prev?.seal ?? "", hash, epoch) } as Ev;
  chain.push(e);
  if ((seq - FIRST + 1) % 100 === 0) {
    checkpoints.push({ seq, hash, ts: iso(ts + 4000), epoch, key_id: "ferret-audit-2026", signature: createHash("sha512").update("sig" + hash).digest("base64"), delivered: { syslog: true, s3: true, webhook: seq < FIRST + 4700 }, tsa: seq % 500 === 99 ? { url: "https://tsa.example.com", time: iso(ts + 5000), token: randomBytes(16).toString("base64") } : undefined });
    appendEvent(["audit.checkpoint", "info", { kind: "system", name: "ferret" }, { kind: "key", name: "ferret-audit-2026" }, { range: `${seq - 99}–${seq}`, kind: "Ed25519" }, "success"], ts + 4000);
  }
  return e;
}

// ~4 900 events over the last two days, the last 25 from the template list
(function seed() {
  const n = 4900;
  const fillers: Tpl[] = TPL.filter((x) => !["auth.failure", "policy.decision"].includes(x[0]));
  for (let i = 0; i < n - TPL.length; i++) appendEvent(fillers[i % fillers.length]!, T0 - 86400_000 * 2 + i * 34_000);
  TPL.forEach((tpl, i) => appendEvent(tpl, T0 - (TPL.length - i) * 24_000));
})();

export const LIVE_FEED: Tpl[] = [
  ["channel.opened", "info", alice, tgt("db02", "postgres"), { channel: "shell", via: "browser" }, "success", "s_6Yr3Ke"],
  ["sftp.op", "info", erin, tgt("build-runner", "ubuntu"), { op: "download", path: "/var/log/runner/job-5521.log", bytes: 90112 }, "success", "s_2Mn7Rc"],
  ["auth.success", "info", bob, { kind: "user", name: "bob" }, { method: "oidc", provider: "corp" }, "success"],
  ["exec", "info", alice, tgt("db01", "root"), { command: "pg_isready" }, "success", "s_8Kd4Vb"],
  ["session.ended", "info", erin, tgt("build-runner", "ubuntu"), { reason: "exit" }, "success", "s_2Mn7Rc"],
];

export let lastVerify = { ok: true, full: true, from: FIRST, to: FIRST + 4890, checked: 4890, at: ago(45000), took_ns: 41_000_000_000 };
export function setLastVerify(v: typeof lastVerify) {
  lastVerify = v;
}
export const integrityState = { broken: false };

export function integrity() {
  const head = chain[chain.length - 1]!;
  const cp = checkpoints[checkpoints.length - 1] ?? null;
  return {
    head: { seq: head.seq, hash: head.hash, ts: head.ts },
    last_checkpoint: cp,
    seal_epoch: EPOCH0 + Math.floor((Date.now() - (T0 - 86400_000 * 2)) / 900_000),
    next_epoch_at: iso(Math.ceil((Date.now() + 1) / 900_000) * 900_000),
    seal_fingerprint: sha("K0").slice(0, 32),
    signing_key: createHash("sha256").update("signing").digest("base64"),
    last_verify: integrityState.broken ? { ...lastVerify, ok: false, broken_at: FIRST + 4791, error: "hash mismatch at seq 48 092" } : lastVerify,
    sinks: [
      { id: "syslog", kind: "syslog", name: "SIEM syslog", required: true, enabled: true, healthy: true, lag_events: 0, lag_seconds: 2, last_delivery: ago(2), detail: { endpoint: "siem.example.com:6514", transport: "RFC 5424 / TLS" } },
      { id: "s3", kind: "s3", name: "S3 Object Lock", required: true, enabled: true, healthy: true, lag_events: 13, lag_seconds: 260, last_delivery: ago(260), detail: { bucket: "ferret-audit-example", object_lock: "compliance · 400 days" } },
      { id: "webhook", kind: "webhook", name: "Webhook", required: false, enabled: true, healthy: false, lag_events: 27, lag_seconds: 410, last_delivery: ago(410), last_error: "HTTP 503 · retry 4 of 10 in 40 s", detail: { url: "https://hooks.example.com/ferret" } },
    ],
    delivery_healthy: true,
    broken: integrityState.broken,
    events_total: chain.length,
    oldest_seq: FIRST,
  };
}

export const settings: Record<string, unknown> = {
  "security.sso_only": false,
  "security.dual_control": true,
  "security.admins_view_recordings": false,
  "security.require_same_ip": false,
  "security.browser_login": true,
  "retention.recordings_days": 90,
  "retention.audit_days": 365,
  "audit.sinks": [
    { id: "syslog", kind: "syslog", name: "SIEM syslog", required: true, enabled: true, options: { address: "siem.example.com:6514", server_name: "siem.example.com", facility: 13 } },
    { id: "s3", kind: "s3", name: "S3 Object Lock", required: true, enabled: true, options: { endpoint: "s3.example.com", bucket: "ferret-audit-example", region: "eu-central-1", prefix: "audit/", mode: "COMPLIANCE", retention_days: 400, access_key: "AKIAEXAMPLE", secret_key_enc: "<redacted:sha256:4c1d0e9f22ab>" } },
    { id: "webhook", kind: "webhook", name: "Webhook", required: false, enabled: true, options: { url: "https://hooks.example.com/ferret", secret_enc: "<redacted:sha256:9a1b77c0d3e2>" } },
  ],
  "audit.tsa_url": "https://tsa.example.com",
  "notify.webhooks": [{ id: "wh_1", url: "https://hooks.example.com/ferret-alerts", secret_set: true, events: ["auth.breakglass", "audit.verify.result", "request.created"] }],
  "notify.ntfy": { url: "https://ntfy.example.com", topic: "ferret-alerts", token_set: true },
  "ssh.banner": "Authorized use only. Sessions are recorded.",
};

export interface MockProposal { id: string; key: string; change: { before: unknown; after: unknown; subject?: string; staff_changes?: { user_id: string; name: string; before: string[]; after: string[] }[] }; reason?: string; proposer_id: string; proposer_name: string; status: string; created_at: string; expires_at: string; decided_by?: string; decided_by_name?: string; decided_at?: string; comment?: string }
export const proposals: MockProposal[] = [
  { id: "dc_1", key: "retention.recordings_days", change: { before: 90, after: 30 }, proposer_id: "u_breakglass", proposer_name: "breakglass", created_at: ago(5400), expires_at: iso(T0 + 7 * 86400_000 - 5400_000), status: "pending", reason: "Storage nearly full" },
  { id: "dc_3", key: "user.roles:u_erin", change: { before: ["user"], after: ["admin", "user"], subject: "roles of user erin", staff_changes: [{ user_id: "u_erin", name: "erin", before: ["user"], after: ["admin", "user"] }] }, proposer_id: "u_breakglass", proposer_name: "breakglass", created_at: ago(2400), expires_at: iso(T0 + 7 * 86400_000 - 2400_000), status: "pending", reason: "On-call rotation" },
  { id: "dc_2", key: "security.admins_view_recordings", change: { before: false, after: true }, proposer_id: "u_alice", proposer_name: "alice", created_at: ago(900), expires_at: iso(T0 + 7 * 86400_000 - 900_000), status: "pending" },
];

export const ca = {
  user_ca: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleUserCAKeyForDocumentationOnly0001 ferret-user-ca",
  host_ca: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleHostCAKeyForDocumentationOnly0002 ferret-host-ca",
  target_ca: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleTargetCAKeyForDocumentationOnly003 ferret-target-ca",
  known_hosts_line: "@cert-authority *.ferret,ferret.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleHostCAKeyForDocumentationOnly0002",
};

export const idps = [
  {
    id: "corp", name: "Example SSO", issuer: "https://sso.example.com/realms/corp", client_id: "ferret", scopes: ["openid", "profile", "email", "groups"], groups_claim: "groups", username_claim: "preferred_username",
    group_map: { auditors: "auditors", sre: "sre", oncall: "oncall", "db-owners": "db-owners", developers: "developers" },
    role_map: { "ferret-admins": "admin", auditors: "auditor" },
    allowed_groups: [] as string[],
    auto_create: true,
  },
];

export const tickets = [
  { id: "tk_1", target_id: "t_hydra", login: "deploy", label: "Vendor support (Example Ltd)", valid_until: iso(T0 + 86400_000), uses_left: 1, created_by: "u_alice", created_at: ago(3600) },
  { id: "tk_2", target_id: "t_runner", login: "ubuntu", label: "Pen-test 2026-Q4", valid_until: iso(T0 + 3 * 86400_000), uses_left: 5, created_by: "u_alice", created_at: ago(86400) },
];

export const sshKeys = [
  { id: "k_1", user_id: "u_alice", fingerprint: "SHA256:" + b64("alice-laptop").slice(0, 43), public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleAliceLaptopKey alice@laptop", comment: "alice@laptop", created_at: ago(86400 * 90), sso_freshness_days: 14, last_used_at: ago(190) },
  { id: "k_2", user_id: "u_alice", fingerprint: "SHA256:" + b64("alice-yubikey").slice(0, 43), public_key: "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tExample alice@yubikey", comment: "alice@yubikey", created_at: ago(86400 * 30), expires_at: iso(T0 + 86400_000 * 335), last_used_at: ago(86400 * 2) },
];
export const mfa = [
  { id: "m_1", kind: "webauthn", name: "YubiKey 5C", created_at: ago(86400 * 120), last_used_at: ago(360) as string | null },
  { id: "m_2", kind: "webauthn", name: "MacBook Touch ID", created_at: ago(86400 * 60), last_used_at: ago(86400 * 4) as string | null },
];
export const tokens = [
  { id: "tok_1", user_id: "u_alice", name: "terraform", scopes: ["targets:write", "policies:write"], created_at: ago(86400 * 20), expires_at: iso(T0 + 86400_000 * 70), last_used_at: ago(7200) as string | null },
];
