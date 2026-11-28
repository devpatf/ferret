// Audit event categories (chips in the audit log) and short summaries, from internal/audit/event.go.
import type { AuditEvent } from "../api/types";

export type Category = "auth" | "session" | "transfer" | "config" | "integrity";
export const CATEGORIES: Record<Category, string[]> = {
  auth: ["auth.attempt", "auth.success", "auth.failure", "auth.breakglass", "auth.logout", "auth.approval", "cert.issued", "cert.revoked", "request.created", "request.decided", "grant.used", "grant.expired", "grant.revoked", "ticket.created", "ticket.used", "token.changed"],
  session: ["session.started", "session.ended", "session.terminated", "channel.opened", "channel.denied", "exec", "policy.decision", "recording.viewed", "session.watched", "recording.checkpoint", "recording.sealed"],
  transfer: ["sftp.op", "forward.opened", "forward.closed"],
  config: ["config.changed", "user.changed", "role.changed", "policy.changed", "target.changed", "hostkey.pinned", "hostkey.mismatch", "dualcontrol"],
  integrity: ["audit.checkpoint", "audit.exported", "audit.verify.result", "audit.sink.lag", "audit.retention.pruned", "seal.rotated", "key.rotated", "system.started", "system.stopped"],
};
export const CATEGORY_ORDER: Category[] = ["auth", "session", "transfer", "config", "integrity"];

export function categoryOf(type: string): Category {
  for (const c of CATEGORY_ORDER) if (CATEGORIES[c].includes(type)) return c;
  const p = type.split(".")[0];
  if (p === "auth" || p === "cert" || p === "request" || p === "grant" || p === "ticket" || p === "token") return "auth";
  if (p === "session" || p === "channel" || p === "recording") return "session";
  if (p === "sftp" || p === "forward") return "transfer";
  if (p === "audit" || p === "seal" || p === "key" || p === "system") return "integrity";
  return "config";
}

export function isSealType(type: string): boolean {
  return type === "audit.checkpoint" || type === "seal.rotated" || type === "recording.sealed" || type === "key.rotated";
}

export type EventTone = "err" | "warn" | "default";
export function eventTone(e: Pick<AuditEvent, "outcome" | "severity" | "type">): EventTone {
  if (e.outcome === "failure" || e.outcome === "denied" || e.severity === "critical" || e.severity === "high" || e.type === "hostkey.mismatch") return "err";
  if (e.severity === "warning" || e.outcome === "pending" || e.type === "audit.sink.lag") return "warn";
  return "default";
}

function str(v: unknown): string {
  if (v === undefined || v === null) return "";
  if (typeof v === "string") return v;
  if (typeof v === "number" || typeof v === "boolean") return String(v);
  return JSON.stringify(v);
}

export function subjectText(e: AuditEvent): string {
  const s = e.subject;
  if (!s) return "";
  if (s.login && s.name) return `${s.login}@${s.name}`;
  return s.name || s.id || s.kind;
}

/** One-line summary: subject plus the most telling data fields. */
export function summarize(e: AuditEvent): string {
  const parts: string[] = [];
  const subj = subjectText(e);
  if (subj) parts.push(subj);
  const d = e.data ?? {};
  for (const k of ["reason", "path", "op", "command", "dest", "channel", "method", "policy", "key", "provider", "kind", "count", "range", "error"]) {
    const v = str(d[k]);
    if (v && parts.length < 4) parts.push(v.length > 80 ? v.slice(0, 80) + "…" : v);
  }
  if (e.session && !parts.includes(e.session)) parts.push(e.session);
  return parts.join(" · ");
}

export function actorName(e: AuditEvent): string {
  return e.actor.name || e.actor.id || e.actor.kind;
}
