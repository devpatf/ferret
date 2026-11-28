import type { Session } from "../../api/types";
import { IntegrityBadge } from "../../ui";
import type { TFunc } from "../../i18n";

export function viaLabel(via: string, t: TFunc): string {
  return via === "jump" ? "ProxyJump" : via === "web" ? t("sessions.viaWeb") : via === "direct" ? t("sessions.viaDirect") : via;
}

export function durationOf(s: Session, now = Date.now()): number {
  const start = new Date(s.started_at).getTime();
  const end = s.ended_at ? new Date(s.ended_at).getTime() : now;
  return Math.max(0, (end - start) / 1000);
}

export function RecordingBadge({ s, t }: { s: Session; t: TFunc }) {
  if (s.live) return <IntegrityBadge state="pending">{t("sessions.recording")}</IntegrityBadge>;
  if (!s.recording_id) return <IntegrityBadge state="unknown">{t("sessions.metadataOnly")}</IntegrityBadge>;
  if (s.end_reason && /terminat/i.test(s.end_reason)) return <IntegrityBadge state="pending">{t("sessions.sealedTerminated")}</IntegrityBadge>;
  return <IntegrityBadge state="sealed">{t("sessions.sealed")}</IntegrityBadge>;
}

const KIND_ICON: [RegExp, string, number][] = [
  [/^channel\.(opened|open)|shell|pty/, "term", 0],
  [/^exec/, "term", 0],
  [/sftp.*(upload|write|put)/, "upload", 2],
  [/sftp.*(download|read|get)/, "download", 1],
  [/^sftp/, "file", 1],
  [/^forward/, "fwd", 3],
  [/denied|failure|mismatch/, "x", 5],
  [/checkpoint|sealed/, "seal", 6],
  [/ended|closed|terminated|stop/, "stop", 4],
  [/resize/, "layers", 4],
];
export function kindStyle(kind: string): { icon: string; tone: number } {
  for (const [re, icon, tone] of KIND_ICON) if (re.test(kind)) return { icon, tone };
  return { icon: "dash", tone: 4 };
}

export function markerText(data: Record<string, unknown>): string {
  const pick = ["path", "command", "cmd", "channel", "dest", "op", "reason", "detail", "bytes", "size"];
  const out: string[] = [];
  for (const k of pick) if (data[k] !== undefined && data[k] !== null && data[k] !== "") out.push(String(data[k]));
  if (!out.length) {
    const s = JSON.stringify(data);
    return s === "{}" ? "" : s.slice(0, 120);
  }
  return out.join(" · ");
}
