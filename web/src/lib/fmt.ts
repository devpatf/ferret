import { groupDigits } from "../i18n/format";
import { currentLocale, translate } from "../i18n";

export const sep = (n: number | undefined | null): string => (n === undefined || n === null ? "" : groupDigits(n));
export const seq = (n: number | undefined | null): string => (n === undefined || n === null ? "" : "#" + groupDigits(n));
const pad = (n: number) => String(n).padStart(2, "0");

/** Clock duration "m:ss" or "h:mm:ss" (player, live sessions, countdowns). */
export function clock(seconds: number): string {
  const s = Math.max(0, Math.floor(seconds));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const x = s % 60;
  return h ? `${h}:${pad(m)}:${pad(x)}` : `${m}:${pad(x)}`;
}

function toDate(v: string | number | Date): Date {
  return v instanceof Date ? v : new Date(v);
}

/** "14:24:36" in UTC. */
export function hms(v: string | number | Date): string {
  const d = toDate(v);
  if (Number.isNaN(d.getTime())) return "";
  return `${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())}`;
}

/** "2026-11-28" in UTC. */
export function ymd(v: string | number | Date): string {
  const d = toDate(v);
  if (Number.isNaN(d.getTime())) return "";
  return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())}`;
}

/** "2026-11-28 14:24" UTC, or just the time when it is today. */
export function when(v: string | number | Date | undefined | null, now = Date.now()): string {
  if (!v) return "";
  const d = toDate(v);
  if (Number.isNaN(d.getTime())) return "";
  if (ymd(d) === ymd(now)) return hms(d);
  return `${ymd(d)} ${hms(d).slice(0, 5)}`;
}

export function fullTime(v: string | number | Date | undefined | null): string {
  if (!v) return "";
  const d = toDate(v);
  if (Number.isNaN(d.getTime())) return "";
  return `${ymd(d)} ${hms(d)} UTC`;
}

/** Human duration: "3 min 24 s", "2 h 5 min", "41 s". */
export function humanDuration(seconds: number): string {
  const s = Math.max(0, Math.round(seconds));
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  const x = s % 60;
  if (d) return h ? `${d} d ${h} h` : `${d} d`;
  if (h) return m ? `${h} h ${m} min` : `${h} h`;
  if (m) return x ? `${m} min ${x} s` : `${m} min`;
  return `${x} s`;
}

/** "5 min ago" / "in 2 h" using Intl.RelativeTimeFormat in the current locale. */
export function relative(v: string | number | Date | undefined | null, now = Date.now()): string {
  if (!v) return "";
  const t = toDate(v).getTime();
  if (Number.isNaN(t)) return "";
  const diff = (t - now) / 1000;
  const abs = Math.abs(diff);
  const rtf = new Intl.RelativeTimeFormat(currentLocale(), { numeric: "auto" });
  if (abs < 45) return translate("time.justNow");
  if (abs < 3600) return rtf.format(Math.round(diff / 60), "minute");
  if (abs < 86400) return rtf.format(Math.round(diff / 3600), "hour");
  return rtf.format(Math.round(diff / 86400), "day");
}

export function bytes(n: number | undefined | null): string {
  if (n === undefined || n === null) return "";
  if (n < 1024) return `${n} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let v = n / 1024;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v < 10 ? v.toFixed(1) : Math.round(v)} ${units[i]}`;
}

/** Parses Go duration strings like "2h", "30m", "1h30m", "7d" to seconds. */
export function parseGoDuration(s: string | undefined | null): number {
  if (!s) return 0;
  let total = 0;
  const re = /(\d+(?:\.\d+)?)(ns|us|µs|ms|s|m|h|d)/g;
  let m: RegExpExecArray | null;
  let matched = false;
  while ((m = re.exec(s))) {
    matched = true;
    const v = parseFloat(m[1] ?? "0");
    const u = m[2];
    total += u === "d" ? v * 86400 : u === "h" ? v * 3600 : u === "m" ? v * 60 : u === "s" ? v : u === "ms" ? v / 1e3 : u === "ns" ? v / 1e9 : v / 1e6;
  }
  return matched ? total : 0;
}

export const initials = (name: string | undefined | null): string => {
  const n = (name ?? "?").trim();
  const parts = n.split(/[\s._-]+/).filter(Boolean);
  if (parts.length >= 2) return ((parts[0]?.[0] ?? "") + (parts[1]?.[0] ?? "")).toUpperCase();
  return n.slice(0, 2).toUpperCase();
};

/** Stable avatar tint index (0–4) from a name. */
export function avatarTint(name: string | undefined | null): number {
  let h = 0;
  for (const c of name ?? "") h = (h * 31 + c.charCodeAt(0)) >>> 0;
  return h % 5;
}
