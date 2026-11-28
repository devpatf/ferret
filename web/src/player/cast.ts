// asciicast v2 parsing and the player's time logic (idle skipping, seek index, markers).
// https://docs.asciinema.org/manual/asciicast/v2/

export interface CastHeader {
  version: number;
  width: number;
  height: number;
  timestamp?: number;
  idle_time_limit?: number;
  title?: string;
  env?: Record<string, string>;
}
export type CastCode = "o" | "i" | "r" | "m";
export interface CastEvent {
  /** real offset in seconds from the start */
  t: number;
  code: CastCode | string;
  data: string;
}
export interface Cast {
  header: CastHeader;
  events: CastEvent[];
}

export function parseCast(text: string): Cast {
  const lines = text.split("\n");
  let header: CastHeader | null = null;
  const events: CastEvent[] = [];
  for (const raw of lines) {
    const line = raw.trim();
    if (!line) continue;
    let v: unknown;
    try {
      v = JSON.parse(line);
    } catch {
      continue; // tolerate a truncated last line of a live/partial recording
    }
    if (!header) {
      if (v && typeof v === "object" && !Array.isArray(v)) {
        header = v as CastHeader;
        continue;
      }
      header = { version: 2, width: 80, height: 24 };
    }
    if (Array.isArray(v) && v.length >= 3 && typeof v[0] === "number") events.push({ t: v[0], code: String(v[1]), data: String(v[2]) });
  }
  // Concatenated chunks are ordered; keep the sort stable just in case.
  events.sort((a, b) => a.t - b.t);
  return { header: header ?? { version: 2, width: 80, height: 24 }, events };
}

/**
 * Timeline with idle compression: any gap longer than `idleLimit` seconds is shortened to
 * `idleLimit`. `vt[i]` is the virtual (playback) time of event i.
 */
export interface Timeline {
  events: CastEvent[];
  vt: number[];
  /** virtual duration */
  duration: number;
  /** real duration */
  realDuration: number;
  idleLimit: number;
}

export function buildTimeline(events: CastEvent[], idleLimit = Infinity, realEnd?: number): Timeline {
  const vt: number[] = new Array(events.length);
  let prevReal = 0;
  let v = 0;
  for (let i = 0; i < events.length; i++) {
    const e = events[i]!;
    const gap = Math.max(0, e.t - prevReal);
    v += Math.min(gap, idleLimit);
    vt[i] = v;
    prevReal = e.t;
  }
  const lastReal = events.length ? events[events.length - 1]!.t : 0;
  const tail = realEnd !== undefined && realEnd > lastReal ? Math.min(realEnd - lastReal, idleLimit) : 0;
  return { events, vt, duration: v + tail, realDuration: Math.max(lastReal, realEnd ?? 0), idleLimit };
}

/** Number of events with vt <= t (binary search). */
export function indexAt(tl: Timeline, t: number): number {
  let lo = 0;
  let hi = tl.vt.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if ((tl.vt[mid] ?? 0) <= t) lo = mid + 1;
    else hi = mid;
  }
  return lo;
}

/** Maps a real offset (markers, search hits) to virtual time. */
export function realToVirtual(tl: Timeline, real: number): number {
  const ev = tl.events;
  if (!ev.length) return 0;
  // last event at or before `real`
  let lo = 0;
  let hi = ev.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (ev[mid]!.t <= real) lo = mid + 1;
    else hi = mid;
  }
  const i = lo - 1;
  if (i < 0) return Math.min(real, tl.idleLimit);
  const base = tl.vt[i]!;
  const nextReal = ev[i + 1]?.t;
  const extra = real - ev[i]!.t;
  if (nextReal === undefined) return Math.min(tl.duration, base + Math.min(extra, tl.idleLimit));
  const nextV = tl.vt[i + 1]!;
  return Math.min(nextV, base + Math.min(extra, tl.idleLimit));
}

export function virtualToReal(tl: Timeline, v: number): number {
  const i = indexAt(tl, v) - 1;
  if (i < 0) return v;
  return tl.events[i]!.t + (v - tl.vt[i]!);
}

/** Output (and resizes) between two event indices, for incremental or full replay. */
export function collect(tl: Timeline, from: number, to: number): { out: string; resize?: { cols: number; rows: number } } {
  let out = "";
  let resize: { cols: number; rows: number } | undefined;
  for (let i = from; i < to; i++) {
    const e = tl.events[i]!;
    if (e.code === "o") out += e.data;
    else if (e.code === "r") {
      const m = /^(\d+)x(\d+)$/.exec(e.data);
      if (m) {
        resize = { cols: Number(m[1]), rows: Number(m[2]) };
        // A resize in the middle splits the stream: output before it is flushed by the caller.
      }
    }
  }
  return { out, resize };
}

/** Segments [from,to) at resize boundaries so the terminal is resized at the right point. */
export function segments(tl: Timeline, from: number, to: number): ({ kind: "out"; data: string } | { kind: "resize"; cols: number; rows: number })[] {
  const segs: ({ kind: "out"; data: string } | { kind: "resize"; cols: number; rows: number })[] = [];
  let buf = "";
  for (let i = from; i < to; i++) {
    const e = tl.events[i]!;
    if (e.code === "o") buf += e.data;
    else if (e.code === "r") {
      const m = /^(\d+)x(\d+)$/.exec(e.data);
      if (m) {
        if (buf) segs.push({ kind: "out", data: buf });
        buf = "";
        segs.push({ kind: "resize", cols: Number(m[1]), rows: Number(m[2]) });
      }
    }
  }
  if (buf) segs.push({ kind: "out", data: buf });
  return segs;
}

/**
 * Side-track events (GET …/recording/events, events.jsonl): one JSON object per line,
 * {"t": <seconds since start>, "kind": "<audit type, e.g. exec, sftp.op, exit>", "data": {…}}
 * (internal/recording writer.Event). Other spellings are tolerated for older or foreign files.
 */
export interface Marker {
  t: number;
  kind: string;
  data: Record<string, unknown>;
}
export function parseMarkers(ndjson: string, startedAt?: number): Marker[] {
  const out: Marker[] = [];
  for (const raw of ndjson.split("\n")) {
    const line = raw.trim();
    if (!line) continue;
    let o: Record<string, unknown>;
    try {
      o = JSON.parse(line) as Record<string, unknown>;
    } catch {
      continue;
    }
    if (Array.isArray(o)) {
      const a = o as unknown[];
      out.push({ t: Number(a[0]) || 0, kind: String(a[1] ?? "event"), data: (a[2] as Record<string, unknown>) ?? {} });
      continue;
    }
    let t = Number(o.t ?? o.time ?? o.offset ?? o.at);
    if (!Number.isFinite(t) && typeof o.ts === "string" && startedAt) t = (Date.parse(o.ts) - startedAt) / 1000;
    if (!Number.isFinite(t)) t = 0;
    const kind = String(o.kind ?? o.type ?? o.event ?? "event");
    const data = (o.data && typeof o.data === "object" ? o.data : Object.fromEntries(Object.entries(o).filter(([k]) => !["t", "time", "offset", "at", "ts", "kind", "type", "event"].includes(k)))) as Record<string, unknown>;
    out.push({ t, kind, data });
  }
  return out.sort((a, b) => a.t - b.t);
}

/** Next playback time for a frame: dt (ms) × speed, clamped to [0, duration]. */
export function advance(cur: number, dtMs: number, speed: number, duration: number): number {
  return Math.min(duration, Math.max(0, cur + (dtMs / 1000) * speed));
}
