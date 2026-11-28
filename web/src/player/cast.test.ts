import { describe, expect, it } from "vitest";
import { advance, buildTimeline, indexAt, parseCast, parseMarkers, realToVirtual, segments, virtualToReal } from "./cast";

const CAST = [
  JSON.stringify({ version: 2, width: 80, height: 24, idle_time_limit: 2 }),
  JSON.stringify([0.5, "o", "a"]),
  JSON.stringify([1.0, "o", "b"]),
  JSON.stringify([11.0, "o", "c"]), // 10 s idle gap
  JSON.stringify([11.5, "r", "100x30"]),
  JSON.stringify([12.0, "o", "d"]),
  '[12.5, "o", "trunc', // truncated line is ignored
].join("\n");

describe("parseCast", () => {
  it("reads header and events and ignores a truncated tail", () => {
    const c = parseCast(CAST);
    expect(c.header.width).toBe(80);
    expect(c.header.idle_time_limit).toBe(2);
    expect(c.events).toHaveLength(5);
    expect(c.events[2]).toEqual({ t: 11, code: "o", data: "c" });
  });
  it("tolerates a missing header", () => {
    const c = parseCast('[0.1,"o","x"]');
    expect(c.header.width).toBe(80);
    expect(c.events).toHaveLength(1);
  });
});

describe("timeline", () => {
  const c = parseCast(CAST);
  it("compresses idle gaps to the limit", () => {
    const tl = buildTimeline(c.events, 2);
    expect(tl.vt).toEqual([0.5, 1, 3, 3.5, 4]);
    expect(tl.duration).toBe(4);
    expect(tl.realDuration).toBe(12);
  });
  it("keeps real time without a limit", () => {
    const tl = buildTimeline(c.events);
    expect(tl.duration).toBe(12);
  });
  it("adds the tail up to the real end", () => {
    const tl = buildTimeline(c.events, 2, 20);
    expect(tl.duration).toBe(6);
  });
  it("finds the event index for a time", () => {
    const tl = buildTimeline(c.events, 2);
    expect(indexAt(tl, 0)).toBe(0);
    expect(indexAt(tl, 0.5)).toBe(1);
    expect(indexAt(tl, 2.9)).toBe(2);
    expect(indexAt(tl, 3)).toBe(3);
    expect(indexAt(tl, 100)).toBe(5);
  });
  it("maps real offsets into compressed time and back", () => {
    const tl = buildTimeline(c.events, 2);
    expect(realToVirtual(tl, 1)).toBe(1);
    expect(realToVirtual(tl, 5)).toBe(3); // inside the idle gap: clamped to the next event
    expect(realToVirtual(tl, 11.5)).toBe(3.5);
    expect(virtualToReal(tl, 3.5)).toBe(11.5);
    expect(virtualToReal(tl, 0.2)).toBe(0.2);
  });
  it("splits output at resize events", () => {
    const tl = buildTimeline(c.events, 2);
    expect(segments(tl, 0, 5)).toEqual([
      { kind: "out", data: "abc" },
      { kind: "resize", cols: 100, rows: 30 },
      { kind: "out", data: "d" },
    ]);
  });
  it("advances with speed and clamps", () => {
    expect(advance(1, 500, 2, 10)).toBe(2);
    expect(advance(9.5, 1000, 8, 10)).toBe(10);
    expect(advance(0, -100, 1, 10)).toBe(0);
  });
});

describe("parseMarkers", () => {
  it("accepts several line shapes", () => {
    const m = parseMarkers(
      [
        JSON.stringify({ t: 4, kind: "sftp.op", data: { path: "/etc/x" } }),
        JSON.stringify({ time: 1, type: "channel.opened", channel: "shell" }),
        JSON.stringify([2, "forward.opened", { dest: "127.0.0.1:5432" }]),
        "garbage",
      ].join("\n"),
    );
    expect(m.map((x) => x.kind)).toEqual(["channel.opened", "forward.opened", "sftp.op"]);
    expect(m[0]!.data).toEqual({ channel: "shell" });
  });
});
