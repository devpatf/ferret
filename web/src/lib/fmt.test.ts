import { describe, expect, it } from "vitest";
import { clock, humanDuration, initials, parseGoDuration, seq, when } from "./fmt";
import { cssColorToHex, oklchToHex } from "../term/color";
import { b64urlToBuf, bufToB64url } from "./webauthn";

describe("fmt", () => {
  it("formats clocks and durations", () => {
    expect(clock(204)).toBe("3:24");
    expect(clock(3725)).toBe("1:02:05");
    expect(humanDuration(204)).toBe("3 min 24 s");
    expect(humanDuration(7500)).toBe("2 h 5 min");
    expect(humanDuration(41)).toBe("41 s");
  });
  it("parses Go durations", () => {
    expect(parseGoDuration("2h0m0s")).toBe(7200);
    expect(parseGoDuration("1h30m")).toBe(5400);
    expect(parseGoDuration("7d")).toBe(604800);
    expect(parseGoDuration("")).toBe(0);
  });
  it("formats seq numbers and times in UTC", () => {
    expect(seq(48213)).toBe("#48 213");
    expect(when("2026-11-27T14:24:36Z", Date.parse("2026-11-28T10:00:00Z"))).toBe("2026-11-27 14:24");
    expect(when("2026-11-28T09:24:36Z", Date.parse("2026-11-28T10:00:00Z"))).toBe("09:24:36");
  });
  it("derives initials", () => {
    expect(initials("alice")).toBe("AL");
    expect(initials("Alice Example")).toBe("AE");
  });
});

describe("colors", () => {
  it("converts oklch to hex", () => {
    expect(oklchToHex(1, 0, 0)).toBe("#ffffff");
    expect(oklchToHex(0, 0, 0)).toBe("#000000");
    expect(cssColorToHex("oklch(0.205 0.016 270)")).toMatch(/^#[0-9a-f]{6}$/);
    expect(cssColorToHex("#123456")).toBe("#123456");
  });
});

describe("base64url", () => {
  it("round-trips", () => {
    const b = new Uint8Array([0, 1, 2, 250, 251, 252, 253, 254, 255]).buffer;
    const s = bufToB64url(b);
    expect(s).not.toMatch(/[+/=]/);
    expect(new Uint8Array(b64urlToBuf(s))).toEqual(new Uint8Array(b));
  });
});
