import { describe, expect, it } from "vitest";
import { formatMessage, groupDigits } from "./format";
import { catalog, translate } from "./index";

describe("formatMessage", () => {
  it("interpolates variables", () => {
    expect(formatMessage("Hello {name}", { name: "alice" }, "en")).toBe("Hello alice");
    expect(formatMessage("{n} events", { n: 48213 }, "en")).toBe("48 213 events");
  });
  it("selects plural forms", () => {
    const msg = "{n, plural, =0 {no hits} one {# hit} other {# hits}}";
    expect(formatMessage(msg, { n: 0 }, "en")).toBe("no hits");
    expect(formatMessage(msg, { n: 1 }, "en")).toBe("1 hit");
    expect(formatMessage(msg, { n: 1200 }, "en")).toBe("1 200 hits");
    expect(formatMessage("{n, plural, one {# Tag} other {# Tage}}", { n: 2 }, "de")).toBe("2 Tage");
  });
  it("supports select and nested variables", () => {
    expect(formatMessage("{r, select, admin {Admin {x}} other {User}}", { r: "admin", x: "!" }, "en")).toBe("Admin !");
    expect(formatMessage("{r, select, admin {Admin} other {User}}", { r: "bob" }, "en")).toBe("User");
  });
  it("groups digits with a narrow space", () => {
    expect(groupDigits(1234567)).toBe("1 234 567");
    expect(groupDigits(999)).toBe("999");
  });
});

describe("catalog", () => {
  const vars = (s: string) => [...s.matchAll(/\{(\w+)/g)].map((m) => m[1]).sort();
  it("has a German translation for every English key", () => {
    const missing = Object.keys(catalog.en).filter((k) => !(k in catalog.de));
    expect(missing).toEqual([]);
  });
  it("uses the same placeholders in both languages", () => {
    const wrong = Object.keys(catalog.en).filter((k) => catalog.de[k] !== undefined && vars(catalog.en[k]!).join() !== vars(catalog.de[k]!).join());
    expect(wrong).toEqual([]);
  });
  it("has no German key without an English source", () => {
    expect(Object.keys(catalog.de).filter((k) => !(k in catalog.en))).toEqual([]);
  });
  it("addresses the reader formally in German", () => {
    const informal = Object.entries(catalog.de).filter(([, v]) => /\b(du|dein|deine|dich|dir)\b/i.test(v ?? ""));
    expect(informal).toEqual([]);
  });
  it("falls back to the key for unknown messages", () => {
    expect(translate("does.not.exist")).toBe("does.not.exist");
    expect(translate("common.copy", undefined, "de")).toBe("Kopieren");
  });
});
