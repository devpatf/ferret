import { describe, expect, it } from "vitest";
import { categoryOf, eventTone, summarize } from "./events";
import type { AuditEvent } from "../api/types";

const base: AuditEvent = { seq: 1, id: "ev_1", ts: "2026-11-28T14:00:00Z", type: "session.started", severity: "info", actor: { kind: "user", name: "alice" }, epoch: 1, prev: "", hash: "", seal: "" };

describe("events", () => {
  it("categorises known and unknown types", () => {
    expect(categoryOf("sftp.op")).toBe("transfer");
    expect(categoryOf("audit.checkpoint")).toBe("integrity");
    expect(categoryOf("auth.something.new")).toBe("auth");
    expect(categoryOf("policy.changed")).toBe("config");
  });
  it("derives a tone from outcome and severity", () => {
    expect(eventTone({ ...base, outcome: "denied" })).toBe("err");
    expect(eventTone({ ...base, severity: "warning" })).toBe("warn");
    expect(eventTone(base)).toBe("default");
  });
  it("summarises subject and data", () => {
    expect(summarize({ ...base, subject: { kind: "target", name: "db01", login: "root" }, data: { policy: "prod-db" }, session: "s_1" })).toBe("root@db01 · prod-db · s_1");
  });
});
