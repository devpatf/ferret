import { describe, expect, it } from "vitest";
import { caKeyLine, targetSetupScript } from "./targetSetup";

const KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleExampleExampleExampleExample01";

describe("targetSetup", () => {
  it("normalises the CA key line", () => {
    expect(caKeyLine(`${KEY} some comment\n`)).toBe(`${KEY} ferret-target-ca`);
    expect(caKeyLine("")).toBeNull();
    expect(caKeyLine("ssh-ed25519")).toBeNull();
    expect(caKeyLine("evil AAAA")).toBeNull();
    expect(caKeyLine("ssh-ed25519 AAAA'$(reboot)")).toBeNull();
  });
  it("builds a single-quoted sudo snippet with the key embedded", () => {
    const s = targetSetupScript(KEY)!;
    expect(s.startsWith("sudo sh -c 'set -e\n")).toBe(true);
    expect(s.endsWith("'")).toBe(true);
    // exactly the opening and closing quote: nothing inside may end the sh -c argument
    expect(s.split("'").length).toBe(3);
    expect(s).toContain(`printf "%s\\n" "${KEY} ferret-target-ca" > /etc/ssh/ferret_target_ca.pub`);
    expect(s).toContain("TrustedUserCAKeys /etc/ssh/ferret_target_ca.pub");
    expect(s.indexOf("sshd -t")).toBeLessThan(s.indexOf("systemctl reload"));
  });
  it("rejects unusable keys", () => {
    expect(targetSetupScript("not a key")).toBeNull();
  });
});
