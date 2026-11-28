/// <reference lib="dom" />
// UI smoke test against a real, freshly initialised Ferret server (npm run e2e:ui).
//
//   FERRET_URL=http://127.0.0.1:18090 FERRET_SETUP_URL='http://127.0.0.1:18090/setup?token=…' npm run e2e:ui
//
// Walks first-run setup (TOTP), every page as admin (creates a target, a user, a group, a policy, runs
// the simulator, changes settings incl. a dual-control proposal, adds an SSH key and an API token), the
// MFA enrollment of a second admin, and the audit/integrity pages as an auditor who also approves the
// proposal. Fails on console errors, uncaught exceptions, unexpected HTTP errors and failed requests.
// Screenshots (light and dark) go to FERRET_SHOTS (default: e2e/shots).
//
// Optional: CHROMIUM (default /usr/bin/chromium), FERRET_SETUP_LOG (server log to read the setup URL from).
import { createHmac } from "node:crypto";
import { mkdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import puppeteer, { type ElementHandle, type HTTPResponse, type Page } from "puppeteer-core";

const BASE = (process.env.FERRET_URL ?? "http://127.0.0.1:18090").replace(/\/$/, "");
const SHOTS = process.env.FERRET_SHOTS ?? join(import.meta.dirname, "shots");
const CHROMIUM = process.env.CHROMIUM ?? "/usr/bin/chromium";
const PASSWORD = "correct-horse-battery-1";

function setupURL(): string {
  if (process.env.FERRET_SETUP_URL) return process.env.FERRET_SETUP_URL;
  const log = process.env.FERRET_SETUP_LOG;
  if (log) {
    const m = /https?:\/\/\S+\/setup\?token=[A-Za-z0-9_-]+/.exec(readFileSync(log, "utf8"));
    if (m) return m[0];
  }
  throw new Error("set FERRET_SETUP_URL (or FERRET_SETUP_LOG) to the setup URL from the server log");
}

// ---------- TOTP (RFC 6238, SHA-1, 30 s, 6 digits) ----------

function base32(s: string): Buffer {
  const abc = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const c of s.replace(/[\s=]/g, "").toUpperCase()) bits += abc.indexOf(c).toString(2).padStart(5, "0");
  const out: number[] = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) out.push(parseInt(bits.slice(i, i + 8), 2));
  return Buffer.from(out);
}
function hotp(secret: string, counter: number): string {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const h = createHmac("sha1", base32(secret)).update(msg).digest();
  const o = h[h.length - 1]! & 0xf;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}
const lastStep = new Map<string, number>();
/** A fresh code; waits for the next time step if this secret's current code was already used (replay protection). */
async function totp(secret: string): Promise<string> {
  let step = Math.floor(Date.now() / 30_000);
  if ((lastStep.get(secret) ?? -1) >= step) {
    await sleep((step + 1) * 30_000 - Date.now() + 300);
    step = Math.floor(Date.now() / 30_000);
  }
  lastStep.set(secret, step);
  return hotp(secret, step);
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

// ---------- error tracking ----------

const problems: string[] = [];
let current: Page | null = null;
let stepName = "start";
/** [method, path regex, status]: responses that are part of the flow (re-auth prompt, logged-out probe). */
const expected: [string, RegExp, number][] = [
  ["GET", /^\/api\/v1\/me$/, 401],
  ["POST", /^\/api\/v1\/me\/tokens$/, 403], // reauth_required → re-auth dialog → retried
];

const inflight = new Map<unknown, string>();

function watch(page: Page) {
  page.on("request", (r) => inflight.set(r, `${r.method()} ${r.url()} (${new Date().toISOString().slice(11, 19)})`));
  page.on("requestfinished", (r) => inflight.delete(r));
  page.on("requestfailed", (r) => inflight.delete(r));
  page.on("console", (m) => {
    if (m.type() !== "error") return;
    const text = m.text();
    // Chromium logs every HTTP error response; those are judged by the response handler below.
    if (/Failed to load resource: the server responded with a status of/.test(text)) return;
    if (text.includes("ERR_NETWORK_CHANGED")) return; // host network events (VPN interfaces), not the UI
    problems.push(`[${stepName}] console: ${text}`);
  });
  page.on("pageerror", (e) => problems.push(`[${stepName}] uncaught: ${e instanceof Error ? e.message : String(e)}`));
  page.on("requestfailed", (r) => {
    const f = r.failure()?.errorText ?? "";
    if (f.includes("ERR_ABORTED")) return; // navigation away, closed EventSource
    if (f.includes("ERR_NETWORK_CHANGED")) return; // host network events; queries retry
    problems.push(`[${stepName}] request failed: ${r.method()} ${r.url()} ${f}`);
  });
  page.on("response", (r: HTTPResponse) => {
    const st = r.status();
    if (st < 400) return;
    const u = new URL(r.url());
    const m = r.request().method();
    if (expected.some(([em, re, es]) => em === m && re.test(u.pathname) && es === st)) return;
    problems.push(`[${stepName}] HTTP ${st}: ${m} ${u.pathname}${u.search}`);
  });
}

// ---------- DOM helpers (scoped to the top-most open dialog, if any) ----------

async function scopeHandle(page: Page): Promise<ElementHandle<Element>> {
  const h = await page.evaluateHandle(() => {
    const ds = [...document.querySelectorAll('[role="dialog"]')];
    return ds[ds.length - 1] ?? document.body;
  });
  return h as ElementHandle<Element>;
}

/** Input/select/textarea by its label text (label[for], wrapping label, or aria-label). */
async function field(page: Page, label: string, timeout = 8000): Promise<ElementHandle<Element>> {
  const until = Date.now() + timeout;
  for (;;) {
    const scope = await scopeHandle(page);
    const h = await scope.evaluateHandle((root, text) => {
      const norm = (s: string | null) => (s ?? "").replace(/\s+/g, " ").trim();
      for (const l of root.querySelectorAll("label")) {
        const own = norm(l.firstChild?.textContent ?? l.textContent);
        if (own === text || norm(l.textContent) === text) {
          const el = l.htmlFor ? document.getElementById(l.htmlFor) : l.querySelector("input,select,textarea");
          if (el) return el;
        }
      }
      return root.querySelector(`[aria-label="${CSS.escape(text)}"]`);
    }, label);
    const el = h.asElement();
    if (el) return el as ElementHandle<Element>;
    if (Date.now() > until) throw new Error(`field "${label}" not found`);
    await sleep(150);
  }
}

async function fill(page: Page, label: string, value: string) {
  const el = await field(page, label);
  await el.click({ count: 3 });
  await page.keyboard.press("Backspace");
  if (value) await el.type(value);
}

async function select(page: Page, label: string, value: string) {
  const el = (await field(page, label)) as ElementHandle<HTMLSelectElement>;
  await el.select(value);
}

/** Clickable (button, link, role=switch/option) whose visible text contains `text`. */
async function click(page: Page, text: string, o: { exact?: boolean; timeout?: number; global?: boolean } = {}) {
  const until = Date.now() + (o.timeout ?? 8000);
  for (;;) {
    const scope = o.global ? ((await page.evaluateHandle(() => document.body)) as ElementHandle<Element>) : await scopeHandle(page);
    const h = await scope.evaluateHandle(
      (root, text, exact) => {
        const norm = (s: string | null) => (s ?? "").replace(/\s+/g, " ").trim();
        const els = [...root.querySelectorAll<HTMLElement>("button, a, [role=option], [role=tab], tr[tabindex]")].filter((e) => {
          const t = norm(e.textContent) || norm(e.getAttribute("aria-label"));
          const ok = exact ? t === text : t.includes(text);
          return ok && e.offsetParent !== null && !(e as HTMLButtonElement).disabled;
        });
        return els[0] ?? null;
      },
      text,
      !!o.exact,
    );
    const el = h.asElement() as ElementHandle<Element> | null;
    if (el) {
      await el.click();
      return;
    }
    if (Date.now() > until) throw new Error(`clickable "${text}" not found (or disabled)`);
    await sleep(150);
  }
}

/** Checkbox or switch whose label contains `text`. */
async function toggle(page: Page, text: string, timeout = 8000) {
  const until = Date.now() + timeout;
  for (;;) {
    const scope = await scopeHandle(page);
    const h = await scope.evaluateHandle((root, text) => {
      for (const l of root.querySelectorAll("label")) if ((l.textContent ?? "").includes(text) && l.querySelector("input[type=checkbox]")) return l.querySelector("input[type=checkbox]");
      return null;
    }, text);
    const el = h.asElement() as ElementHandle<Element> | null;
    if (el) return el.click();
    if (Date.now() > until) throw new Error(`checkbox "${text}" not found`);
    await sleep(150);
  }
}

async function waitText(page: Page, text: string, timeout = 10000) {
  try {
    // textContent, not innerText: labels are upper-cased by CSS
    await page.waitForFunction((t) => (document.body.textContent ?? "").includes(t), { timeout, polling: 150 }, text);
  } catch {
    throw new Error(`text "${text}" did not appear on ${page.url()}`);
  }
}

async function waitPath(page: Page, path: string, timeout = 10000) {
  await page.waitForFunction((p) => location.pathname === p, { timeout, polling: 100 }, path);
}

/** page.goto that retries when Chromium reports a host network change. */
async function nav(page: Page, url: string) {
  for (let i = 0; ; i++) {
    try {
      await page.goto(url, { waitUntil: "domcontentloaded" });
      return;
    } catch (e) {
      if (i < 3 && String(e).includes("ERR_NETWORK_CHANGED")) {
        await sleep(500);
        continue;
      }
      throw e;
    }
  }
}

async function go(page: Page, path: string, heading: string) {
  await nav(page, BASE + path);
  await waitText(page, heading);
  await settle(page);
}

/** Waits until no request is in flight for a moment (TanStack Query refetches settle). */
async function settle(page: Page, ms = 400) {
  await page.waitForNetworkIdle({ idleTime: ms, timeout: 10000, concurrency: 1 }).catch(() => {});
}

async function shot(page: Page, name: string) {
  for (const theme of ["light", "dark"] as const) {
    await page.evaluate((th) => {
      document.documentElement.dataset.theme = th;
    }, theme);
    await sleep(120);
    await page.screenshot({ path: join(SHOTS, `${name}-${theme}.png`), fullPage: true });
  }
  await page.evaluate(() => {
    delete document.documentElement.dataset.theme;
  });
}

async function step<T>(name: string, fn: () => Promise<T>): Promise<T> {
  stepName = name;
  process.stdout.write(`• ${name}\n`);
  return fn();
}

/** Same-origin API call from the page with the session cookie and CSRF token. */
async function apiCall<T>(page: Page, method: string, path: string, body?: unknown): Promise<T> {
  return page.evaluate(
    async (method, path, body) => {
      const me = await (await fetch("/api/v1/me")).json();
      const r = await fetch(path, { method, headers: { "Content-Type": "application/json", "X-CSRF-Token": me.csrf_token }, body: body === undefined ? undefined : JSON.stringify(body) });
      if (!r.ok) throw new Error(`${method} ${path}: HTTP ${r.status} ${await r.text()}`);
      return r.status === 204 ? null : r.json();
    },
    method,
    path,
    body,
  ) as Promise<T>;
}

async function login(page: Page, user: string, secret?: string) {
  await nav(page, BASE + "/login");
  await fill(page, "Username", user);
  await fill(page, "Password", PASSWORD);
  await click(page, "Sign in", { exact: true });
  if (secret) {
    await waitText(page, "Second factor for");
    await fill(page, "Authenticator code", await totp(secret));
    await click(page, "Verify", { exact: true });
  }
}

async function logout(page: Page) {
  await apiCall(page, "POST", "/api/v1/auth/logout");
  await nav(page, BASE + "/login");
  await waitText(page, "Sign in to Ferret");
}

async function secretOnPage(page: Page, sel: string): Promise<string> {
  await page.waitForSelector(sel, { timeout: 10000 });
  return (await page.$eval(sel, (e) => e.textContent ?? "")).replace(/\s+/g, "");
}

// ---------- the walk ----------

async function main() {
  mkdirSync(SHOTS, { recursive: true });
  const browser = await puppeteer.launch({
    executablePath: CHROMIUM,
    headless: true,
    args: ["--lang=en-US", "--no-first-run", "--no-default-browser-check"],
    defaultViewport: { width: 1440, height: 900 },
  });
  const page = await browser.newPage();
  current = page;
  watch(page);
  await page.evaluateOnNewDocument(() => {
    try {
      localStorage.setItem("ferret-lang", "en");
    } catch {
      /* ignore */
    }
  });

  let adminSecret = "";
  await step("setup", async () => {
    await nav(page, setupURL());
    await waitText(page, "Set up Ferret");
    await fill(page, "Username", "alice");
    await click(page, "Continue", { exact: true });
    await waitText(page, "Second factor");
    adminSecret = await secretOnPage(page, "code[class*=totpSecret]");
    await shot(page, "setup");
    await fill(page, "Password", PASSWORD);
    await fill(page, "Repeat password", PASSWORD);
    await fill(page, "Authenticator code", await totp(adminSecret));
    await click(page, "Create administrator", { exact: true });
    await waitPath(page, "/targets");
    await waitText(page, "My targets");
  });

  await step("login with TOTP", async () => {
    await logout(page);
    await shot(page, "login");
    await login(page, "alice", adminSecret);
    await waitPath(page, "/targets");
    await waitText(page, "My targets");
  });

  await step("config: targets", async () => {
    await go(page, "/config/targets", "Targets");
    await click(page, "New target");
    await fill(page, "Name", "db01");
    await fill(page, "Address", "192.0.2.10");
    await fill(page, "Tags", "env:prod");
    await click(page, "Create", { exact: true });
    await waitText(page, "192.0.2.10:22");
    await settle(page);
    await click(page, "db01", { global: true });
    await click(page, "Test connection");
    await waitText(page, "not reachable", 30000).catch(async () => waitText(page, "Unreachable", 1000));
    await settle(page);
    await shot(page, "config-target-test");
    await page.keyboard.press("Escape");
  });

  await step("config: users", async () => {
    await go(page, "/config/users", "Users");
    await click(page, "New local account");
    await fill(page, "Login name", "bob");
    await fill(page, "Email", "bob@example.com");
    await fill(page, "Password", PASSWORD);
    await click(page, "Create", { exact: true });
    await waitText(page, "bob@example.com");
    await settle(page);
    await shot(page, "config-users");
  });

  await step("config: groups", async () => {
    await go(page, "/config/groups", "Groups");
    await click(page, "New group");
    await fill(page, "Name", "ops");
    await click(page, "Create", { exact: true });
    await waitText(page, "ops");
    await settle(page);
    await click(page, "opslocal", { global: true });
    await waitText(page, "Members");
    await toggle(page, "bob");
    await click(page, "Save", { exact: true });
    await settle(page);
    await shot(page, "config-groups");
  });

  await step("config: policies + simulator", async () => {
    await go(page, "/config/policies", "Policies");
    await click(page, "New rule");
    await fill(page, "Name", "ops-prod");
    await fill(page, "Groups", "ops");
    await fill(page, "Target tags", "env:prod");
    await fill(page, "Logins", "root");
    await click(page, "Create", { exact: true });
    await waitText(page, "ops-prod");
    await settle(page);
    await select(page, "User", "bob");
    await fill(page, "Login", "root");
    await click(page, "Simulate", { exact: true });
    await waitText(page, "ops-prod");
    await sleep(1500); // explain path animation
    await shot(page, "config-policies");
  });

  await step("config: identity providers + tickets", async () => {
    await go(page, "/config/idp", "Identity providers");
    await shot(page, "config-idp");
    await go(page, "/config/tickets", "Tickets");
  });

  await step("settings: plain change + dual control", async () => {
    await go(page, "/settings", "Settings");
    await fill(page, "audit.tsa_url", "https://tsa.example.com/tsr");
    await click(page, "Save", { exact: true });
    await waitText(page, "Saved");
    await settle(page);
    // turn dual control on (not gated), then shortening the audit retention needs a second person
    await toggle(page, "Dual control");
    await settle(page);
    await fill(page, "Audit events (days)", "300");
    await click(page, "Save", { exact: true });
    await waitText(page, "second person");
    await settle(page);
    await shot(page, "settings");
  });

  await step("profile: SSH key + API token", async () => {
    await go(page, "/profile", "Profile");
    await click(page, "Add key");
    await fill(page, "Public key", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHbXy1eVN6i8gkhM2bL6pCBXYrKSnBYMpLCZG7oIjE2n alice@laptop");
    await click(page, "Add", { exact: true });
    await waitText(page, "alice@laptop");
    await click(page, "New token");
    await fill(page, "Name", "terraform");
    await click(page, "Create", { exact: true });
    // creating a token needs an authentication within the last 10 minutes; the sign-in above usually is
    const reauth = await waitText(page, "Confirm it's you", 2500).then(() => true, () => false);
    if (reauth) {
      await fill(page, "Password", PASSWORD);
      await fill(page, "Authenticator code", await totp(adminSecret));
      await click(page, "Confirm", { exact: true });
    }
    await waitText(page, "fer_");
    await shot(page, "profile-token");
    await toggle(page, "I stored the token");
    await click(page, "Done", { exact: true });
    await settle(page);
  });

  await step("oversight pages as admin", async () => {
    await go(page, "/sessions", "Sessions");
    await go(page, "/integrity", "Integrity");
    await shot(page, "integrity-admin");
    await go(page, "/requests", "Access requests");
    await go(page, "/targets", "My targets");
    await shot(page, "targets");
  });

  // a second admin without MFA gets a restricted session that may only enroll a factor
  await step("MFA enrollment of a second admin", async () => {
    const u = await apiCall<{ id: string }>(page, "POST", "/api/v1/users", { name: "dave", password: PASSWORD });
    await apiCall(page, "PUT", `/api/v1/users/${u.id}/roles`, { roles: ["admin", "user"] });
    // the auditor for later
    const c = await apiCall<{ id: string }>(page, "POST", "/api/v1/users", { name: "carol", password: PASSWORD });
    await apiCall(page, "PUT", `/api/v1/users/${c.id}/roles`, { roles: ["auditor", "user"] });
    await logout(page);
    await login(page, "dave");
    await waitText(page, "Add a second factor");
    const s = await secretOnPage(page, "code[class*=totpSecret]");
    await shot(page, "enroll");
    await fill(page, "Authenticator code", await totp(s));
    await click(page, "Verify", { exact: true });
    await waitText(page, "My targets");
    await settle(page);
    await logout(page);
  });

  await step("auditor: enroll TOTP in profile, sign in again", async () => {
    await login(page, "carol");
    await waitPath(page, "/targets");
    await go(page, "/profile", "Profile");
    await click(page, "Add authenticator app");
    const s = await secretOnPage(page, '[role="dialog"] [class*=secret]');
    await fill(page, "Authenticator code", await totp(s));
    await click(page, "Verify", { exact: true });
    await waitText(page, "TOTP");
    await settle(page);
    await logout(page);
    await login(page, "carol", s);
    await waitPath(page, "/targets");
  });

  await step("auditor: audit log + event detail", async () => {
    await go(page, "/audit", "Audit log");
    await click(page, "Config", { exact: true });
    await settle(page);
    await page.waitForSelector("[data-seq]");
    await page.click("[data-seq]");
    await waitText(page, "Position in chain");
    await click(page, "Verify inclusion");
    await sleep(1500);
    await settle(page);
    await shot(page, "audit");
  });

  await step("auditor: integrity verify", async () => {
    await go(page, "/integrity", "Integrity");
    await click(page, "Verify now");
    await sleep(2500);
    await settle(page);
    await shot(page, "integrity");
  });

  await step("auditor: approve the dual-control proposal", async () => {
    await go(page, "/settings", "Settings");
    await waitText(page, "retention.audit_days");
    await click(page, "Approve", { exact: true });
    await waitText(page, "No changes are waiting for approval.");
    const st = await apiCall<Record<string, unknown>>(page, "GET", "/api/v1/settings");
    if (st["retention.audit_days"] !== 300) throw new Error(`approved proposal not applied: retention.audit_days=${String(st["retention.audit_days"])}`);
    await settle(page);
    await shot(page, "settings-auditor");
    await go(page, "/sessions", "Sessions");
  });

  await browser.close();
  if (problems.length) {
    console.error(`\n${problems.length} problem(s):\n` + problems.map((p) => "  " + p).join("\n"));
    process.exit(1);
  }
  console.log(`\nUI smoke passed; screenshots in ${SHOTS}`);
}

main().catch(async (e: unknown) => {
  await current?.screenshot({ path: join(SHOTS, "failure.png"), fullPage: true }).catch(() => {});
  console.error(`\nUI smoke failed in step "${stepName}": ${e instanceof Error ? e.stack : String(e)}`);
  if (problems.length) console.error(problems.map((p) => "  " + p).join("\n"));
  console.error("in flight:\n" + [...inflight.values()].map((x) => "  " + x).join("\n"));
  console.error(`page: ${current?.url()}; screenshot: ${join(SHOTS, "failure.png")}`);
  process.exit(1);
});
