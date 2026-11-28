import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ApiError, api, asList, buildQuery, isApiError, onPendingDualControl, onReauthRequired, onUnauthorized, setCsrfToken } from "./client";

function json(status: number, body: unknown, headers: Record<string, string> = {}) {
  return new Response(body === undefined ? null : JSON.stringify(body), { status, headers: { "Content-Type": "application/json", ...headers } });
}

describe("buildQuery", () => {
  it("skips empty values and repeats arrays", () => {
    expect(buildQuery({ a: "x", b: undefined, c: "", d: ["auth.success", "auth.failure"], e: true, f: 0 })).toBe("?a=x&d=auth.success&d=auth.failure&e=true&f=0");
    expect(buildQuery({})).toBe("");
  });
});

describe("asList", () => {
  it("accepts arrays and list envelopes", () => {
    expect(asList([1, 2])).toEqual([1, 2]);
    expect(asList({ items: [3], next_cursor: "" })).toEqual([3]);
    expect(asList(null)).toEqual([]);
  });
});

describe("request", () => {
  const fetchMock = vi.fn();
  beforeEach(() => {
    vi.stubGlobal("fetch", fetchMock);
    setCsrfToken("tok-1");
  });
  afterEach(() => {
    fetchMock.mockReset();
    vi.unstubAllGlobals();
    onReauthRequired(null);
    onPendingDualControl(null);
    onUnauthorized(null);
  });

  it("treats a 401 as an expired session unless the call checks credentials", async () => {
    const handler = vi.fn();
    onUnauthorized(handler);
    fetchMock.mockImplementation(() => Promise.resolve(json(401, { error: { code: "unauthorized", message: "invalid credentials" } })));
    await expect(api.post("/api/v1/auth/reauth", { password: "x" }, { authRedirect: false })).rejects.toMatchObject({ code: "unauthorized" });
    expect(handler).not.toHaveBeenCalled();
    await expect(api.get("/api/v1/targets")).rejects.toMatchObject({ code: "unauthorized" });
    expect(handler).toHaveBeenCalledTimes(1);
  });

  it("sends the CSRF header only on state-changing requests", async () => {
    fetchMock.mockResolvedValueOnce(json(200, { ok: 1 })).mockResolvedValueOnce(json(200, { ok: 2 }));
    await api.get("/api/v1/me");
    await api.post("/api/v1/x", { a: 1 });
    const [, getInit] = fetchMock.mock.calls[0]!;
    const [, postInit] = fetchMock.mock.calls[1]!;
    expect(getInit.headers["X-CSRF-Token"]).toBeUndefined();
    expect(postInit.headers["X-CSRF-Token"]).toBe("tok-1");
    expect(postInit.headers["Content-Type"]).toBe("application/json");
    expect(postInit.body).toBe('{"a":1}');
    expect(postInit.credentials).toBe("same-origin");
  });

  it("turns error bodies into ApiError", async () => {
    fetchMock.mockResolvedValueOnce(json(403, { error: { code: "forbidden", message: "nope" } }));
    const err = await api.get("/api/v1/settings").catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect(isApiError(err, "forbidden")).toBe(true);
    expect((err as ApiError).message).toBe("nope");
    expect((err as ApiError).status).toBe(403);
  });

  it("asks for re-auth on reauth_required and retries once", async () => {
    const handler = vi.fn().mockResolvedValue(true);
    onReauthRequired(handler);
    fetchMock.mockResolvedValueOnce(json(403, { error: { code: "reauth_required", message: "fresh login needed" } })).mockResolvedValueOnce(json(200, { secret: "fer_x" }));
    const r = await api.post<{ secret: string }>("/api/v1/me/tokens", { name: "t" });
    expect(handler).toHaveBeenCalledTimes(1);
    expect(r.secret).toBe("fer_x");
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it("does not loop when re-auth fails or is declined", async () => {
    onReauthRequired(vi.fn().mockResolvedValue(false));
    fetchMock.mockResolvedValue(json(403, { error: { code: "reauth_required", message: "x" } }));
    await expect(api.post("/api/v1/ca/rotate", { which: "user" })).rejects.toMatchObject({ code: "reauth_required" });
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("reports dual-control proposals from 202 responses", async () => {
    const dc = vi.fn();
    onPendingDualControl(dc);
    const p = { id: "dc_1", key: "retention.audit_days" };
    fetchMock.mockResolvedValueOnce(json(202, { proposal: p, proposals: [p] }));
    const r = await api.patch("/api/v1/settings", { "retention.audit_days": 30 });
    expect(dc).toHaveBeenCalledWith(p);
    expect(r).toEqual({ proposal: p, proposals: [p] });
  });

  it("returns undefined for 204 and text for non-JSON", async () => {
    fetchMock.mockResolvedValueOnce(new Response(null, { status: 204 })).mockResolvedValueOnce(new Response("Host *.ferret", { status: 200, headers: { "Content-Type": "text/plain" } }));
    expect(await api.del("/api/v1/me/keys/k1")).toBeUndefined();
    expect(await api.get("/api/v1/me/ssh-config")).toBe("Host *.ferret");
  });

  it("maps network failures to code network", async () => {
    fetchMock.mockRejectedValueOnce(new TypeError("Failed to fetch"));
    await expect(api.get("/api/v1/system")).rejects.toMatchObject({ code: "network", status: 0 });
  });
});
