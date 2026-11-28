// Fetch wrapper for the Ferret HTTP API (docs/contracts.md §5).
// - cookies are same-origin; state-changing requests carry X-CSRF-Token from GET /api/v1/me
// - error bodies {"error":{"code","message"}} become ApiError
// - reauth_required opens the re-auth dialog (registered handler) and retries once
// - unauthorized (401) sends the browser to the login page, except for calls that check credentials
//   (authRedirect: false), where a 401 only means "wrong password/code"
// - a 202 {proposal, proposals} (dual control) or the pending_dual_control error code is reported to a handler (toast)
import type { ApiErrorBody, ErrorCode, ListResponse, Proposal } from "./types";

export class ApiError extends Error {
  readonly code: ErrorCode | "network";
  readonly status: number;
  readonly proposal?: Proposal;
  constructor(code: ErrorCode | "network", message: string, status: number, proposal?: Proposal) {
    super(message);
    this.name = "ApiError";
    this.code = code;
    this.status = status;
    this.proposal = proposal;
  }
}

export function isApiError(e: unknown, code?: ApiError["code"]): e is ApiError {
  return e instanceof ApiError && (code === undefined || e.code === code);
}

type QueryValue = string | number | boolean | undefined | null | (string | number)[];
export type Query = Record<string, QueryValue>;

export interface RequestOptions {
  query?: Query;
  body?: unknown;
  signal?: AbortSignal;
  /** return the raw Response (downloads) */
  raw?: boolean;
  /** internal: whether a reauth_required error may trigger the dialog */
  reauth?: boolean;
  /** false: a 401 is a failed credential check (wrong password, TOTP or passkey), not an expired session */
  authRedirect?: boolean;
  headers?: Record<string, string>;
}

let csrfToken = "";
let reauthHandler: (() => Promise<boolean>) | null = null;
let unauthorizedHandler: (() => void) | null = null;
let dualControlHandler: ((p: Proposal | undefined) => void) | null = null;

export function setCsrfToken(t: string) {
  csrfToken = t;
}
export function getCsrfToken() {
  return csrfToken;
}
export function onReauthRequired(h: (() => Promise<boolean>) | null) {
  reauthHandler = h;
}
export function onUnauthorized(h: (() => void) | null) {
  unauthorizedHandler = h;
}
export function onPendingDualControl(h: ((p: Proposal | undefined) => void) | null) {
  dualControlHandler = h;
}

export function buildQuery(q?: Query): string {
  if (!q) return "";
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(q)) {
    if (v === undefined || v === null || v === "") continue;
    if (Array.isArray(v)) v.forEach((x) => p.append(k, String(x)));
    else p.append(k, String(v));
  }
  const s = p.toString();
  return s ? "?" + s : "";
}

const MUTATING = new Set(["POST", "PUT", "PATCH", "DELETE"]);

async function parseError(res: Response): Promise<ApiError> {
  let code: ErrorCode = res.status === 401 ? "unauthorized" : res.status === 403 ? "forbidden" : res.status === 404 ? "not_found" : "internal";
  let message = res.statusText || `HTTP ${res.status}`;
  try {
    const body = (await res.json()) as Partial<ApiErrorBody>;
    if (body?.error?.code) code = body.error.code;
    if (body?.error?.message) message = body.error.message;
  } catch {
    /* not JSON */
  }
  return new ApiError(code, message, res.status);
}

export async function request<T>(method: string, path: string, o: RequestOptions = {}): Promise<T> {
  const headers: Record<string, string> = { Accept: "application/json", ...o.headers };
  let body: BodyInit | undefined;
  if (o.body !== undefined) {
    if (o.body instanceof FormData || typeof o.body === "string") body = o.body;
    else {
      headers["Content-Type"] = "application/json";
      body = JSON.stringify(o.body);
    }
  }
  if (MUTATING.has(method) && csrfToken) headers["X-CSRF-Token"] = csrfToken;
  let res: Response;
  try {
    res = await fetch(path + buildQuery(o.query), { method, headers, body, credentials: "same-origin", signal: o.signal });
  } catch (e) {
    if (e instanceof DOMException && e.name === "AbortError") throw e;
    throw new ApiError("network", e instanceof Error ? e.message : "network error", 0);
  }
  if (!res.ok) {
    const err = await parseError(res);
    if (err.code === "reauth_required" && o.reauth !== false && reauthHandler) {
      const ok = await reauthHandler();
      if (ok) return request<T>(method, path, { ...o, reauth: false });
    }
    if (err.code === "unauthorized" && o.authRedirect !== false && unauthorizedHandler) unauthorizedHandler();
    if (err.code === "pending_dual_control" && dualControlHandler) dualControlHandler(err.proposal);
    throw err;
  }
  if (o.raw) return res as unknown as T;
  if (res.status === 204) return undefined as T;
  const ct = res.headers.get("Content-Type") ?? "";
  const data: unknown = ct.includes("json") ? await res.json() : await res.text();
  if (res.status === 202 && data && typeof data === "object" && "proposal" in data) {
    dualControlHandler?.((data as { proposal?: Proposal }).proposal);
  }
  return data as T;
}

export const api = {
  get: <T>(path: string, query?: Query, o?: RequestOptions) => request<T>("GET", path, { ...o, query }),
  post: <T>(path: string, body?: unknown, o?: RequestOptions) => request<T>("POST", path, { ...o, body: body ?? {} }),
  put: <T>(path: string, body?: unknown, o?: RequestOptions) => request<T>("PUT", path, { ...o, body }),
  patch: <T>(path: string, body?: unknown, o?: RequestOptions) => request<T>("PATCH", path, { ...o, body }),
  del: <T = void>(path: string, o?: RequestOptions) => request<T>("DELETE", path, o),
};

/** Lists are {items, next_cursor}; a few endpoints return bare arrays. Accept both. */
export function asList<T>(x: T[] | ListResponse<T> | null | undefined): T[] {
  if (!x) return [];
  if (Array.isArray(x)) return x;
  return x.items ?? [];
}

/** Whether a 202 response carried a dual-control proposal. */
export function isProposal(x: unknown): x is { proposal: Proposal } {
  return !!x && typeof x === "object" && "proposal" in x;
}

/** Saves a Response body as a file. */
export async function saveResponse(res: Response, fallbackName: string) {
  const blob = await res.blob();
  const cd = res.headers.get("Content-Disposition") ?? "";
  const m = /filename\*?=(?:UTF-8'')?"?([^";]+)"?/i.exec(cd);
  saveBlob(blob, m?.[1] ? decodeURIComponent(m[1]) : fallbackName);
}

export function saveBlob(blob: Blob, name: string) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/** ws(s):// URL for a same-origin path. */
export function wsUrl(path: string, q?: Query): string {
  const proto = location.protocol === "https:" ? "wss:" : "ws:";
  return `${proto}//${location.host}${path}${buildQuery(q)}`;
}
