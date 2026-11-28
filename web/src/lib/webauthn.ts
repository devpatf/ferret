// WebAuthn helpers: the server sends FlowOptions {public_key, flow_id}; public_key is the go-webauthn
// options object ({publicKey: {…}}, base64url for binary fields); we convert them for navigator.credentials and serialize the
// resulting credential back to the standard JSON form (PublicKeyCredential.toJSON()).

export function b64urlToBuf(s: string): ArrayBuffer {
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(s.length / 4) * 4, "=");
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out.buffer;
}

export function bufToB64url(b: ArrayBuffer | ArrayBufferView | null | undefined): string {
  if (!b) return "";
  const u8 = b instanceof ArrayBuffer ? new Uint8Array(b) : new Uint8Array(b.buffer, b.byteOffset, b.byteLength);
  let s = "";
  for (const x of u8) s += String.fromCharCode(x);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

type Json = Record<string, unknown>;

function unwrap(x: object): Json {
  const o = x as Json;
  const inner = (o.public_key ?? o.publicKey ?? o) as Json;
  return (inner.publicKey as Json | undefined) ?? inner;
}

const toBuf = (v: unknown) => (typeof v === "string" ? b64urlToBuf(v) : (v as ArrayBuffer));

export function toRequestOptions(o: object): PublicKeyCredentialRequestOptions {
  const pk = unwrap(o);
  return {
    ...(pk as unknown as PublicKeyCredentialRequestOptions),
    challenge: toBuf(pk.challenge),
    allowCredentials: ((pk.allowCredentials as Json[] | undefined) ?? []).map((c) => ({ ...(c as unknown as PublicKeyCredentialDescriptor), id: toBuf(c.id) })),
  };
}

export function toCreationOptions(o: object): PublicKeyCredentialCreationOptions {
  const pk = unwrap(o);
  const user = pk.user as Json;
  return {
    ...(pk as unknown as PublicKeyCredentialCreationOptions),
    challenge: toBuf(pk.challenge),
    user: { ...(user as unknown as PublicKeyCredentialUserEntity), id: toBuf(user.id) },
    excludeCredentials: ((pk.excludeCredentials as Json[] | undefined) ?? []).map((c) => ({ ...(c as unknown as PublicKeyCredentialDescriptor), id: toBuf(c.id) })),
  };
}

export function credentialToJSON(c: PublicKeyCredential): Json {
  const withJson = c as PublicKeyCredential & { toJSON?: () => unknown };
  if (typeof withJson.toJSON === "function") {
    try {
      return withJson.toJSON() as unknown as Json;
    } catch {
      /* fall through */
    }
  }
  const r = c.response as AuthenticatorAttestationResponse & AuthenticatorAssertionResponse;
  const response: Json = { clientDataJSON: bufToB64url(r.clientDataJSON) };
  if ("attestationObject" in r && r.attestationObject) {
    response.attestationObject = bufToB64url(r.attestationObject);
    response.transports = typeof r.getTransports === "function" ? r.getTransports() : [];
  }
  if ("authenticatorData" in r && r.authenticatorData) {
    response.authenticatorData = bufToB64url(r.authenticatorData);
    response.signature = bufToB64url(r.signature);
    response.userHandle = r.userHandle ? bufToB64url(r.userHandle) : null;
  }
  return {
    id: c.id,
    rawId: bufToB64url(c.rawId),
    type: c.type,
    authenticatorAttachment: c.authenticatorAttachment ?? undefined,
    clientExtensionResults: c.getClientExtensionResults(),
    response,
  };
}

export function webauthnSupported(): boolean {
  return typeof window !== "undefined" && !!window.PublicKeyCredential && !!navigator.credentials;
}

export async function getAssertion(options: object): Promise<Json> {
  const cred = (await navigator.credentials.get({ publicKey: toRequestOptions(options) })) as PublicKeyCredential | null;
  if (!cred) throw new Error("no credential");
  return credentialToJSON(cred);
}

export async function createCredential(options: object): Promise<Json> {
  const cred = (await navigator.credentials.create({ publicKey: toCreationOptions(options) })) as PublicKeyCredential | null;
  if (!cred) throw new Error("no credential");
  return credentialToJSON(cred);
}
