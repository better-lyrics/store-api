import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { canonicalJson } from "./crypto";

// Identity v2: hybrid ECDSA P-384 + ML-DSA-65 request signatures, and device certificates signed
// by a pinned Unison issuer key. The wire format is unison/docs/identity-v2.md; this ports the
// verifier half of unison/src/utils/identity-v2.ts. Nothing here touches the Worker env, so the
// self-check can run it under Node.
//
// "Identity certificate" here always means the Unison device certificate. The ratings route has
// an unrelated HMAC certificate (see certificate.ts) that proves a passed Turnstile check.

export const REQUEST_CONTEXT = "better-lyrics/v2/request";
export const CERT_CONTEXT = "better-lyrics/v2/cert";
/** What v2 payloads name as `aud` for this service. Bodies signed for another service are refused. */
export const AUDIENCE = "theme-store";

const TIMESTAMP_TOLERANCE_MS = 5 * 60 * 1000;
const EC_PARAMS = { name: "ECDSA", namedCurve: "P-384" } as const;
const EC_SIGN_PARAMS = { name: "ECDSA", hash: "SHA-384" } as const;
const EC_SIGNATURE_BYTES = 96;
// 48-byte coordinates: exactly 64 base64url characters with no spare bits, so checking the
// alphabet is enough to make the encoding unique.
const EC_COORD_PATTERN = /^[A-Za-z0-9_-]{64}$/;
const PQ_PUBLIC_KEY_BYTES = ml_dsa65.lengths.publicKey ?? 1952;
const PQ_SIGNATURE_BYTES = ml_dsa65.lengths.signature ?? 3309;
const KEY_ID_PATTERN = /^[0-9a-f]{64}$/;

export type BoundVia = "p256" | "new" | "device" | "export" | "admin";
const BOUND_VIA: readonly BoundVia[] = ["p256", "new", "device", "export", "admin"];

export interface EcPublicJwk {
  kty: "EC";
  crv: "P-384";
  x: string;
  y: string;
}

export interface IdentityCertBody {
  v: 2;
  keyId: string;
  deviceKeyId: string;
  ecPublicKey: EcPublicJwk;
  pqPublicKey: string;
  boundVia: BoundVia;
  boundAt: number;
  /** When a P-256 key vouched at the root of this key's chain of bindings; null if none did. */
  p256BoundAt: number | null;
  issuedAt: number;
  notAfter: number;
  issuer: string;
}

/** Signed by the issuer with both P-384 and ML-DSA-65, like requests. */
export interface IdentityCertificate {
  cert: IdentityCertBody;
  ecSignature: string;
  pqSignature: string;
}

/** A pinned issuer's two public keys. */
export interface IssuerPublicKey {
  pqPublicKey: Uint8Array;
  ecPublicKey: EcPublicJwk;
}

/** The method and URL path a request was sent to. */
export interface Endpoint {
  method: string;
  path: string;
}

export function endpointOf(request: Request): Endpoint {
  return { method: request.method.toUpperCase(), path: new URL(request.url).pathname };
}

export interface IdentityV2Payload {
  v: 2;
  /** The service the request is for: "theme-store" here. */
  aud: string;
  /** "<METHOD> <path>", e.g. "POST /api/rate/example-theme". */
  route: string;
  keyId: string;
  deviceKeyId: string;
  timestamp: number;
  nonce: string;
}

export interface IdentityV2SignedBody<P extends IdentityV2Payload = IdentityV2Payload> {
  payload: P;
  ecSignature: string;
  pqSignature: string;
  certificate?: unknown;
}

export interface RevocationState {
  revoked: ReadonlySet<string>;
  p256DistrustAt: number | null;
}

export type IdentityV2ErrorCode =
  | "INVALID_SIGNED_BODY"
  | "WRONG_ENDPOINT"
  | "TIMESTAMP_EXPIRED"
  | "NONCE_REPLAY"
  | "INVALID_SIGNATURE"
  | "DEVICE_REVOKED"
  | "CERT_REQUIRED"
  | "CERT_INVALID"
  | "CERT_MISMATCH"
  | "CERT_EXPIRED"
  | "CERT_DISTRUSTED"
  | "REVOCATIONS_UNAVAILABLE";

export const IDENTITY_V2_ERRORS: Record<
  IdentityV2ErrorCode,
  { status: 400 | 401 | 403 | 409 | 503; message: string }
> = {
  INVALID_SIGNED_BODY: { status: 400, message: "Request must include a valid v2 signed body" },
  WRONG_ENDPOINT: {
    status: 401,
    message: "This request was signed for a different service or route",
  },
  TIMESTAMP_EXPIRED: {
    status: 401,
    message: "Request timestamp is too old or too far in the future",
  },
  NONCE_REPLAY: { status: 409, message: "This nonce has already been used" },
  INVALID_SIGNATURE: { status: 401, message: "Signature verification failed" },
  DEVICE_REVOKED: { status: 403, message: "This device key has been revoked" },
  CERT_REQUIRED: { status: 400, message: "Send the device certificate with this request" },
  CERT_INVALID: { status: 401, message: "The device certificate does not verify" },
  CERT_MISMATCH: {
    status: 401,
    message: "The device certificate is for another device or identity",
  },
  CERT_EXPIRED: { status: 401, message: "The device certificate has expired, renew it and retry" },
  CERT_DISTRUSTED: {
    status: 403,
    message: "The device certificate's P-256 binding is no longer trusted",
  },
  REVOCATIONS_UNAVAILABLE: {
    status: 503,
    message: "Can't check identity revocations right now, try again later",
  },
};

const encoder = new TextEncoder();

function base64ToBytes(base64: string): Uint8Array {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary);
}

function bufferToHex(buffer: ArrayBuffer): string {
  return Array.from(new Uint8Array(buffer), (b) => b.toString(16).padStart(2, "0")).join("");
}

/** Decodes only the one canonical encoding: atob also accepts whitespace and nonzero spare bits. */
function canonicalBase64Bytes(base64: string): Uint8Array | null {
  try {
    const bytes = base64ToBytes(base64);
    return bytesToBase64(bytes) === base64 ? bytes : null;
  } catch {
    return null;
  }
}

export function isIdentityKeyId(value: unknown): value is string {
  return typeof value === "string" && KEY_ID_PATTERN.test(value);
}

function isEcPublicJwk(value: unknown): value is EcPublicJwk {
  if (!value || typeof value !== "object") return false;
  const jwk = value as Record<string, unknown>;
  return (
    jwk.kty === "EC" &&
    jwk.crv === "P-384" &&
    typeof jwk.x === "string" &&
    EC_COORD_PATTERN.test(jwk.x) &&
    typeof jwk.y === "string" &&
    EC_COORD_PATTERN.test(jwk.y) &&
    jwk.d === undefined
  );
}

export function isPqPublicKey(value: unknown): value is string {
  if (typeof value !== "string") return false;
  return canonicalBase64Bytes(value)?.length === PQ_PUBLIC_KEY_BYTES;
}

function normalizeEc(jwk: EcPublicJwk): EcPublicJwk {
  return { kty: "EC", crv: "P-384", x: jwk.x, y: jwk.y };
}

/** The lowercase hex SHA-256 of the device's two public keys. */
export async function deviceKeyIdOf(ecPublicKey: EcPublicJwk, pqPublicKey: string): Promise<string> {
  const canonical = canonicalJson({ ec: normalizeEc(ecPublicKey), pq: pqPublicKey });
  return bufferToHex(await crypto.subtle.digest("SHA-256", encoder.encode(canonical)));
}

/** Whether a body claims v2. A v2 claim never falls back to v1 checks, so it cannot be downgraded. */
export function claimsIdentityV2(body: unknown): boolean {
  if (!body || typeof body !== "object") return false;
  const payload = (body as Record<string, unknown>).payload;
  return !!payload && typeof payload === "object" && (payload as Record<string, unknown>).v === 2;
}

async function verifyEc(message: Uint8Array, signature: string, jwk: EcPublicJwk): Promise<boolean> {
  try {
    const sig = base64ToBytes(signature);
    if (sig.length !== EC_SIGNATURE_BYTES) return false;
    const key = await crypto.subtle.importKey("jwk", normalizeEc(jwk), EC_PARAMS, false, [
      "verify",
    ]);
    return await crypto.subtle.verify(EC_SIGN_PARAMS, key, sig, message);
  } catch {
    return false;
  }
}

function verifyPq(
  message: Uint8Array,
  signature: string,
  publicKey: Uint8Array,
  context: string
): boolean {
  try {
    const sig = base64ToBytes(signature);
    if (sig.length !== PQ_SIGNATURE_BYTES) return false;
    return ml_dsa65.verify(sig, message, publicKey, { context: encoder.encode(context) });
  } catch {
    return false;
  }
}

/** Both halves must pass. The P-384 check runs first because it is cheaper. */
export async function verifyHybrid(
  payload: object,
  ecSignature: string,
  pqSignature: string,
  key: { ecPublicKey: EcPublicJwk; pqPublicKey: string }
): Promise<boolean> {
  const message = encoder.encode(canonicalJson(payload));
  if (!(await verifyEc(message, ecSignature, key.ecPublicKey))) return false;
  let pqPublicKey: Uint8Array;
  try {
    pqPublicKey = base64ToBytes(key.pqPublicKey);
  } catch {
    return false;
  }
  return verifyPq(message, pqSignature, pqPublicKey, REQUEST_CONTEXT);
}

function isCertBody(value: unknown): value is IdentityCertBody {
  if (!value || typeof value !== "object") return false;
  const c = value as Record<string, unknown>;
  return (
    c.v === 2 &&
    isIdentityKeyId(c.keyId) &&
    isIdentityKeyId(c.deviceKeyId) &&
    isEcPublicJwk(c.ecPublicKey) &&
    isPqPublicKey(c.pqPublicKey) &&
    BOUND_VIA.includes(c.boundVia as BoundVia) &&
    Number.isSafeInteger(c.boundAt) &&
    (c.p256BoundAt === null || Number.isSafeInteger(c.p256BoundAt)) &&
    Number.isSafeInteger(c.issuedAt) &&
    Number.isSafeInteger(c.notAfter) &&
    typeof c.issuer === "string"
  );
}

/**
 * The one revocation rule for P-256: a key whose chain of bindings starts with a P-256 voucher on
 * or after the distrust date. Keys vouched for by such a key inherit its p256BoundAt.
 */
function distrusted(p256BoundAt: number | null, p256DistrustAt: number | null): boolean {
  return p256BoundAt !== null && p256DistrustAt !== null && p256BoundAt >= p256DistrustAt;
}

export type CertProblem = "CERT_INVALID" | "CERT_EXPIRED" | "CERT_DISTRUSTED" | "DEVICE_REVOKED";

export type CertCheck =
  | { ok: true; certificate: IdentityCertificate }
  | { ok: false; problem: CertProblem };

/**
 * Accepts a certificate when the issuer is pinned and both its signatures verify, the deviceKeyId
 * matches the keys, the P-256 date rule passes, it has not expired and the device is not revoked.
 *
 * `trusted` skips the expensive checks (issuer signatures and deviceKeyId hash) for a
 * certificate this service already verified and stored. The issuer must still be pinned, so
 * dropping an issuer from IDENTITY_ISSUERS also drops the certificates it signed.
 */
export async function checkIdentityCertificate(
  value: unknown,
  issuers: ReadonlyMap<string, IssuerPublicKey>,
  now: number,
  revocations: RevocationState,
  trusted = false
): Promise<CertCheck> {
  if (!value || typeof value !== "object") return { ok: false, problem: "CERT_INVALID" };
  const { cert, ecSignature, pqSignature } = value as Record<string, unknown>;
  if (!isCertBody(cert) || typeof ecSignature !== "string" || typeof pqSignature !== "string") {
    return { ok: false, problem: "CERT_INVALID" };
  }
  const issuer = issuers.get(cert.issuer);
  if (!issuer) return { ok: false, problem: "CERT_INVALID" };
  if (!trusted) {
    const message = encoder.encode(canonicalJson(cert));
    const valid =
      (await verifyEc(message, ecSignature, issuer.ecPublicKey)) &&
      verifyPq(message, pqSignature, issuer.pqPublicKey, CERT_CONTEXT);
    if (!valid) return { ok: false, problem: "CERT_INVALID" };
    if ((await deviceKeyIdOf(cert.ecPublicKey, cert.pqPublicKey)) !== cert.deviceKeyId) {
      return { ok: false, problem: "CERT_INVALID" };
    }
  }
  if (distrusted(cert.p256BoundAt, revocations.p256DistrustAt)) {
    return { ok: false, problem: "CERT_DISTRUSTED" };
  }
  if (now > cert.notAfter) return { ok: false, problem: "CERT_EXPIRED" };
  if (revocations.revoked.has(cert.deviceKeyId)) return { ok: false, problem: "DEVICE_REVOKED" };
  return { ok: true, certificate: { cert, ecSignature, pqSignature } };
}

/** Whether two certificates are the same signed bytes, so one already verified covers the other. */
export function sameCertificate(a: unknown, b: IdentityCertificate): boolean {
  if (!a || typeof a !== "object") return false;
  const c = a as Record<string, unknown>;
  return (
    c.ecSignature === b.ecSignature &&
    c.pqSignature === b.pqSignature &&
    !!c.cert &&
    typeof c.cert === "object" &&
    canonicalJson(c.cert) === canonicalJson(b.cert)
  );
}

function parseIssuerKeys(value: unknown): IssuerPublicKey | null {
  if (!value || typeof value !== "object") return null;
  const v = value as Record<string, unknown>;
  if (!isPqPublicKey(v.pqPublicKey) || !isEcPublicJwk(v.ecPublicKey)) return null;
  return { pqPublicKey: base64ToBytes(v.pqPublicKey), ecPublicKey: normalizeEc(v.ecPublicKey) };
}

/**
 * Parses IDENTITY_ISSUERS: a JSON object
 * `{ "<issuer id>": { "pqPublicKey": "<base64>", "ecPublicKey": { kty, crv, x, y } } }`.
 * An array of `{ id, pqPublicKey, ecPublicKey }` (the shape GET /identity/issuers lists) is
 * accepted too. Entries with a malformed key are skipped and logged.
 */
export function parseIdentityIssuers(raw: unknown): Map<string, IssuerPublicKey> {
  const issuers = new Map<string, IssuerPublicKey>();
  let value = raw;
  if (typeof value === "string") {
    try {
      value = value.trim() === "" ? {} : JSON.parse(value);
    } catch {
      console.error("IDENTITY_ISSUERS is not valid JSON, identity v2 is disabled");
      return issuers;
    }
  }
  if (!value || typeof value !== "object") return issuers;

  const entries: [unknown, unknown][] = Array.isArray(value)
    ? value.map((item) => [
        item && typeof item === "object" ? (item as Record<string, unknown>).id : undefined,
        item,
      ])
    : Object.entries(value);

  for (const [id, keys] of entries) {
    const parsed = parseIssuerKeys(keys);
    if (typeof id !== "string" || id === "" || !parsed) {
      console.error("Skipping malformed IDENTITY_ISSUERS entry", { id });
      continue;
    }
    issuers.set(id, parsed);
  }
  return issuers;
}

export function isTimestampFreshAt(timestamp: number, now: number): boolean {
  return Math.abs(now - timestamp) <= TIMESTAMP_TOLERANCE_MS;
}

/** What the verifier needs from storage. The Worker wires these to D1 and Unison. */
export interface IdentityV2Deps {
  now: number;
  /** Where the request was sent; the payload's `route` must name it. */
  endpoint: Endpoint;
  issuers: ReadonlyMap<string, IssuerPublicKey>;
  /** Null when no list recent enough to trust is available. */
  getRevocations(): Promise<RevocationState | null>;
  /** The last certificate stored for this device, as stored, or null. */
  getCachedCertificate(deviceKeyId: string): Promise<IdentityCertificate | null>;
  /** Stores a verified certificate unless a newer one (by issuedAt) is already cached. */
  storeCertificate(certificate: IdentityCertificate): Promise<void>;
  /** Claims the nonce for this identity. False when it was already used. */
  consumeNonce(keyId: string, nonce: string): Promise<boolean>;
}

export type IdentityV2Result =
  | { ok: true; keyId: string; deviceKeyId: string }
  | { ok: false; code: IdentityV2ErrorCode };

function isSignedEnvelope(body: unknown): body is IdentityV2SignedBody {
  if (!body || typeof body !== "object") return false;
  const b = body as Record<string, unknown>;
  if (!b.payload || typeof b.payload !== "object") return false;
  const p = b.payload as Record<string, unknown>;
  return (
    p.v === 2 &&
    typeof p.aud === "string" &&
    typeof p.route === "string" &&
    isIdentityKeyId(p.keyId) &&
    isIdentityKeyId(p.deviceKeyId) &&
    typeof p.timestamp === "number" &&
    typeof p.nonce === "string" &&
    p.nonce.length >= 16 &&
    typeof b.ecSignature === "string" &&
    typeof b.pqSignature === "string"
  );
}

/**
 * Verifies a v2 signed request. Order: body shape, audience and route, timestamp, certificate
 * (from the body, else the cached one), certificate vs payload, P-384, ML-DSA, then the nonce. The
 * nonce is claimed last so a request turned away for a missing certificate can be resent with it,
 * and so only authentic requests use up nonces. A certificate from the body is cached once the
 * request passes; resending the cached certificate skips its signature checks.
 */
export async function verifyIdentityV2(
  body: unknown,
  deps: IdentityV2Deps
): Promise<IdentityV2Result> {
  if (!isSignedEnvelope(body)) return { ok: false, code: "INVALID_SIGNED_BODY" };
  const { payload, ecSignature, pqSignature } = body;

  const route = `${deps.endpoint.method} ${deps.endpoint.path}`;
  if (payload.aud !== AUDIENCE || payload.route !== route) {
    return { ok: false, code: "WRONG_ENDPOINT" };
  }

  if (!isTimestampFreshAt(payload.timestamp, deps.now)) {
    return { ok: false, code: "TIMESTAMP_EXPIRED" };
  }

  if (deps.issuers.size === 0) {
    console.error("Identity v2 request refused: IDENTITY_ISSUERS is empty");
    return { ok: false, code: "CERT_INVALID" };
  }

  const revocations = await deps.getRevocations();
  if (!revocations) return { ok: false, code: "REVOCATIONS_UNAVAILABLE" };
  const cached = await deps.getCachedCertificate(payload.deviceKeyId);
  // A new certificate from the body is verified and cached; the cached one (or the same one sent
  // again) was verified when it was stored.
  const fresh = body.certificate !== undefined && !(cached && sameCertificate(body.certificate, cached));
  let check: CertCheck;
  if (fresh) {
    check = await checkIdentityCertificate(body.certificate, deps.issuers, deps.now, revocations);
  } else {
    if (!cached) return { ok: false, code: "CERT_REQUIRED" };
    check = await checkIdentityCertificate(cached, deps.issuers, deps.now, revocations, true);
  }
  if (!check.ok) return { ok: false, code: check.problem };
  const { cert } = check.certificate;

  if (payload.keyId !== cert.keyId || payload.deviceKeyId !== cert.deviceKeyId) {
    return { ok: false, code: "CERT_MISMATCH" };
  }

  if (!(await verifyHybrid(payload, ecSignature, pqSignature, cert))) {
    return { ok: false, code: "INVALID_SIGNATURE" };
  }

  if (!(await deps.consumeNonce(cert.keyId, payload.nonce))) {
    return { ok: false, code: "NONCE_REPLAY" };
  }

  if (fresh) await deps.storeCertificate(check.certificate);

  return { ok: true, keyId: cert.keyId, deviceKeyId: cert.deviceKeyId };
}
