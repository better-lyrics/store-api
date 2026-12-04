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

const TIMESTAMP_TOLERANCE_MS = 5 * 60 * 1000;
const EC_PARAMS = { name: "ECDSA", namedCurve: "P-384" } as const;
const EC_SIGN_PARAMS = { name: "ECDSA", hash: "SHA-384" } as const;
const EC_SIGNATURE_BYTES = 96;
const EC_COORD_CHARS = 64;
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
  issuedAt: number;
  notAfter: number;
  issuer: string;
}

export interface IdentityCertificate {
  cert: IdentityCertBody;
  signature: string;
}

export interface IdentityV2Payload {
  v: 2;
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
  | "TIMESTAMP_EXPIRED"
  | "NONCE_REPLAY"
  | "INVALID_SIGNATURE"
  | "DEVICE_REVOKED"
  | "CERT_REQUIRED"
  | "CERT_INVALID"
  | "CERT_MISMATCH"
  | "CERT_EXPIRED"
  | "CERT_DISTRUSTED";

export const IDENTITY_V2_ERRORS: Record<
  IdentityV2ErrorCode,
  { status: 400 | 401 | 403 | 409; message: string }
> = {
  INVALID_SIGNED_BODY: { status: 400, message: "Request must include a valid v2 signed body" },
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

function bufferToHex(buffer: ArrayBuffer): string {
  return Array.from(new Uint8Array(buffer), (b) => b.toString(16).padStart(2, "0")).join("");
}

function decodedLength(base64: string): number | null {
  try {
    return base64ToBytes(base64).length;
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
    jwk.x.length === EC_COORD_CHARS &&
    typeof jwk.y === "string" &&
    jwk.y.length === EC_COORD_CHARS &&
    jwk.d === undefined
  );
}

export function isPqPublicKey(value: unknown): value is string {
  return typeof value === "string" && decodedLength(value) === PQ_PUBLIC_KEY_BYTES;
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
    Number.isSafeInteger(c.issuedAt) &&
    Number.isSafeInteger(c.notAfter) &&
    typeof c.issuer === "string"
  );
}

/** The one revocation rule for P-256 bindings: anything bound on or after the distrust date. */
function distrusted(boundVia: BoundVia, boundAt: number, p256DistrustAt: number | null): boolean {
  return boundVia === "p256" && p256DistrustAt !== null && boundAt >= p256DistrustAt;
}

export type CertProblem = "CERT_INVALID" | "CERT_EXPIRED" | "CERT_DISTRUSTED" | "DEVICE_REVOKED";

export type CertCheck =
  | { ok: true; certificate: IdentityCertificate }
  | { ok: false; problem: CertProblem };

/**
 * Accepts a certificate when the issuer is pinned and its signature verifies, the deviceKeyId
 * matches the keys, the P-256 date rule passes, it has not expired and the device is not revoked.
 *
 * `trusted` skips the two expensive checks (issuer signature and deviceKeyId hash) for a
 * certificate this service already verified and stored. The issuer must still be pinned, so
 * dropping an issuer from IDENTITY_ISSUERS also drops the certificates it signed.
 */
export async function checkIdentityCertificate(
  value: unknown,
  issuers: ReadonlyMap<string, Uint8Array>,
  now: number,
  revocations: RevocationState,
  trusted = false
): Promise<CertCheck> {
  if (!value || typeof value !== "object") return { ok: false, problem: "CERT_INVALID" };
  const { cert, signature } = value as Record<string, unknown>;
  if (!isCertBody(cert) || typeof signature !== "string") {
    return { ok: false, problem: "CERT_INVALID" };
  }
  const issuerKey = issuers.get(cert.issuer);
  if (!issuerKey) return { ok: false, problem: "CERT_INVALID" };
  if (!trusted) {
    if (!verifyPq(encoder.encode(canonicalJson(cert)), signature, issuerKey, CERT_CONTEXT)) {
      return { ok: false, problem: "CERT_INVALID" };
    }
    if ((await deviceKeyIdOf(cert.ecPublicKey, cert.pqPublicKey)) !== cert.deviceKeyId) {
      return { ok: false, problem: "CERT_INVALID" };
    }
  }
  if (distrusted(cert.boundVia, cert.boundAt, revocations.p256DistrustAt)) {
    return { ok: false, problem: "CERT_DISTRUSTED" };
  }
  if (now > cert.notAfter) return { ok: false, problem: "CERT_EXPIRED" };
  if (revocations.revoked.has(cert.deviceKeyId)) return { ok: false, problem: "DEVICE_REVOKED" };
  return { ok: true, certificate: { cert, signature } };
}

/**
 * Parses IDENTITY_ISSUERS: a JSON object `{ "<issuer id>": "<base64 ML-DSA-65 public key>" }`.
 * An array of `{ id, publicKey }` (the shape GET /identity/issuers lists) is accepted too.
 * Entries with a malformed key are skipped and logged.
 */
export function parseIdentityIssuers(raw: unknown): Map<string, Uint8Array> {
  const issuers = new Map<string, Uint8Array>();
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
    ? value.map((item) =>
        item && typeof item === "object"
          ? [(item as Record<string, unknown>).id, (item as Record<string, unknown>).publicKey]
          : [undefined, undefined]
      )
    : Object.entries(value);

  for (const [id, publicKey] of entries) {
    if (typeof id !== "string" || id === "" || !isPqPublicKey(publicKey)) {
      console.error("Skipping malformed IDENTITY_ISSUERS entry", { id });
      continue;
    }
    issuers.set(id, base64ToBytes(publicKey));
  }
  return issuers;
}

export function isTimestampFreshAt(timestamp: number, now: number): boolean {
  return Math.abs(now - timestamp) <= TIMESTAMP_TOLERANCE_MS;
}

/** What the verifier needs from storage. The Worker wires these to D1 and Unison. */
export interface IdentityV2Deps {
  now: number;
  issuers: ReadonlyMap<string, Uint8Array>;
  getRevocations(): Promise<RevocationState>;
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
 * Verifies a v2 signed request. Order: body shape, timestamp, certificate (from the body, else
 * the cached one), certificate vs payload, P-384, ML-DSA, then the nonce. The nonce is claimed
 * last so a request turned away for a missing certificate can be resent with it, and so only
 * authentic requests use up nonces. A certificate from the body is cached once the request passes.
 */
export async function verifyIdentityV2(
  body: unknown,
  deps: IdentityV2Deps
): Promise<IdentityV2Result> {
  if (!isSignedEnvelope(body)) return { ok: false, code: "INVALID_SIGNED_BODY" };
  const { payload, ecSignature, pqSignature } = body;

  if (!isTimestampFreshAt(payload.timestamp, deps.now)) {
    return { ok: false, code: "TIMESTAMP_EXPIRED" };
  }

  if (deps.issuers.size === 0) {
    console.error("Identity v2 request refused: IDENTITY_ISSUERS is empty");
    return { ok: false, code: "CERT_INVALID" };
  }

  const revocations = await deps.getRevocations();
  const fromBody = body.certificate !== undefined;
  let check: CertCheck;
  if (fromBody) {
    check = await checkIdentityCertificate(body.certificate, deps.issuers, deps.now, revocations);
  } else {
    const cached = await deps.getCachedCertificate(payload.deviceKeyId);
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

  if (fromBody) await deps.storeCertificate(check.certificate);

  return { ok: true, keyId: cert.keyId, deviceKeyId: cert.deviceKeyId };
}
