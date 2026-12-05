import type { Env } from "./types";
import {
  IDENTITY_V2_ERRORS,
  endpointOf,
  parseIdentityIssuers,
  verifyIdentityV2,
  type IdentityCertificate,
  type IssuerPublicKey,
  type IdentityV2ErrorCode,
  type RevocationState,
} from "./identityV2";
import { ensureV2Identity } from "./publicKeys";

// Wires the identity v2 verifier to the Worker: pinned issuers from IDENTITY_ISSUERS, the
// revocation list from Unison, and D1 for the certificate cache and nonces.

const DEFAULT_UNISON_BASE_URL = "https://unison.betterlyrics.org";
const REVOCATIONS_TTL_MS = 10 * 60 * 1000;
const REVOCATIONS_RETRY_MS = 60 * 1000;
// Past this age a copy is not used: v2 requests are refused until Unison answers again, so a
// revoked device can't keep working through a long Unison outage.
const REVOCATIONS_MAX_AGE_MS = 24 * 60 * 60 * 1000;
const REVOCATIONS_FETCH_TIMEOUT_MS = 3000;
// The timestamp window is ±5 minutes, so a request stays acceptable for up to 10 minutes.
const NONCE_TTL_MS = 10 * 60 * 1000;
const NONCE_CLEANUP_CHANCE = 0.01;

let issuersCache: { raw: unknown; issuers: Map<string, IssuerPublicKey> } | null = null;

function getIssuers(env: Env): Map<string, IssuerPublicKey> {
  if (!issuersCache || issuersCache.raw !== env.IDENTITY_ISSUERS) {
    issuersCache = {
      raw: env.IDENTITY_ISSUERS,
      issuers: parseIdentityIssuers(env.IDENTITY_ISSUERS),
    };
  }
  return issuersCache.issuers;
}

interface RevocationSnapshot {
  state: RevocationState;
  fetchedAt: number;
}

// Per isolate. `revocationRetryAfter` backs off when Unison is unreachable so requests don't each wait on it.
let revocationMemory: RevocationSnapshot | null = null;
let revocationRetryAfter = 0;

function parseRevocations(value: unknown): RevocationState | null {
  if (!value || typeof value !== "object") return null;
  const v = value as Record<string, unknown>;
  if (v.success !== true || !v.data || typeof v.data !== "object") return null;
  const data = v.data as Record<string, unknown>;
  if (!Array.isArray(data.revoked) || !data.revoked.every((id) => typeof id === "string")) {
    return null;
  }
  const distrustAt = data.p256DistrustAt;
  if (distrustAt !== null && !Number.isSafeInteger(distrustAt)) return null;
  return {
    revoked: new Set(data.revoked as string[]),
    p256DistrustAt: distrustAt as number | null,
  };
}

async function readStoredRevocations(db: D1Database): Promise<RevocationSnapshot | null> {
  try {
    const row = await db
      .prepare("SELECT revoked, p256_distrust_at, fetched_at FROM identity_revocations WHERE id = 1")
      .first<{ revoked: string; p256_distrust_at: number | null; fetched_at: number }>();
    if (!row) return null;
    return {
      state: {
        revoked: new Set(JSON.parse(row.revoked) as string[]),
        p256DistrustAt: row.p256_distrust_at,
      },
      fetchedAt: row.fetched_at,
    };
  } catch (err) {
    console.error("Could not read stored identity revocations", err);
    return null;
  }
}

async function storeRevocations(db: D1Database, snapshot: RevocationSnapshot): Promise<void> {
  try {
    await db
      .prepare(
        `INSERT INTO identity_revocations (id, revoked, p256_distrust_at, fetched_at)
         VALUES (1, ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET
           revoked = excluded.revoked,
           p256_distrust_at = excluded.p256_distrust_at,
           fetched_at = excluded.fetched_at`
      )
      .bind(
        JSON.stringify([...snapshot.state.revoked]),
        snapshot.state.p256DistrustAt,
        snapshot.fetchedAt
      )
      .run();
  } catch (err) {
    console.error("Could not store identity revocations", err);
  }
}

async function fetchRevocations(env: Env): Promise<RevocationState | null> {
  const base = (env.UNISON_BASE_URL || DEFAULT_UNISON_BASE_URL).replace(/\/+$/, "");
  try {
    const response = await fetch(`${base}/identity/revocations`, {
      signal: AbortSignal.timeout(REVOCATIONS_FETCH_TIMEOUT_MS),
    });
    if (!response.ok) {
      console.error("Identity revocations fetch failed", { status: response.status });
      return null;
    }
    const state = parseRevocations(await response.json());
    if (!state) console.error("Identity revocations response was malformed");
    return state;
  } catch (err) {
    console.error("Identity revocations fetch failed", err);
    return null;
  }
}

/** A copy still young enough to use when Unison can't be reached, or null. */
function usableCopy(now: number): RevocationState | null {
  if (!revocationMemory) return null;
  const ageMs = now - revocationMemory.fetchedAt;
  if (ageMs >= REVOCATIONS_MAX_AGE_MS) {
    console.error("Identity revocation list is too old to use, refusing v2 requests", { ageMs });
    return null;
  }
  return revocationMemory.state;
}

/**
 * The revocation list, at most 10 minutes old when Unison is reachable. Order: this isolate's
 * copy, the copy in D1, Unison, then an older copy up to 24 hours old. Null (the request is
 * refused) when there is no copy that recent.
 */
async function getRevocations(env: Env, now: number): Promise<RevocationState | null> {
  if (revocationMemory && now - revocationMemory.fetchedAt < REVOCATIONS_TTL_MS) {
    return revocationMemory.state;
  }

  const stored = await readStoredRevocations(env.DB);
  if (stored && (!revocationMemory || stored.fetchedAt > revocationMemory.fetchedAt)) {
    revocationMemory = stored;
  }
  if (revocationMemory && now - revocationMemory.fetchedAt < REVOCATIONS_TTL_MS) {
    return revocationMemory.state;
  }

  // Logged only when a fetch was tried, so at most once a minute per isolate.
  if (now < revocationRetryAfter) return usableCopy(now);

  const fetched = await fetchRevocations(env);
  if (fetched) {
    revocationMemory = { state: fetched, fetchedAt: now };
    await storeRevocations(env.DB, revocationMemory);
    return fetched;
  }
  revocationRetryAfter = now + REVOCATIONS_RETRY_MS;

  const copy = usableCopy(now);
  if (copy) {
    console.warn("Using a stale identity revocation list", {
      ageMs: now - (revocationMemory?.fetchedAt ?? now),
    });
  } else if (!revocationMemory) {
    console.error("No identity revocation list available, refusing v2 requests");
  }
  return copy;
}

async function getCachedCertificate(
  db: D1Database,
  deviceKeyId: string
): Promise<IdentityCertificate | null> {
  const row = await db
    .prepare("SELECT certificate FROM identity_certificates WHERE device_key_id = ?")
    .bind(deviceKeyId)
    .first<{ certificate: string }>();
  return row ? (JSON.parse(row.certificate) as IdentityCertificate) : null;
}

async function storeCertificate(
  db: D1Database,
  certificate: IdentityCertificate,
  now: number
): Promise<void> {
  const { cert } = certificate;
  await db.batch([
    db
      .prepare(
        `INSERT INTO identity_certificates
           (device_key_id, key_id, certificate, issued_at, not_after, updated_at)
         VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT(device_key_id) DO UPDATE SET
           key_id = excluded.key_id,
           certificate = excluded.certificate,
           issued_at = excluded.issued_at,
           not_after = excluded.not_after,
           updated_at = excluded.updated_at
         WHERE excluded.issued_at > identity_certificates.issued_at`
      )
      .bind(
        cert.deviceKeyId,
        cert.keyId,
        JSON.stringify(certificate),
        cert.issuedAt,
        cert.notAfter,
        now
      ),
    // ratings.key_id references public_keys, so a v2-only identity needs a row there too.
    ensureV2Identity(db, cert.keyId),
  ]);
}

async function consumeNonce(
  db: D1Database,
  keyId: string,
  nonce: string,
  now: number
): Promise<boolean> {
  if (Math.random() < NONCE_CLEANUP_CHANCE) {
    await db.prepare("DELETE FROM identity_nonces WHERE expires_at <= ?").bind(now).run();
  }
  const result = await db
    .prepare(
      `INSERT INTO identity_nonces (key_id, nonce, expires_at) VALUES (?, ?, ?)
       ON CONFLICT(key_id, nonce) DO UPDATE SET expires_at = excluded.expires_at
       WHERE identity_nonces.expires_at <= ?`
    )
    .bind(keyId, nonce, now + NONCE_TTL_MS, now)
    .run();
  return result.meta.changes > 0;
}

export type IdentityV2Outcome =
  | { ok: true; keyId: string }
  | {
      ok: false;
      status: 400 | 401 | 403 | 409 | 503;
      error: IdentityV2ErrorCode;
      message: string;
    };

/**
 * Verifies a body that claims v2, sent to `request`. The caller has already checked the route's own
 * fields.
 */
export async function verifyIdentityV2Request(
  env: Env,
  body: unknown,
  request: Request
): Promise<IdentityV2Outcome> {
  const now = Date.now();
  const result = await verifyIdentityV2(body, {
    now,
    endpoint: endpointOf(request),
    issuers: getIssuers(env),
    getRevocations: () => getRevocations(env, now),
    getCachedCertificate: (deviceKeyId) => getCachedCertificate(env.DB, deviceKeyId),
    storeCertificate: (certificate) => storeCertificate(env.DB, certificate, now),
    consumeNonce: (keyId, nonce) => consumeNonce(env.DB, keyId, nonce, now),
  });
  if (result.ok) return { ok: true, keyId: result.keyId };
  const { status, message } = IDENTITY_V2_ERRORS[result.code];
  return { ok: false, status, error: result.code, message };
}
