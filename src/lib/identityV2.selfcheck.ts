import assert from "node:assert/strict";
import vectors from "./__fixtures__/identity-v2-vectors.json";
import {
  checkIdentityCertificate,
  parseIdentityIssuers,
  verifyIdentityV2,
  type IdentityCertificate,
  type IdentityV2Deps,
  type RevocationState,
} from "./identityV2";

// Runnable assert-based self-check of the identity v2 verifier against Unison's test vectors
// (copied from unison src/utils/__fixtures__/identity-v2-vectors.json).
// Run with: npx tsx src/lib/identityV2.selfcheck.ts

const issuers = parseIdentityIssuers(
  JSON.stringify({ [vectors.issuer.id]: vectors.issuer.publicKey })
);
assert.equal(issuers.size, 1, "the vector issuer key parses");

const NOT_REVOKED: RevocationState = { revoked: new Set(), p256DistrustAt: null };

function deps(overrides: Partial<IdentityV2Deps> = {}) {
  const cache = new Map<string, IdentityCertificate>();
  const nonces = new Set<string>();
  const d: IdentityV2Deps = {
    now: vectors.now,
    issuers,
    getRevocations: async () => NOT_REVOKED,
    getCachedCertificate: async (deviceKeyId) => cache.get(deviceKeyId) ?? null,
    storeCertificate: async (certificate) => {
      cache.set(certificate.cert.deviceKeyId, certificate);
    },
    consumeNonce: async (keyId, nonce) => {
      const key = `${keyId}:${nonce}`;
      if (nonces.has(key)) return false;
      nonces.add(key);
      return true;
    },
    ...overrides,
  };
  return { deps: d, cache };
}

async function main() {
  const { request } = vectors.valid;
  const { certificate: _sent, ...withoutCertificate } = request;

  // valid.request passes, is attributed to the certificate's keyId and caches the certificate.
  {
    const { deps: d, cache } = deps();
    const result = await verifyIdentityV2(request, d);
    assert.deepEqual(result, {
      ok: true,
      keyId: vectors.certificate.cert.keyId,
      deviceKeyId: vectors.device.deviceKeyId,
    });
    assert.ok(cache.has(vectors.device.deviceKeyId), "valid certificate is cached");

    assert.deepEqual(await verifyIdentityV2(request, d), { ok: false, code: "NONCE_REPLAY" });
  }

  // Without a certificate: CERT_REQUIRED with an empty cache, the cached one otherwise.
  {
    const { deps: d, cache } = deps();
    assert.deepEqual(await verifyIdentityV2(withoutCertificate, d), {
      ok: false,
      code: "CERT_REQUIRED",
    });
    cache.set(vectors.device.deviceKeyId, vectors.certificate as IdentityCertificate);
    const result = await verifyIdentityV2(withoutCertificate, d);
    assert.equal(result.ok, true, "cached certificate is used");

    const expired = deps({ now: vectors.certificate.cert.notAfter + 1 });
    expired.cache.set(vectors.device.deviceKeyId, vectors.certificate as IdentityCertificate);
    const stale = await verifyIdentityV2(
      { ...withoutCertificate, payload: { ...request.payload, timestamp: expired.deps.now } },
      expired.deps
    );
    assert.deepEqual(stale, { ok: false, code: "CERT_EXPIRED" }, "cached certificate expired");
  }

  // No pinned issuers: v2 is refused.
  {
    const { deps: d } = deps({ issuers: new Map() });
    assert.deepEqual(await verifyIdentityV2(request, d), { ok: false, code: "CERT_INVALID" });
  }

  // Revoked device.
  {
    const revoked = { revoked: new Set([vectors.device.deviceKeyId]), p256DistrustAt: null };
    const { deps: d } = deps({ getRevocations: async () => revoked });
    assert.deepEqual(await verifyIdentityV2(request, d), { ok: false, code: "DEVICE_REVOKED" });
  }

  // Each invalid case fails with its expected code. Cases with a `body` are full requests; the
  // others change one input of the certificate check on valid.request's certificate.
  for (const [name, testCase] of Object.entries(vectors.invalid)) {
    const c = testCase as {
      body?: unknown;
      certificate?: unknown;
      now?: number;
      p256DistrustAt?: number;
      expect: string;
    };
    if (c.body !== undefined) {
      const { deps: d } = deps();
      assert.deepEqual(await verifyIdentityV2(c.body, d), { ok: false, code: c.expect }, name);
      continue;
    }
    const result = await checkIdentityCertificate(
      c.certificate ?? vectors.certificate,
      issuers,
      c.now ?? vectors.now,
      { revoked: new Set(), p256DistrustAt: c.p256DistrustAt ?? null }
    );
    assert.deepEqual(result, { ok: false, problem: c.expect }, name);
  }

  // The vector certificate itself passes the certificate check.
  assert.equal(
    (await checkIdentityCertificate(vectors.certificate, issuers, vectors.now, NOT_REVOKED)).ok,
    true
  );

  console.log(`identity v2 self-check passed (${Object.keys(vectors.invalid).length} invalid cases)`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
