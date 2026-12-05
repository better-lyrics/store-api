import assert from "node:assert/strict";
import vectors from "./__fixtures__/identity-v2-vectors.json";
import {
  checkIdentityCertificate,
  isPqPublicKey,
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
  JSON.stringify({
    [vectors.issuer.id]: {
      pqPublicKey: vectors.issuer.pqPublicKey,
      ecPublicKey: vectors.issuer.ecPublicKey,
    },
  })
);
assert.equal(issuers.size, 1, "the vector issuer keys parse");
assert.equal(
  parseIdentityIssuers(JSON.stringify({ [vectors.issuer.id]: vectors.issuer.pqPublicKey })).size,
  0,
  "an issuer pinned with only its ML-DSA key is refused"
);

// The request vector was signed for POST /api/rate/example-theme on the theme store.
const ENDPOINT = { method: "POST", path: "/api/rate/example-theme" };

const NOT_REVOKED: RevocationState = { revoked: new Set(), p256DistrustAt: null };

function deps(overrides: Partial<IdentityV2Deps> = {}) {
  const cache = new Map<string, IdentityCertificate>();
  const nonces = new Set<string>();
  const d: IdentityV2Deps = {
    now: vectors.now,
    endpoint: ENDPOINT,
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

  // Signed for another route or service: refused before any signature work.
  {
    const { deps: d } = deps({ endpoint: { method: "POST", path: "/api/install/example-theme" } });
    assert.deepEqual(await verifyIdentityV2(request, d), { ok: false, code: "WRONG_ENDPOINT" });
    const unison = { ...request, payload: { ...request.payload, aud: "unison" } };
    assert.deepEqual(await verifyIdentityV2(unison, deps().deps), {
      ok: false,
      code: "WRONG_ENDPOINT",
    });
  }

  // No revocation list recent enough: v2 is refused.
  {
    const { deps: d } = deps({ getRevocations: async () => null });
    assert.deepEqual(await verifyIdentityV2(request, d), {
      ok: false,
      code: "REVOCATIONS_UNAVAILABLE",
    });
  }

  // Resending the cached certificate skips its signature checks; a different one is verified.
  {
    const { deps: d, cache } = deps();
    const cached = vectors.certificate as IdentityCertificate;
    cache.set(vectors.device.deviceKeyId, cached);
    let stored = 0;
    d.storeCertificate = async () => {
      stored++;
    };
    // Corrupt the issuer keys: a check of the signatures would now fail.
    d.issuers = new Map([
      [vectors.issuer.id, { ...issuers.get(vectors.issuer.id)!, pqPublicKey: new Uint8Array(1952) }],
    ]);
    assert.equal((await verifyIdentityV2(request, d)).ok, true, "same certificate is not re-verified");
    assert.equal(stored, 0, "same certificate is not stored again");

    const renewed = { ...request, certificate: { ...cached, cert: { ...cached.cert, issuedAt: cached.cert.issuedAt + 1 } } };
    const resent = { ...renewed, payload: { ...request.payload, nonce: "another-nonce-0123456789" } };
    assert.deepEqual(await verifyIdentityV2(resent, d), { ok: false, code: "CERT_INVALID" });
  }

  // Both issuer signatures are required.
  {
    const flip = (sig: string) => `${sig[0] === "A" ? "B" : "A"}${sig.slice(1)}`;
    for (const field of ["ecSignature", "pqSignature"] as const) {
      const broken = { ...vectors.certificate, [field]: flip(vectors.certificate[field]) };
      assert.deepEqual(
        await checkIdentityCertificate(broken, issuers, vectors.now, NOT_REVOKED),
        { ok: false, problem: "CERT_INVALID" },
        `broken issuer ${field}`
      );
    }
  }

  // Only the canonical base64 of a public key is accepted.
  {
    const pq = vectors.invalid.nonCanonicalPqPublicKey.pqPublicKey;
    assert.equal(atob(pq), atob(vectors.device.pqPublicKey), "same bytes");
    assert.equal(isPqPublicKey(vectors.device.pqPublicKey), true);
    assert.equal(isPqPublicKey(pq), false, "non-canonical PQ key refused");
    const ec = { ...vectors.certificate.cert.ecPublicKey };
    ec.x = `+${ec.x.slice(1)}`;
    const cert = { ...vectors.certificate, cert: { ...vectors.certificate.cert, ecPublicKey: ec } };
    assert.deepEqual(
      await checkIdentityCertificate(cert, issuers, vectors.now, NOT_REVOKED),
      { ok: false, problem: "CERT_INVALID" },
      "non-base64url EC coordinate refused"
    );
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
    if (name === "nonCanonicalPqPublicKey") continue; // checked above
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
