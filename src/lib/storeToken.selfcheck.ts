import assert from "node:assert/strict";
import { generateKeyPair, exportSPKI, SignJWT } from "jose";
import { storeSubject } from "./storeToken";

async function check() {
  const keys = await generateKeyPair("ES384");
  const pem = await exportSPKI(keys.publicKey);
  const subject = "a".repeat(64);
  const sign = async (aud = "theme-store", scope = "themes", ttl = 900, issuer = "unison") =>
    "Bearer " + await new SignJWT({ scope }).setProtectedHeader({alg:"ES384",typ:"at+jwt"})
      .setAudience(aud).setIssuer(issuer).setSubject(subject).setIssuedAt()
      .setExpirationTime(Math.floor(Date.now()/1000)+ttl).sign(keys.privateKey);
  const valid = await sign();
  assert.equal(await storeSubject(valid, pem), subject);
  assert.equal(await storeSubject(valid), null);
  for (const token of [valid + "x", "Bearer opaque", await sign("unison"), await sign(undefined, "lyrics"),
    await sign(undefined, undefined, -1), await sign(undefined, undefined, 900, "other")]) {
    assert.equal(await storeSubject(token, pem), null);
  }
}
void check();
