import { storeIdentity } from "../lib/storeToken";
import { Hono } from "hono";
import type { Env, InstallResponse, ErrorResponse, AppContext } from "../lib/types";
import { verifySignature, isTimestampFresh, verifyKeyId } from "../lib/crypto";
import {
  getPublicKey,
  registerPublicKey,
  isV2OnlyRecord,
  claimV2Identity,
} from "../lib/publicKeys";
import {
  isValidThemeId,
  isValidSignedInstallBody,
  isValidSignedInstallBodyV2,
} from "../lib/validation";
import { claimsIdentityV2 } from "../lib/identityV2";
import { verifyIdentityV2Request } from "../lib/identityV2Store";
import { hasInstallMarker, recordInstall, getInstallCount } from "../lib/installs";

const installs = new Hono<{ Bindings: Env }>();


installs.post("/:themeId", async (c) => {
  const themeId = c.req.param("themeId");

  if (!isValidThemeId(themeId)) {
    return c.json<ErrorResponse>(
      { error: "INVALID_THEME_ID", message: "Theme ID must be alphanumeric with hyphens only" },
      400
    );
  }

  let body: unknown;
  try {
    body = await c.req.json();
  } catch {
    return c.json<ErrorResponse>(
      { error: "INVALID_JSON", message: "Request body must be valid JSON" },
      400
    );
  }

  if (c.req.header("Authorization") !== undefined) {
    const keyId = await storeIdentity(c);
    if (keyId instanceof Response) return keyId;
    if (!body || typeof body !== "object" || !("themeId" in body) || body.themeId !== themeId) {
      return c.json({ error: "THEME_MISMATCH", message: "Invalid theme" }, 400);
    }
    return countInstall(c, keyId, themeId);
  }

  if (claimsIdentityV2(body)) {
    return installV2(c, themeId, body);
  }

  if (!isValidSignedInstallBody(body)) {
    return c.json<ErrorResponse>(
      { error: "INVALID_REQUEST", message: "Request must include valid payload and signature" },
      400
    );
  }

  const { payload, signature, publicKey } = body;

  if (payload.themeId !== themeId) {
    return c.json<ErrorResponse>(
      { error: "THEME_MISMATCH", message: "Payload themeId must match URL parameter" },
      400
    );
  }

  if (!isTimestampFresh(payload.timestamp)) {
    return c.json<ErrorResponse>(
      { error: "TIMESTAMP_EXPIRED", message: "Request timestamp is too old or too far in the future" },
      400
    );
  }

  let keyRecord = await getPublicKey(c.env.DB, payload.keyId);

  if (!keyRecord || isV2OnlyRecord(keyRecord)) {
    if (!publicKey) {
      return c.json<ErrorResponse>(
        { error: "PUBLIC_KEY_REQUIRED", message: "Public key is required for first-time registration" },
        400
      );
    }

    if (!(await verifyKeyId(payload.keyId, publicKey))) {
      return c.json<ErrorResponse>(
        { error: "KEY_ID_MISMATCH", message: "Key ID does not match the provided public key" },
        400
      );
    }

    keyRecord = keyRecord
      ? await claimV2Identity(c.env.DB, keyRecord, publicKey)
      : await registerPublicKey(c.env.DB, payload.keyId, publicKey);
  }

  const storedKey = JSON.parse(keyRecord.public_key) as JsonWebKey;
  if (!(await verifySignature(payload, signature, storedKey))) {
    return c.json<ErrorResponse>(
      { error: "INVALID_SIGNATURE", message: "Signature verification failed" },
      403
    );
  }

  return countInstall(c, payload.keyId, themeId);
});

/** Identity v2 body (payload.v === 2). Never falls back to the v1 checks. */
async function installV2(c: AppContext, themeId: string, body: unknown) {
  if (!isValidSignedInstallBodyV2(body)) {
    return c.json<ErrorResponse>(
      { error: "INVALID_REQUEST", message: "Request must include valid payload and signatures" },
      400
    );
  }

  if (body.payload.themeId !== themeId) {
    return c.json<ErrorResponse>(
      { error: "THEME_MISMATCH", message: "Payload themeId must match URL parameter" },
      400
    );
  }

  const identity = await verifyIdentityV2Request(c.env, body, c.req.raw);
  if (!identity.ok) {
    return c.json<ErrorResponse>({ error: identity.error, message: identity.message }, identity.status);
  }

  return countInstall(c, identity.keyId, themeId);
}

async function countInstall(c: AppContext, keyId: string, themeId: string) {
  const alreadyInstalled = await hasInstallMarker(c.env.DB, keyId, themeId);
  if (alreadyInstalled) {
    const currentCount = await getInstallCount(c.env.DB, themeId);
    return c.json<InstallResponse>({ count: currentCount, alreadyCounted: true });
  }

  const newCount = await recordInstall(c.env.DB, keyId, themeId);
  return c.json<InstallResponse>({ count: newCount });
}

export default installs;
