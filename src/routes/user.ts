import { storeIdentity } from "../lib/storeToken";
import { Hono } from "hono";
import type { AppContext, Env, ErrorResponse, UserRatingsResponse } from "../lib/types";
import { verifySignature, isTimestampFresh } from "../lib/crypto";
import { getPublicKey, isV2OnlyRecord } from "../lib/publicKeys";
import { getUserRatings } from "../lib/ratings";
import { isValidUserRatingsBody, isValidUserRatingsBodyV2 } from "../lib/validation";
import { claimsIdentityV2 } from "../lib/identityV2";
import { verifyIdentityV2Request } from "../lib/identityV2Store";
import { checkLimit, incrementLimit } from "../lib/rateLimits";

const user = new Hono<{ Bindings: Env }>();

const RATE_LIMIT_TTL = 60;
const RATE_LIMIT_MAX = 30;
const RATE_LIMIT_SCOPE = "user-ratings";

user.post("/ratings", async (c) => {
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
    const ip = c.req.header("CF-Connecting-IP") || "unknown";
    if (!(await checkLimit(c.env.DB, RATE_LIMIT_SCOPE, ip, RATE_LIMIT_MAX)).allowed) {
      return c.json({ error: "RATE_LIMITED", message: "Too many requests, please try again later" }, 429);
    }
    await incrementLimit(c.env.DB, RATE_LIMIT_SCOPE, ip, RATE_LIMIT_TTL);
    return c.json<UserRatingsResponse>(await getUserRatings(c.env.DB, keyId));
  }

  if (claimsIdentityV2(body)) {
    return userRatingsV2(c, body);
  }

  if (!isValidUserRatingsBody(body)) {
    return c.json<ErrorResponse>(
      { error: "INVALID_REQUEST", message: "Request must include valid payload and signature" },
      400
    );
  }

  const { payload, signature } = body;

  if (!isTimestampFresh(payload.timestamp)) {
    return c.json<ErrorResponse>(
      { error: "TIMESTAMP_EXPIRED", message: "Request timestamp is too old or too far in the future" },
      400
    );
  }

  const ip = c.req.header("CF-Connecting-IP") || "unknown";
  const limitCheck = await checkLimit(c.env.DB, RATE_LIMIT_SCOPE, ip, RATE_LIMIT_MAX);

  if (!limitCheck.allowed) {
    return c.json<ErrorResponse>(
      { error: "RATE_LIMITED", message: "Too many requests, please try again later" },
      429
    );
  }

  const keyRecord = await getPublicKey(c.env.DB, payload.keyId);
  if (!keyRecord || isV2OnlyRecord(keyRecord)) {
    return c.json<ErrorResponse>(
      { error: "KEY_NOT_FOUND", message: "No identity found for this key ID" },
      404
    );
  }

  const storedKey = JSON.parse(keyRecord.public_key) as JsonWebKey;
  if (!(await verifySignature(payload, signature, storedKey))) {
    return c.json<ErrorResponse>(
      { error: "INVALID_SIGNATURE", message: "Signature verification failed" },
      403
    );
  }

  await incrementLimit(c.env.DB, RATE_LIMIT_SCOPE, ip, RATE_LIMIT_TTL);

  return c.json<UserRatingsResponse>(await getUserRatings(c.env.DB, payload.keyId));
});

/** Identity v2 body (payload.v === 2). Never falls back to the v1 checks. */
async function userRatingsV2(c: AppContext, body: unknown) {
  if (!isValidUserRatingsBodyV2(body)) {
    return c.json<ErrorResponse>(
      { error: "INVALID_REQUEST", message: "Request must include valid payload and signatures" },
      400
    );
  }

  // Checked before the signatures, which are the expensive part.
  const ip = c.req.header("CF-Connecting-IP") || "unknown";
  const limitCheck = await checkLimit(c.env.DB, RATE_LIMIT_SCOPE, ip, RATE_LIMIT_MAX);

  if (!limitCheck.allowed) {
    return c.json<ErrorResponse>(
      { error: "RATE_LIMITED", message: "Too many requests, please try again later" },
      429
    );
  }

  const identity = await verifyIdentityV2Request(c.env, body, c.req.raw);
  if (!identity.ok) {
    return c.json<ErrorResponse>({ error: identity.error, message: identity.message }, identity.status);
  }

  await incrementLimit(c.env.DB, RATE_LIMIT_SCOPE, ip, RATE_LIMIT_TTL);

  return c.json<UserRatingsResponse>(await getUserRatings(c.env.DB, identity.keyId));
}

export default user;
