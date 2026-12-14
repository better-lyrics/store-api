import { importSPKI, jwtVerify } from "jose";
import type { AppContext } from "./types";
import { ensureV2Identity } from "./publicKeys";

export async function storeSubject(header: string, pem?: string): Promise<string | null> {
  if (!pem || !header.startsWith("Bearer ")) return null;
  const key = await importSPKI(pem, "ES384");
  try {
    const { payload } = await jwtVerify(header.slice(7), key, {
      issuer: "unison",
      audience: "theme-store",
      algorithms: ["ES384"],
      typ: "at+jwt",
      requiredClaims: ["sub", "exp", "iat"],
      maxTokenAge: 900,
    });
    if (payload.scope !== "themes" || typeof payload.sub !== "string") return null;
    return /^[0-9a-f]{64}$/.test(payload.sub) ? payload.sub : null;
  } catch {
    return null;
  }
}

export async function storeIdentity(c: AppContext): Promise<string | Response> {
  const subject = await storeSubject(c.req.header("Authorization") ?? "", c.env.STORE_JWT_PUBLIC_KEY);
  if (!subject) return c.json({ error: "INVALID_TOKEN", message: "Invalid store session" }, 401);
  await ensureV2Identity(c.env.DB, subject).run();
  return subject;
}
