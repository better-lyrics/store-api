import type { Context } from "hono";
import type { IdentityV2Payload, IdentityV2SignedBody } from "./identityV2";

export interface Env {
  STORE_JWT_PUBLIC_KEY?: string;
  KV: KVNamespace;
  DB: D1Database;
  GITHUB_APP_ID: string;
  GITHUB_APP_PRIVATE_KEY: string;
  GITHUB_WEBHOOK_SECRET: string;
  GITHUB_ORG_INSTALLATION_ID: string;
  TURNSTILE_SITE_KEY: string;
  TURNSTILE_SECRET_KEY: string;
  CERTIFICATE_SIGNING_KEY: string;
  /** JSON object of identity v2 issuer id to base64 ML-DSA-65 public key. */
  IDENTITY_ISSUERS?: string;
  UNISON_BASE_URL?: string;
}

export type AppContext = Context<{ Bindings: Env }>;

export interface ThemeStats {
  installs: number;
  rating: number;
  ratingCount: number;
}

export interface StatsResponse {
  [themeId: string]: ThemeStats;
}

export interface RatingResponse {
  average: number;
  count: number;
}

export interface InstallResponse {
  count: number;
  alreadyCounted?: boolean;
}

export interface SignedRatingPayload {
  themeId: string;
  rating: number;
  timestamp: number;
  nonce: string;
  keyId: string;
}

export interface SignedRatingBody {
  payload: SignedRatingPayload;
  signature: string;
  publicKey?: JsonWebKey;
  turnstileToken?: string;
  certificate?: string;
}

export interface RatingResponseWithCertificate extends RatingStats {
  certificate?: string;
}

export interface SignedInstallPayload {
  themeId: string;
  timestamp: number;
  nonce: string;
  keyId: string;
}

export interface SignedInstallBody {
  payload: SignedInstallPayload;
  signature: string;
  publicKey?: JsonWebKey;
}

export interface SignedInstallPayloadV2 extends IdentityV2Payload {
  themeId: string;
}

export type SignedInstallBodyV2 = IdentityV2SignedBody<SignedInstallPayloadV2>;

export interface SignedRatingPayloadV2 extends IdentityV2Payload {
  themeId: string;
  rating: number;
}

/**
 * `certificate` is the identity v2 device certificate here, so the HMAC rating certificate that
 * v1 bodies send as `certificate` travels as `ratingCertificate` in v2 bodies.
 */
export interface SignedRatingBodyV2 extends IdentityV2SignedBody<SignedRatingPayloadV2> {
  turnstileToken?: string;
  ratingCertificate?: string;
}

export interface RatingResponseWithRatingCertificate extends RatingStats {
  ratingCertificate?: string;
}

export type UserRatingsBodyV2 = IdentityV2SignedBody;

export interface PublicKeyRecord {
  key_id: string;
  public_key: string;
  display_name: string;
  created_at: string;
}

export interface RatingStats {
  average: number;
  count: number;
}

export interface RatingAggregateRow {
  theme_id: string;
  avg_rating: number;
  rating_count: number;
}

export interface ErrorResponse {
  error: string;
  message: string;
}

export interface UserRatingsPayload {
  keyId: string;
  timestamp: number;
  nonce: string;
}

export interface UserRatingsBody {
  payload: UserRatingsPayload;
  signature: string;
}

export interface UserRatingsResponse {
  [themeId: string]: number;
}

export interface ThemeMetadata {
  id: string;
  title: string;
  description?: string;
  creators: string[];
  version: string;
  minVersion?: string;
  hasShaders?: boolean;
  tags?: string[];
  images?: string[];
}

export interface WebhookPayload {
  repository: {
    full_name: string;
    name: string;
    owner: {
      login: string;
    };
  };
  ref: string;
  after: string;
  commits?: Array<{
    modified?: string[];
    added?: string[];
  }>;
  installation?: {
    id: number;
  };
}
