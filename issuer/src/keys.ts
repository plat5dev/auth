import {
  exportJWK,
  generateKeyPair,
  importJWK,
  SignJWT,
  type JWK,
  type KeyLike,
} from "jose";
import { ulid } from "ulid";
import type { Sql } from "./db/pool.ts";

export const SIGNING_ALG = "ES256";
export const ACCESS_TOKEN_TTL_SECS = 60 * 60;

export interface ActiveSigningKey {
  kid: string;
  alg: string;
  privateKey: KeyLike | Uint8Array;
  publicJwk: JWK;
}

export interface SigningKeyStore {
  getActiveKey(): Promise<ActiveSigningKey>;
  getPublicJwks(): Promise<{ keys: JWK[] }>;
}

interface SigningKeyRow {
  kid: string;
  alg: string;
  public_jwk: JWK;
  private_jwk: JWK;
  active: boolean;
}

function normalizeJwk(raw: JWK | string): JWK {
  return typeof raw === "string" ? (JSON.parse(raw) as JWK) : raw;
}

async function generateEs256Key(): Promise<{
  kid: string;
  alg: string;
  publicJwk: JWK;
  privateJwk: JWK;
  privateKey: KeyLike | Uint8Array;
}> {
  const kid = ulid();
  const { publicKey, privateKey } = await generateKeyPair(SIGNING_ALG, { extractable: true });
  const pub = await exportJWK(publicKey);
  const priv = await exportJWK(privateKey);
  const publicJwk: JWK = { ...pub, kid, alg: SIGNING_ALG, use: "sig" };
  const privateJwk: JWK = { ...priv, kid, alg: SIGNING_ALG, use: "sig" };
  return { kid, alg: SIGNING_ALG, publicJwk, privateJwk, privateKey };
}

const ACTIVE_KEY_CACHE_TTL_MS = 60_000;
const JWKS_CACHE_TTL_MS = 60_000;

export class PostgresSigningKeyStore implements SigningKeyStore {
  private cachedActive: { key: ActiveSigningKey; expiresAt: number } | null = null;
  private cachedJwks: { jwks: { keys: JWK[] }; expiresAt: number } | null = null;
  private inflight: Promise<ActiveSigningKey> | null = null;

  constructor(
    private readonly sql: Sql,
    private readonly now: () => number = () => Date.now(),
  ) {}

  async getActiveKey(): Promise<ActiveSigningKey> {
    if (this.cachedActive && this.now() < this.cachedActive.expiresAt) {
      return this.cachedActive.key;
    }
    if (this.inflight) return this.inflight;
    this.inflight = this.loadOrCreateActive().finally(() => {
      this.inflight = null;
    });
    return this.inflight;
  }

  private setActiveCache(key: ActiveSigningKey): ActiveSigningKey {
    this.cachedActive = { key, expiresAt: this.now() + ACTIVE_KEY_CACHE_TTL_MS };
    return key;
  }

  private async loadOrCreateActive(): Promise<ActiveSigningKey> {
    const existing = await this.sql<SigningKeyRow[]>`
      SELECT kid, alg, public_jwk, private_jwk, active
      FROM signing_keys
      WHERE active = true
      ORDER BY created_at DESC
      LIMIT 1
    `;
    if (existing[0]) {
      const row = existing[0];
      const pub = normalizeJwk(row.public_jwk);
      const priv = normalizeJwk(row.private_jwk);
      const privateKey = await importJWK(priv, row.alg);
      return this.setActiveCache({ kid: row.kid, alg: row.alg, privateKey, publicJwk: pub });
    }

    const generated = await generateEs256Key();
    // Serialize initial key generation across replicas with an advisory lock.
    const row = await this.sql.begin(async (tx) => {
      await tx`SELECT pg_advisory_xact_lock(1886151028, 1801812339)`;
      const again = await tx<SigningKeyRow[]>`
        SELECT kid, alg, public_jwk, private_jwk, active
        FROM signing_keys
        WHERE active = true
        ORDER BY created_at DESC
        LIMIT 1
      `;
      if (again[0]) return again[0];

      await tx`
        INSERT INTO signing_keys (kid, alg, public_jwk, private_jwk, active)
        VALUES (
          ${generated.kid},
          ${generated.alg},
          ${JSON.stringify(generated.publicJwk)}::jsonb,
          ${JSON.stringify(generated.privateJwk)}::jsonb,
          true
        )
      `;
      return null;
    });

    this.cachedJwks = null;

    if (row) {
      const pub = normalizeJwk(row.public_jwk);
      const priv = normalizeJwk(row.private_jwk);
      const privateKey = await importJWK(priv, row.alg);
      return this.setActiveCache({ kid: row.kid, alg: row.alg, privateKey, publicJwk: pub });
    }

    return this.setActiveCache({
      kid: generated.kid,
      alg: generated.alg,
      privateKey: generated.privateKey,
      publicJwk: generated.publicJwk,
    });
  }

  async getPublicJwks(): Promise<{ keys: JWK[] }> {
    if (this.cachedJwks && this.now() < this.cachedJwks.expiresAt) {
      return this.cachedJwks.jwks;
    }
    await this.getActiveKey();
    const rows = await this.sql<{ public_jwk: JWK | string }[]>`
      SELECT public_jwk
      FROM signing_keys
      ORDER BY created_at DESC
    `;
    const jwks = { keys: rows.map((r) => normalizeJwk(r.public_jwk)) };
    this.cachedJwks = { jwks, expiresAt: this.now() + JWKS_CACHE_TTL_MS };
    return jwks;
  }
}

/** In-memory signing key store for unit tests. */
export class MemorySigningKeyStore implements SigningKeyStore {
  private key: ActiveSigningKey | null = null;

  async getActiveKey(): Promise<ActiveSigningKey> {
    if (!this.key) {
      const g = await generateEs256Key();
      this.key = {
        kid: g.kid,
        alg: g.alg,
        privateKey: g.privateKey,
        publicJwk: g.publicJwk,
      };
    }
    return this.key;
  }

  async getPublicJwks(): Promise<{ keys: JWK[] }> {
    const k = await this.getActiveKey();
    return { keys: [k.publicJwk] };
  }
}

export interface SignAccessTokenInput {
  key: ActiveSigningKey;
  issuer: string;
  subject: string;
  audience: string;
  email?: string;
  ttlSeconds?: number;
}

/**
 * Signs a standard OAuth 2.0 JWT access token:
 * `sub` is the stable ULID user id; optional top-level `email` when
 * `AUTH_TOKEN_EMAIL=true`; standard `iss`, `aud`, `iat`, `exp`, `jti`, `kid`.
 */
export async function signAccessToken(input: SignAccessTokenInput): Promise<string> {
  const payload: Record<string, unknown> = {};
  if (input.email) payload.email = input.email;

  const ttl = input.ttlSeconds ?? ACCESS_TOKEN_TTL_SECS;
  return new SignJWT(payload)
    .setProtectedHeader({ alg: input.key.alg, kid: input.key.kid, typ: "JWT" })
    .setIssuer(input.issuer)
    .setSubject(input.subject)
    .setAudience(input.audience)
    .setJti(ulid())
    .setIssuedAt()
    .setExpirationTime(`${ttl}s`)
    .sign(input.key.privateKey);
}
