import { ulid } from "ulid";
import type { Sql } from "../db/pool.ts";

export interface AuthSession {
  id: string;
  client_id: string;
  redirect_uri: string;
  audience: string | null;
  state: string | null;
  code_challenge: string;
  code_challenge_method: string;
  expires_at: Date;
}

export interface AuthCodeRecord {
  code_hash: string;
  user_id: string;
  email: string;
  client_id: string;
  redirect_uri: string;
  audience: string | null;
  code_challenge: string;
  code_challenge_method: string;
  expires_at: Date;
  used_at: Date | null;
}

export interface RefreshTokenRecord {
  token_hash: string;
  family_id: string;
  user_id: string;
  email: string;
  client_id: string;
  audience: string | null;
  expires_at: Date;
  revoked_at: Date | null;
}

export const MAX_REFRESH_FAMILY_TTL_MS = 90 * 24 * 60 * 60 * 1000;

export type RotateRefreshTokenResult =
  | { status: "ok"; record: RefreshTokenRecord }
  | { status: "reused"; family_id: string }
  | { status: "client_mismatch" }
  | { status: "client_not_allowed" }
  | { status: "inactive_user" }
  | { status: "invalid" };

export type VerificationPurpose = "register" | "reset";

export interface VerificationCodeRecord {
  id: string;
  purpose: VerificationPurpose;
  email: string;
  session_id: string;
  code_hash: string;
  password_hash: string | null;
  attempts: number;
  expires_at: Date;
  used_at: Date | null;
}

export interface PasswordCredentialsRepo {
  setPassword(email: string, passwordHash: string): Promise<void>;
  updatePassword(email: string, passwordHash: string): Promise<boolean>;
  createPasswordIfAbsent(email: string, passwordHash: string): Promise<boolean>;
  getPasswordHash(email: string): Promise<string | null>;
  deletePassword(email: string): Promise<void>;
}

export interface OAuthStore extends PasswordCredentialsRepo {
  createSession(input: Omit<AuthSession, "id"> & { id: string }): Promise<void>;
  getSession(id: string): Promise<AuthSession | null>;
  consumeSession(id: string): Promise<boolean>;

  createVerificationCode(input: {
    purpose: VerificationPurpose;
    email: string;
    session_id: string;
    code_hash: string;
    password_hash?: string | null;
    expires_at: Date;
  }): Promise<string>;
  findActiveVerificationCode(
    purpose: VerificationPurpose,
    email: string,
    sessionId: string,
  ): Promise<VerificationCodeRecord | null>;
  /**
   * Atomically claims an attempt slot on the active verification code for
   * `(purpose, email, sessionId)` iff unused, unexpired, and `attempts < maxAttempts`.
   */
  claimVerificationAttempt(
    purpose: VerificationPurpose,
    email: string,
    sessionId: string,
    maxAttempts: number,
  ): Promise<VerificationCodeRecord | null>;
  consumeVerificationCode(id: string): Promise<boolean>;

  createAuthCode(input: Omit<AuthCodeRecord, "used_at">): Promise<void>;
  consumeAuthCode(codeHash: string): Promise<AuthCodeRecord | null>;

  createRefreshToken(input: Omit<RefreshTokenRecord, "revoked_at">): Promise<void>;
  /**
   * Atomically validates, consumes, and rotates a refresh token inside a
   * family-locked transaction so concurrent replay revocation cannot miss
   * the newly rotated descendant token.
   */
  rotateRefreshToken(input: {
    tokenHash: string;
    nextTokenHash: string;
    nextExpiresAt: Date;
    clientId?: string;
    isAllowed?: (record: Pick<RefreshTokenRecord, "client_id" | "audience">) => boolean;
    maxFamilyTtlMs?: number;
  }): Promise<RotateRefreshTokenResult>;
  revokeRefreshFamily(familyId: string): Promise<void>;
  revokeUserRefreshTokens(userId: string): Promise<void>;
  revokeRefreshTokensByEmail(email: string): Promise<void>;
  deleteUserCodesByEmail(email: string): Promise<void>;

  purgeExpired(): Promise<number>;
}

export class PostgresOAuthStore implements OAuthStore {
  constructor(private readonly sql: Sql) {}

  async setPassword(email: string, passwordHash: string): Promise<void> {
    await this.sql`
      INSERT INTO password_credentials (email, password_hash, updated_at)
      VALUES (${email}, ${passwordHash}, now())
      ON CONFLICT (email) DO UPDATE
        SET password_hash = EXCLUDED.password_hash,
            updated_at = now()
    `;
  }

  async updatePassword(email: string, passwordHash: string): Promise<boolean> {
    const rows = await this.sql<{ email: string }[]>`
      UPDATE password_credentials
      SET password_hash = ${passwordHash}, updated_at = now()
      WHERE email = ${email}
      RETURNING email
    `;
    return rows.length > 0;
  }

  async createPasswordIfAbsent(email: string, passwordHash: string): Promise<boolean> {
    const rows = await this.sql<{ email: string }[]>`
      INSERT INTO password_credentials (email, password_hash, updated_at)
      VALUES (${email}, ${passwordHash}, now())
      ON CONFLICT (email) DO NOTHING
      RETURNING email
    `;
    return rows.length > 0;
  }

  async getPasswordHash(email: string): Promise<string | null> {
    const rows = await this.sql<{ password_hash: string }[]>`
      SELECT password_hash FROM password_credentials WHERE email = ${email} LIMIT 1
    `;
    return rows[0]?.password_hash ?? null;
  }

  async deletePassword(email: string): Promise<void> {
    await this.sql`DELETE FROM password_credentials WHERE email = ${email}`;
  }

  async createSession(s: AuthSession): Promise<void> {
    await this.sql`
      INSERT INTO auth_sessions (
        id, client_id, redirect_uri, audience, state,
        code_challenge, code_challenge_method, expires_at
      ) VALUES (
        ${s.id}, ${s.client_id}, ${s.redirect_uri}, ${s.audience}, ${s.state},
        ${s.code_challenge}, ${s.code_challenge_method}, ${s.expires_at}
      )
    `;
  }

  async getSession(id: string): Promise<AuthSession | null> {
    const rows = await this.sql<AuthSession[]>`
      SELECT id, client_id, redirect_uri, audience, state,
             code_challenge, code_challenge_method, expires_at
      FROM auth_sessions
      WHERE id = ${id} AND expires_at > now()
      LIMIT 1
    `;
    return rows[0] ?? null;
  }

  async consumeSession(id: string): Promise<boolean> {
    const rows = await this.sql<{ id: string }[]>`
      DELETE FROM auth_sessions
      WHERE id = ${id} AND expires_at > now()
      RETURNING id
    `;
    return rows.length > 0;
  }

  async createVerificationCode(input: {
    purpose: VerificationPurpose;
    email: string;
    session_id: string;
    code_hash: string;
    password_hash?: string | null;
    expires_at: Date;
  }): Promise<string> {
    const id = ulid();
    await this.sql.begin(async (tx) => {
      // Invalidate any prior unused codes for the same purpose + email + session.
      await tx`
        UPDATE verification_codes
        SET used_at = now(), password_hash = NULL
        WHERE purpose = ${input.purpose}
          AND email = ${input.email}
          AND session_id = ${input.session_id}
          AND used_at IS NULL
      `;
      await tx`
        INSERT INTO verification_codes (id, purpose, email, session_id, code_hash, password_hash, expires_at)
        VALUES (${id}, ${input.purpose}, ${input.email}, ${input.session_id}, ${input.code_hash}, ${input.password_hash ?? null}, ${input.expires_at})
      `;
    });
    return id;
  }

  async findActiveVerificationCode(
    purpose: VerificationPurpose,
    email: string,
    sessionId: string,
  ): Promise<VerificationCodeRecord | null> {
    const rows = await this.sql<VerificationCodeRecord[]>`
      SELECT id, purpose, email, session_id, code_hash, password_hash, attempts, expires_at, used_at
      FROM verification_codes
      WHERE purpose = ${purpose}
        AND email = ${email}
        AND session_id = ${sessionId}
        AND used_at IS NULL
        AND expires_at > now()
      ORDER BY created_at DESC
      LIMIT 1
    `;
    return rows[0] ?? null;
  }

  async claimVerificationAttempt(
    purpose: VerificationPurpose,
    email: string,
    sessionId: string,
    maxAttempts: number,
  ): Promise<VerificationCodeRecord | null> {
    const rows = await this.sql<VerificationCodeRecord[]>`
      UPDATE verification_codes
      SET attempts = attempts + 1
      WHERE id = (
        SELECT id
        FROM verification_codes
        WHERE purpose = ${purpose}
          AND email = ${email}
          AND session_id = ${sessionId}
          AND used_at IS NULL
          AND expires_at > now()
        ORDER BY created_at DESC
        LIMIT 1
      )
        AND used_at IS NULL
        AND expires_at > now()
        AND attempts < ${maxAttempts}
      RETURNING id, purpose, email, session_id, code_hash, password_hash, attempts, expires_at, used_at
    `;
    return rows[0] ?? null;
  }

  async consumeVerificationCode(id: string): Promise<boolean> {
    const rows = await this.sql<{ id: string }[]>`
      UPDATE verification_codes
      SET used_at = now(), password_hash = NULL
      WHERE id = ${id} AND used_at IS NULL AND expires_at > now()
      RETURNING id
    `;
    return rows.length > 0;
  }

  async createAuthCode(c: Omit<AuthCodeRecord, "used_at">): Promise<void> {
    await this.sql`
      INSERT INTO auth_codes (
        code_hash, user_id, email, client_id, redirect_uri, audience,
        code_challenge, code_challenge_method, expires_at
      ) VALUES (
        ${c.code_hash}, ${c.user_id}, ${c.email}, ${c.client_id}, ${c.redirect_uri},
        ${c.audience}, ${c.code_challenge}, ${c.code_challenge_method}, ${c.expires_at}
      )
    `;
  }

  async consumeAuthCode(codeHash: string): Promise<AuthCodeRecord | null> {
    const rows = await this.sql<AuthCodeRecord[]>`
      UPDATE auth_codes
      SET used_at = now()
      WHERE code_hash = ${codeHash} AND used_at IS NULL AND expires_at > now()
      RETURNING code_hash, user_id, email, client_id, redirect_uri, audience,
                code_challenge, code_challenge_method, expires_at, used_at
    `;
    return rows[0] ?? null;
  }

  async createRefreshToken(t: Omit<RefreshTokenRecord, "revoked_at">): Promise<void> {
    await this.sql.begin(async (tx) => {
      await tx`
        INSERT INTO refresh_token_families (family_id, expires_at)
        VALUES (${t.family_id}, ${t.expires_at})
        ON CONFLICT (family_id) DO NOTHING
      `;
      await tx`
        INSERT INTO refresh_tokens (
          token_hash, family_id, user_id, email, client_id, audience, expires_at
        ) VALUES (
          ${t.token_hash}, ${t.family_id}, ${t.user_id}, ${t.email}, ${t.client_id},
          ${t.audience}, ${t.expires_at}
        )
      `;
    });
  }

  async rotateRefreshToken(input: {
    tokenHash: string;
    nextTokenHash: string;
    nextExpiresAt: Date;
    clientId?: string;
    isAllowed?: (record: Pick<RefreshTokenRecord, "client_id" | "audience">) => boolean;
    maxFamilyTtlMs?: number;
  }): Promise<RotateRefreshTokenResult> {
    const maxFamilyTtlMs = input.maxFamilyTtlMs ?? MAX_REFRESH_FAMILY_TTL_MS;
    return this.sql.begin(async (tx) => {
      const lookup = await tx<{ family_id: string }[]>`
        SELECT family_id
        FROM refresh_tokens
        WHERE token_hash = ${input.tokenHash}
        LIMIT 1
      `;
      const familyId = lookup[0]?.family_id;
      if (!familyId) {
        return { status: "invalid" };
      }

      // Serialize rotation and replay revocation per family.
      const families = await tx<
        {
          family_id: string;
          revoked_at: Date | null;
          expires_at: Date;
          created_at: Date;
          db_now: Date;
        }[]
      >`
        SELECT family_id, revoked_at, expires_at, created_at, now() AS db_now
        FROM refresh_token_families
        WHERE family_id = ${familyId}
        FOR UPDATE
      `;
      const family = families[0];
      if (!family) {
        return { status: "invalid" };
      }

      const tokens = await tx<(RefreshTokenRecord & { expired: boolean })[]>`
        SELECT token_hash, family_id, user_id, email, client_id, audience, expires_at, revoked_at,
               (expires_at <= now()) AS expired
        FROM refresh_tokens
        WHERE token_hash = ${input.tokenHash}
        FOR UPDATE
      `;
      const record = tokens[0];
      if (!record) {
        return { status: "invalid" };
      }

      if (family.revoked_at !== null || record.revoked_at !== null) {
        await tx`
          UPDATE refresh_token_families
          SET revoked_at = COALESCE(revoked_at, now())
          WHERE family_id = ${familyId}
        `;
        await tx`
          UPDATE refresh_tokens
          SET revoked_at = now()
          WHERE family_id = ${familyId} AND revoked_at IS NULL
        `;
        return { status: "reused", family_id: familyId };
      }

      const dbNowMs = family.db_now.getTime();
      const familyCapMs = family.created_at.getTime() + maxFamilyTtlMs;
      if (record.expired || familyCapMs <= dbNowMs) {
        return { status: "invalid" };
      }

      if (input.clientId && record.client_id !== input.clientId) {
        return { status: "client_mismatch" };
      }

      if (input.isAllowed && !input.isAllowed(record)) {
        return { status: "client_not_allowed" };
      }

      const creds = await tx<{ email: string }[]>`
        SELECT email
        FROM password_credentials
        WHERE email = ${record.email}
        LIMIT 1
      `;
      if (creds.length === 0) {
        await tx`
          UPDATE refresh_token_families
          SET revoked_at = COALESCE(revoked_at, now())
          WHERE family_id = ${familyId}
        `;
        await tx`
          UPDATE refresh_tokens
          SET revoked_at = now()
          WHERE family_id = ${familyId} AND revoked_at IS NULL
        `;
        return { status: "inactive_user" };
      }

      const cappedNextExpiresAt = new Date(Math.min(input.nextExpiresAt.getTime(), familyCapMs));
      const familyCapDate = new Date(familyCapMs);
      if (cappedNextExpiresAt.getTime() <= dbNowMs) {
        return { status: "invalid" };
      }

      await tx`
        UPDATE refresh_tokens
        SET revoked_at = now()
        WHERE token_hash = ${record.token_hash}
      `;
      await tx`
        UPDATE refresh_token_families
        SET expires_at = LEAST(GREATEST(expires_at, ${cappedNextExpiresAt}), ${familyCapDate})
        WHERE family_id = ${familyId}
      `;
      await tx`
        INSERT INTO refresh_tokens (
          token_hash, family_id, user_id, email, client_id, audience, expires_at
        ) VALUES (
          ${input.nextTokenHash}, ${record.family_id}, ${record.user_id}, ${record.email},
          ${record.client_id}, ${record.audience}, ${cappedNextExpiresAt}
        )
      `;

      return { status: "ok", record };
    });
  }

  async revokeRefreshFamily(familyId: string): Promise<void> {
    await this.sql.begin(async (tx) => {
      await tx`
        UPDATE refresh_token_families
        SET revoked_at = COALESCE(revoked_at, now())
        WHERE family_id = ${familyId}
      `;
      await tx`
        UPDATE refresh_tokens
        SET revoked_at = now()
        WHERE family_id = ${familyId} AND revoked_at IS NULL
      `;
    });
  }

  async revokeUserRefreshTokens(userId: string): Promise<void> {
    await this.sql.begin(async (tx) => {
      await tx`
        UPDATE refresh_token_families
        SET revoked_at = COALESCE(revoked_at, now())
        WHERE family_id IN (SELECT DISTINCT family_id FROM refresh_tokens WHERE user_id = ${userId})
          AND revoked_at IS NULL
      `;
      await tx`
        UPDATE refresh_tokens
        SET revoked_at = now()
        WHERE user_id = ${userId} AND revoked_at IS NULL
      `;
    });
  }

  async revokeRefreshTokensByEmail(email: string): Promise<void> {
    await this.sql.begin(async (tx) => {
      await tx`
        UPDATE refresh_token_families
        SET revoked_at = COALESCE(revoked_at, now())
        WHERE family_id IN (SELECT DISTINCT family_id FROM refresh_tokens WHERE email = ${email})
          AND revoked_at IS NULL
      `;
      await tx`
        UPDATE refresh_tokens
        SET revoked_at = now()
        WHERE email = ${email} AND revoked_at IS NULL
      `;
    });
  }

  async deleteUserCodesByEmail(email: string): Promise<void> {
    await this.sql.begin(async (tx) => {
      await tx`DELETE FROM auth_codes WHERE email = ${email}`;
      await tx`DELETE FROM verification_codes WHERE email = ${email}`;
    });
  }

  async purgeExpired(): Promise<number> {
    let total = 0;
    const r1 = await this.sql<{ id: string }[]>`
      DELETE FROM auth_sessions WHERE expires_at < now() RETURNING id
    `;
    total += r1.length;
    const r2 = await this.sql<{ code_hash: string }[]>`
      DELETE FROM auth_codes WHERE expires_at < now() - interval '1 hour' RETURNING code_hash
    `;
    total += r2.length;
    const r3 = await this.sql<{ id: string }[]>`
      DELETE FROM verification_codes WHERE expires_at < now() - interval '1 hour' RETURNING id
    `;
    total += r3.length;
    // Retain revoked refresh tokens for at least 30 days (matching token TTL) for replay detection.
    const r4 = await this.sql<{ token_hash: string }[]>`
      DELETE FROM refresh_tokens
      WHERE expires_at < now() - interval '1 day'
        AND (revoked_at IS NULL OR revoked_at < now() - interval '30 days')
      RETURNING token_hash
    `;
    total += r4.length;
    const r5 = await this.sql<{ family_id: string }[]>`
      DELETE FROM refresh_token_families
      WHERE expires_at < now() - interval '1 day'
        AND (revoked_at IS NULL OR revoked_at < now() - interval '30 days')
        AND NOT EXISTS (
          SELECT 1 FROM refresh_tokens rt WHERE rt.family_id = refresh_token_families.family_id
        )
      RETURNING family_id
    `;
    total += r5.length;
    return total;
  }
}

/** In-memory OAuthStore for fast unit tests. */
export class MemoryOAuthStore implements OAuthStore {
  readonly passwords = new Map<string, string>();
  readonly sessions = new Map<string, AuthSession>();
  readonly verifications: VerificationCodeRecord[] = [];
  readonly codes = new Map<string, AuthCodeRecord>();
  readonly families = new Map<
    string,
    { revoked_at: Date | null; expires_at: Date; created_at: Date }
  >();
  readonly refreshes = new Map<string, RefreshTokenRecord>();

  async setPassword(email: string, passwordHash: string): Promise<void> {
    this.passwords.set(email, passwordHash);
  }
  async updatePassword(email: string, passwordHash: string): Promise<boolean> {
    if (!this.passwords.has(email)) return false;
    this.passwords.set(email, passwordHash);
    return true;
  }
  async createPasswordIfAbsent(email: string, passwordHash: string): Promise<boolean> {
    if (this.passwords.has(email)) return false;
    this.passwords.set(email, passwordHash);
    return true;
  }
  async getPasswordHash(email: string): Promise<string | null> {
    return this.passwords.get(email) ?? null;
  }
  async deletePassword(email: string): Promise<void> {
    this.passwords.delete(email);
  }

  async createSession(s: AuthSession): Promise<void> {
    this.sessions.set(s.id, { ...s });
  }
  async getSession(id: string): Promise<AuthSession | null> {
    const s = this.sessions.get(id);
    if (!s || s.expires_at.getTime() <= Date.now()) return null;
    return s;
  }
  async consumeSession(id: string): Promise<boolean> {
    const s = this.sessions.get(id);
    if (!s || s.expires_at.getTime() <= Date.now()) return false;
    this.sessions.delete(id);
    // Mirror ON DELETE CASCADE on verification_codes.session_id.
    for (let i = this.verifications.length - 1; i >= 0; i--) {
      if (this.verifications[i]!.session_id === id) {
        this.verifications.splice(i, 1);
      }
    }
    return true;
  }

  async createVerificationCode(input: {
    purpose: VerificationPurpose;
    email: string;
    session_id: string;
    code_hash: string;
    password_hash?: string | null;
    expires_at: Date;
  }): Promise<string> {
    for (const v of this.verifications) {
      if (
        v.purpose === input.purpose &&
        v.email === input.email &&
        v.session_id === input.session_id &&
        !v.used_at
      ) {
        v.used_at = new Date();
        v.password_hash = null;
      }
    }
    const id = ulid();
    this.verifications.push({
      id,
      purpose: input.purpose,
      email: input.email,
      session_id: input.session_id,
      code_hash: input.code_hash,
      password_hash: input.password_hash ?? null,
      attempts: 0,
      expires_at: input.expires_at,
      used_at: null,
    });
    return id;
  }

  async findActiveVerificationCode(
    purpose: VerificationPurpose,
    email: string,
    sessionId: string,
  ): Promise<VerificationCodeRecord | null> {
    const now = Date.now();
    for (let i = this.verifications.length - 1; i >= 0; i--) {
      const v = this.verifications[i]!;
      if (
        v.purpose === purpose &&
        v.email === email &&
        v.session_id === sessionId &&
        !v.used_at &&
        v.expires_at.getTime() > now
      ) {
        return v;
      }
    }
    return null;
  }

  async claimVerificationAttempt(
    purpose: VerificationPurpose,
    email: string,
    sessionId: string,
    maxAttempts: number,
  ): Promise<VerificationCodeRecord | null> {
    const v = await this.findActiveVerificationCode(purpose, email, sessionId);
    if (!v || v.attempts >= maxAttempts) return null;
    v.attempts += 1;
    return { ...v };
  }

  async consumeVerificationCode(id: string): Promise<boolean> {
    const v = this.verifications.find((x) => x.id === id);
    if (!v || v.used_at || v.expires_at.getTime() <= Date.now()) return false;
    v.used_at = new Date();
    v.password_hash = null;
    return true;
  }

  async createAuthCode(c: Omit<AuthCodeRecord, "used_at">): Promise<void> {
    this.codes.set(c.code_hash, { ...c, used_at: null });
  }

  async consumeAuthCode(codeHash: string): Promise<AuthCodeRecord | null> {
    const c = this.codes.get(codeHash);
    if (!c || c.used_at || c.expires_at.getTime() <= Date.now()) return null;
    c.used_at = new Date();
    return c;
  }

  async createRefreshToken(t: Omit<RefreshTokenRecord, "revoked_at">): Promise<void> {
    if (!this.families.has(t.family_id)) {
      this.families.set(t.family_id, {
        revoked_at: null,
        expires_at: t.expires_at,
        created_at: new Date(),
      });
    }
    this.refreshes.set(t.token_hash, { ...t, revoked_at: null });
  }

  async rotateRefreshToken(input: {
    tokenHash: string;
    nextTokenHash: string;
    nextExpiresAt: Date;
    clientId?: string;
    isAllowed?: (record: Pick<RefreshTokenRecord, "client_id" | "audience">) => boolean;
    maxFamilyTtlMs?: number;
  }): Promise<RotateRefreshTokenResult> {
    const maxFamilyTtlMs = input.maxFamilyTtlMs ?? MAX_REFRESH_FAMILY_TTL_MS;
    const t = this.refreshes.get(input.tokenHash);
    if (!t) return { status: "invalid" };
    const family = this.families.get(t.family_id);
    if (!family) return { status: "invalid" };

    if (family.revoked_at || t.revoked_at) {
      await this.revokeRefreshFamily(t.family_id);
      return { status: "reused", family_id: t.family_id };
    }
    const nowMs = Date.now();
    const familyCapMs = family.created_at.getTime() + maxFamilyTtlMs;
    if (t.expires_at.getTime() <= nowMs || familyCapMs <= nowMs) {
      return { status: "invalid" };
    }
    if (input.clientId && t.client_id !== input.clientId) {
      return { status: "client_mismatch" };
    }
    if (input.isAllowed && !input.isAllowed(t)) {
      return { status: "client_not_allowed" };
    }
    if (!this.passwords.has(t.email)) {
      await this.revokeRefreshFamily(t.family_id);
      return { status: "inactive_user" };
    }

    const cappedNextExpiresAt = new Date(Math.min(input.nextExpiresAt.getTime(), familyCapMs));
    if (cappedNextExpiresAt.getTime() <= nowMs) {
      return { status: "invalid" };
    }

    t.revoked_at = new Date();
    const nextFamilyExpiryMs = Math.min(
      Math.max(family.expires_at.getTime(), cappedNextExpiresAt.getTime()),
      familyCapMs,
    );
    family.expires_at = new Date(nextFamilyExpiryMs);
    this.refreshes.set(input.nextTokenHash, {
      token_hash: input.nextTokenHash,
      family_id: t.family_id,
      user_id: t.user_id,
      email: t.email,
      client_id: t.client_id,
      audience: t.audience,
      expires_at: cappedNextExpiresAt,
      revoked_at: null,
    });
    return { status: "ok", record: t };
  }

  async revokeRefreshFamily(familyId: string): Promise<void> {
    const now = new Date();
    const family = this.families.get(familyId);
    if (family && !family.revoked_at) {
      family.revoked_at = now;
    }
    for (const t of this.refreshes.values()) {
      if (t.family_id === familyId && !t.revoked_at) {
        t.revoked_at = now;
      }
    }
  }

  async revokeUserRefreshTokens(userId: string): Promise<void> {
    const familyIds = new Set<string>();
    for (const t of this.refreshes.values()) {
      if (t.user_id === userId) familyIds.add(t.family_id);
    }
    for (const fid of familyIds) {
      await this.revokeRefreshFamily(fid);
    }
  }

  async revokeRefreshTokensByEmail(email: string): Promise<void> {
    const familyIds = new Set<string>();
    for (const t of this.refreshes.values()) {
      if (t.email === email) familyIds.add(t.family_id);
    }
    for (const fid of familyIds) {
      await this.revokeRefreshFamily(fid);
    }
  }

  async deleteUserCodesByEmail(email: string): Promise<void> {
    for (const [k, c] of this.codes) {
      if (c.email === email) this.codes.delete(k);
    }
    for (let i = this.verifications.length - 1; i >= 0; i--) {
      if (this.verifications[i]!.email === email) {
        this.verifications.splice(i, 1);
      }
    }
  }

  async purgeExpired(): Promise<number> {
    return 0;
  }
}
