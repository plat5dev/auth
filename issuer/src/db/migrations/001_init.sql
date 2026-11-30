-- Users and external/local identities.
CREATE TABLE IF NOT EXISTS users (
    id          TEXT PRIMARY KEY,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS user_identities (
    id           TEXT PRIMARY KEY,
    user_id      TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    provider     TEXT NOT NULL,
    identifier   TEXT NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (provider, identifier)
);

CREATE INDEX IF NOT EXISTS user_identities_user_id_idx
    ON user_identities (user_id);

-- Argon2id password credentials keyed by normalized lowercase email.
CREATE TABLE IF NOT EXISTS password_credentials (
    email          TEXT PRIMARY KEY,
    password_hash  TEXT NOT NULL,
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- JWS signing keys (ES256). Active key signs new tokens; all keys are published in JWKS.
CREATE TABLE IF NOT EXISTS signing_keys (
    kid          TEXT PRIMARY KEY,
    alg          TEXT NOT NULL,
    public_jwk   JSONB NOT NULL,
    private_jwk  JSONB NOT NULL,
    active       BOOLEAN NOT NULL DEFAULT true,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Short-lived browser authorization sessions bound to an HttpOnly cookie.
CREATE TABLE IF NOT EXISTS auth_sessions (
    id                     TEXT PRIMARY KEY,
    client_id              TEXT NOT NULL,
    redirect_uri           TEXT NOT NULL,
    audience               TEXT,
    state                  TEXT,
    scope                  TEXT,
    code_challenge         TEXT,
    code_challenge_method  TEXT,
    expires_at             TIMESTAMPTZ NOT NULL,
    created_at             TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS auth_sessions_expires_at_idx
    ON auth_sessions (expires_at);

-- Single-use OAuth 2.0 authorization codes (60s TTL).
CREATE TABLE IF NOT EXISTS auth_codes (
    code_hash              TEXT PRIMARY KEY,
    user_id                TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    email                  TEXT NOT NULL,
    client_id              TEXT NOT NULL,
    redirect_uri           TEXT NOT NULL,
    audience               TEXT,
    scope                  TEXT,
    code_challenge         TEXT,
    code_challenge_method  TEXT,
    expires_at             TIMESTAMPTZ NOT NULL,
    used_at                TIMESTAMPTZ,
    created_at             TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS auth_codes_expires_at_idx
    ON auth_codes (expires_at);

-- Rotating OAuth 2.0 refresh tokens with reuse detection per family_id.
CREATE TABLE IF NOT EXISTS refresh_tokens (
    token_hash   TEXT PRIMARY KEY,
    family_id    TEXT NOT NULL,
    user_id      TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    email        TEXT NOT NULL,
    client_id    TEXT NOT NULL,
    audience     TEXT,
    scope        TEXT,
    expires_at   TIMESTAMPTZ NOT NULL,
    revoked_at   TIMESTAMPTZ,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS refresh_tokens_family_id_idx
    ON refresh_tokens (family_id);

CREATE INDEX IF NOT EXISTS refresh_tokens_expires_at_idx
    ON refresh_tokens (expires_at);

-- 6-digit email verification codes for self-service registration and password reset.
CREATE TABLE IF NOT EXISTS verification_codes (
    id             TEXT PRIMARY KEY,
    purpose        TEXT NOT NULL,
    email          TEXT NOT NULL,
    code_hash      TEXT NOT NULL,
    password_hash  TEXT,
    attempts       INT NOT NULL DEFAULT 0,
    expires_at     TIMESTAMPTZ NOT NULL,
    used_at        TIMESTAMPTZ,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS verification_codes_lookup_idx
    ON verification_codes (purpose, email, created_at DESC);

CREATE INDEX IF NOT EXISTS verification_codes_expires_at_idx
    ON verification_codes (expires_at);

-- Single-use admin signup invite links (/invite/<token>).
CREATE TABLE IF NOT EXISTS auth_invites (
    id          TEXT PRIMARY KEY,
    token_hash  TEXT NOT NULL UNIQUE,
    email       TEXT,
    expires_at  TIMESTAMPTZ NOT NULL,
    used_at     TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS auth_invites_expires_at_idx
    ON auth_invites (expires_at);
