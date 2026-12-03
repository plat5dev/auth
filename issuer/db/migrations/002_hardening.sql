-- Track real per-user email verification status (false on unlocked invites
-- until email-code verified) instead of hardcoding email_verified: true.
ALTER TABLE users
    ADD COLUMN IF NOT EXISTS email_verified BOOLEAN NOT NULL DEFAULT true;

-- Support signing key revocation (S-4) and AES-256-GCM envelope ciphertext
-- stored in private_jwk (converting legacy JSONB plaintext safely to TEXT).
ALTER TABLE signing_keys
    ADD COLUMN IF NOT EXISTS revoked_at TIMESTAMPTZ;

DO $$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM information_schema.columns
        WHERE table_schema = current_schema()
          AND table_name = 'signing_keys'
          AND column_name = 'private_jwk'
          AND data_type <> 'text'
    ) THEN
        ALTER TABLE signing_keys
            ALTER COLUMN private_jwk TYPE TEXT USING private_jwk::text;
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS signing_keys_unrevoked_idx
    ON signing_keys (created_at DESC)
    WHERE revoked_at IS NULL;
