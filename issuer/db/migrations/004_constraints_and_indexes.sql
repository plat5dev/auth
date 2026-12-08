-- no-transaction

-- Enforce that a signing key cannot simultaneously be active and revoked.
-- Added NOT VALID (metadata-only lock) then validated under SHARE UPDATE EXCLUSIVE
-- so live reads/writes on signing_keys are not blocked during table scans.
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint c
        JOIN pg_class t ON t.oid = c.conrelid
        JOIN pg_namespace n ON n.oid = t.relnamespace
        WHERE n.nspname = current_schema()
          AND t.relname = 'signing_keys'
          AND c.conname = 'signing_keys_active_not_revoked_check'
    ) THEN
        ALTER TABLE signing_keys
            ADD CONSTRAINT signing_keys_active_not_revoked_check
            CHECK (NOT (active AND revoked_at IS NOT NULL)) NOT VALID;
    END IF;
END $$;

ALTER TABLE signing_keys
    VALIDATE CONSTRAINT signing_keys_active_not_revoked_check;

-- Hot email/listing lookup indexes used by account deletion and invite listing.
CREATE INDEX CONCURRENTLY IF NOT EXISTS auth_codes_email_idx
    ON auth_codes (email);

CREATE INDEX CONCURRENTLY IF NOT EXISTS verification_codes_email_idx
    ON verification_codes (email);

CREATE INDEX CONCURRENTLY IF NOT EXISTS auth_invites_unused_email_idx
    ON auth_invites (email)
    WHERE used_at IS NULL;

CREATE INDEX CONCURRENTLY IF NOT EXISTS auth_invites_created_at_idx
    ON auth_invites (created_at DESC);

-- Drop dead write-amplifying indexes on refresh token revocation timestamps.
DROP INDEX CONCURRENTLY IF EXISTS refresh_token_families_revoked_at_idx;
DROP INDEX CONCURRENTLY IF EXISTS refresh_tokens_revoked_at_idx;

-- Replace full index on auth_invites(used_at) with a partial index covering only
-- redeemed invites (matching PurgeExpired's `used_at IS NOT NULL AND used_at < ...`).
DROP INDEX CONCURRENTLY IF EXISTS auth_invites_used_at_idx;
CREATE INDEX CONCURRENTLY IF NOT EXISTS auth_invites_used_at_idx
    ON auth_invites (used_at)
    WHERE used_at IS NOT NULL;
