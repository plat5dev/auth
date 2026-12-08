-- Support 6-digit email verification codes for unlocked invites (/invite/<token>)
-- so every redeemed invite produces an email_verified = true account.
ALTER TABLE verification_codes
    ADD COLUMN IF NOT EXISTS invite_id TEXT REFERENCES auth_invites (id) ON DELETE CASCADE;

ALTER TABLE verification_codes
    ALTER COLUMN session_id DROP NOT NULL;

DO $$
DECLARE
    con RECORD;
BEGIN
    FOR con IN
        SELECT c.conname
        FROM pg_constraint c
        JOIN pg_class t ON t.oid = c.conrelid
        JOIN pg_namespace n ON n.oid = t.relnamespace
        WHERE n.nspname = current_schema()
          AND t.relname = 'verification_codes'
          AND c.contype = 'c'
    LOOP
        EXECUTE format('ALTER TABLE verification_codes DROP CONSTRAINT %I', con.conname);
    END LOOP;
END $$;

ALTER TABLE verification_codes
    ADD CONSTRAINT verification_codes_purpose_check
        CHECK (purpose IN ('register', 'reset', 'invite')),
    ADD CONSTRAINT verification_codes_binding_check
        CHECK (
            (purpose IN ('register', 'reset') AND session_id IS NOT NULL AND invite_id IS NULL)
            OR (purpose = 'invite' AND invite_id IS NOT NULL AND session_id IS NULL)
        );

CREATE INDEX IF NOT EXISTS verification_codes_invite_lookup_idx
    ON verification_codes (purpose, email, invite_id, created_at DESC)
    WHERE invite_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS verification_codes_invite_id_idx
    ON verification_codes (invite_id)
    WHERE invite_id IS NOT NULL;
