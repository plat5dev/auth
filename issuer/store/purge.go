package store

import (
	"context"
	"time"
)

const (
	purgeLockNamespace int32 = 0x70356175 // "p5au"
	purgeLockKey       int32 = 0x70757267 // "purg"
	purgeBatchSize           = 1000
)

// PurgeExpired removes expired sessions, codes, invites, and old refresh tokens
// in bounded chunks under a non-blocking session advisory lock so multiple
// replicas never fight over purge deletes.
func (s *PostgresStore) PurgeExpired(ctx context.Context) (int, error) {
	start := time.Now()
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		s.observe("purge_expired", start, err)
		return 0, err
	}
	defer conn.Release()

	var locked bool
	if err := conn.QueryRow(ctx, `SELECT pg_try_advisory_lock($1, $2)`, purgeLockNamespace, purgeLockKey).Scan(&locked); err != nil {
		s.observe("purge_expired", start, err)
		return 0, err
	}
	if !locked {
		s.observe("purge_expired", start, nil)
		return 0, nil
	}
	defer func() {
		unlockCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, uerr := conn.Exec(unlockCtx, `SELECT pg_advisory_unlock($1, $2)`, purgeLockNamespace, purgeLockKey); uerr != nil {
			_ = conn.Conn().Close(unlockCtx)
		}
	}()

	queries := []string{
		`DELETE FROM auth_sessions WHERE ctid IN (SELECT ctid FROM auth_sessions WHERE expires_at < now() LIMIT $1)`,
		`DELETE FROM auth_codes WHERE ctid IN (SELECT ctid FROM auth_codes WHERE expires_at < now() - interval '1 hour' LIMIT $1)`,
		`DELETE FROM verification_codes WHERE ctid IN (SELECT ctid FROM verification_codes WHERE expires_at < now() - interval '1 hour' LIMIT $1)`,
		`DELETE FROM refresh_tokens WHERE ctid IN (SELECT ctid FROM refresh_tokens WHERE expires_at < now() - interval '1 day' AND (revoked_at IS NULL OR revoked_at < now() - interval '30 days') LIMIT $1)`,
		`DELETE FROM refresh_token_families WHERE ctid IN (SELECT ctid FROM refresh_token_families WHERE expires_at < now() - interval '1 day' AND (revoked_at IS NULL OR revoked_at < now() - interval '30 days') AND NOT EXISTS (SELECT 1 FROM refresh_tokens rt WHERE rt.family_id = refresh_token_families.family_id) LIMIT $1)`,
		`DELETE FROM auth_invites WHERE ctid IN (SELECT ctid FROM auth_invites WHERE expires_at < now() - interval '7 days' OR (used_at IS NOT NULL AND used_at < now() - interval '7 days') LIMIT $1)`,
	}

	total := 0
	for _, q := range queries {
		for {
			if err := ctx.Err(); err != nil {
				s.observe("purge_expired", start, err)
				return total, err
			}
			tag, err := conn.Exec(ctx, q, purgeBatchSize)
			if err != nil {
				s.observe("purge_expired", start, err)
				return total, err
			}
			n := int(tag.RowsAffected())
			total += n
			if n < purgeBatchSize {
				break
			}
		}
	}
	s.observe("purge_expired", start, nil)
	return total, nil
}
