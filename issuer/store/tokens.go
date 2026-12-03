package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

func (s *PostgresStore) CreateAuthCode(ctx context.Context, c AuthCode) error {
	start := time.Now()
	_, err := s.pool.Exec(ctx, `
		INSERT INTO auth_codes (
			code_hash, user_id, email, client_id, redirect_uri, audience, scope, nonce,
			code_challenge, code_challenge_method, expires_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
	`, c.CodeHash, c.UserID, c.Email, c.ClientID, c.RedirectURI, nullableText(c.Audience),
		c.Scope, nullableText(c.Nonce), c.CodeChallenge, c.CodeChallengeMethod, c.ExpiresAt)
	s.observe("create_auth_code", start, err)
	return err
}

func (s *PostgresStore) ConsumeAuthCode(ctx context.Context, codeHash string) (*AuthCode, error) {
	start := time.Now()
	var c AuthCode
	var aud, nonce *string
	err := s.pool.QueryRow(ctx, `
		WITH consumed AS (
			UPDATE auth_codes
			SET used_at = now()
			WHERE code_hash = $1 AND used_at IS NULL AND expires_at > now()
			RETURNING code_hash, user_id, email, client_id, redirect_uri, audience, scope, nonce,
			          code_challenge, code_challenge_method, expires_at, used_at
		)
		SELECT c.code_hash, c.user_id, c.email, u.email_verified, c.client_id, c.redirect_uri,
		       c.audience, c.scope, c.nonce, c.code_challenge, c.code_challenge_method,
		       c.expires_at, c.used_at
		FROM consumed c
		JOIN users u ON u.id = c.user_id
	`, codeHash).Scan(&c.CodeHash, &c.UserID, &c.Email, &c.EmailVerified, &c.ClientID, &c.RedirectURI, &aud, &c.Scope, &nonce,
		&c.CodeChallenge, &c.CodeChallengeMethod, &c.ExpiresAt, &c.UsedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		s.observe("consume_auth_code", start, nil)
		return nil, nil
	}
	s.observe("consume_auth_code", start, err)
	if err != nil {
		return nil, err
	}
	c.Audience = derefText(aud)
	c.Nonce = derefText(nonce)
	return &c, nil
}

func (s *PostgresStore) CreateRefreshToken(ctx context.Context, t RefreshToken) error {
	start := time.Now()
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			INSERT INTO refresh_token_families (family_id, expires_at)
			VALUES ($1, $2)
			ON CONFLICT (family_id) DO NOTHING
		`, t.FamilyID, t.ExpiresAt); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `
			INSERT INTO refresh_tokens (token_hash, family_id, user_id, email, client_id, audience, scope, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		`, t.TokenHash, t.FamilyID, t.UserID, t.Email, t.ClientID, nullableText(t.Audience), t.Scope, t.ExpiresAt)
		return err
	})
	s.observe("create_refresh_token", start, err)
	return err
}

func (s *PostgresStore) RotateRefreshToken(ctx context.Context, in RotateInput) (RotateResult, error) {
	start := time.Now()
	maxFamilyTTL := in.MaxFamilyTTL
	if maxFamilyTTL <= 0 {
		maxFamilyTTL = MaxRefreshFamilyTTL
	}
	var out RotateResult
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var familyID string
		err := tx.QueryRow(ctx, `SELECT family_id FROM refresh_tokens WHERE token_hash = $1 LIMIT 1`, in.TokenHash).Scan(&familyID)
		if errors.Is(err, pgx.ErrNoRows) {
			out = RotateResult{Status: RotateInvalid}
			return nil
		}
		if err != nil {
			return err
		}

		var famRevokedAt *time.Time
		var famExpiresAt, famCreatedAt, dbNow time.Time
		err = tx.QueryRow(ctx, `
			SELECT revoked_at, expires_at, created_at, now()
			FROM refresh_token_families
			WHERE family_id = $1
			FOR UPDATE
		`, familyID).Scan(&famRevokedAt, &famExpiresAt, &famCreatedAt, &dbNow)
		if errors.Is(err, pgx.ErrNoRows) {
			out = RotateResult{Status: RotateInvalid}
			return nil
		}
		if err != nil {
			return err
		}

		var rec RefreshToken
		var aud *string
		var expired bool
		err = tx.QueryRow(ctx, `
			SELECT rt.token_hash, rt.family_id, rt.user_id, rt.email, u.email_verified,
			       rt.client_id, rt.audience, rt.scope, rt.expires_at, rt.revoked_at,
			       (rt.expires_at <= now()) AS expired
			FROM refresh_tokens rt
			JOIN users u ON u.id = rt.user_id
			WHERE rt.token_hash = $1
			FOR UPDATE OF rt
		`, in.TokenHash).Scan(&rec.TokenHash, &rec.FamilyID, &rec.UserID, &rec.Email, &rec.EmailVerified,
			&rec.ClientID, &aud, &rec.Scope, &rec.ExpiresAt, &rec.RevokedAt, &expired)
		if errors.Is(err, pgx.ErrNoRows) {
			out = RotateResult{Status: RotateInvalid}
			return nil
		}
		if err != nil {
			return err
		}
		rec.Audience = derefText(aud)

		if famRevokedAt != nil || rec.RevokedAt != nil {
			if _, err := tx.Exec(ctx, `UPDATE refresh_token_families SET revoked_at = COALESCE(revoked_at, now()) WHERE family_id = $1`, familyID); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE refresh_tokens SET revoked_at = now() WHERE family_id = $1 AND revoked_at IS NULL`, familyID); err != nil {
				return err
			}
			out = RotateResult{Status: RotateReused, FamilyID: familyID}
			return nil
		}

		familyCap := famCreatedAt.Add(maxFamilyTTL)
		if expired || !familyCap.After(dbNow) {
			out = RotateResult{Status: RotateInvalid}
			return nil
		}
		if in.ClientID != "" && rec.ClientID != in.ClientID {
			out = RotateResult{Status: RotateClientMismatch}
			return nil
		}
		if in.IsAllowed != nil && !in.IsAllowed(rec.ClientID, rec.Audience) {
			out = RotateResult{Status: RotateClientNotAllowed}
			return nil
		}

		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM password_credentials WHERE email = $1)`, rec.Email).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			if _, err := tx.Exec(ctx, `UPDATE refresh_token_families SET revoked_at = COALESCE(revoked_at, now()) WHERE family_id = $1`, familyID); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE refresh_tokens SET revoked_at = now() WHERE family_id = $1 AND revoked_at IS NULL`, familyID); err != nil {
				return err
			}
			out = RotateResult{Status: RotateInactiveUser}
			return nil
		}

		cappedNext := in.NextExpiresAt
		if cappedNext.After(familyCap) {
			cappedNext = familyCap
		}
		if !cappedNext.After(dbNow) {
			out = RotateResult{Status: RotateInvalid}
			return nil
		}

		if _, err := tx.Exec(ctx, `UPDATE refresh_tokens SET revoked_at = now() WHERE token_hash = $1`, rec.TokenHash); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			UPDATE refresh_token_families
			SET expires_at = LEAST(GREATEST(expires_at, $2), $3)
			WHERE family_id = $1
		`, familyID, cappedNext, familyCap); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO refresh_tokens (token_hash, family_id, user_id, email, client_id, audience, scope, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		`, in.NextTokenHash, rec.FamilyID, rec.UserID, rec.Email, rec.ClientID, nullableText(rec.Audience), rec.Scope, cappedNext); err != nil {
			return err
		}

		out = RotateResult{Status: RotateOK, Record: &rec}
		return nil
	})
	s.observe("rotate_refresh_token", start, err)
	return out, err
}

func (s *PostgresStore) RevokeUserRefreshTokens(ctx context.Context, userID string) error {
	start := time.Now()
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		return revokeTokensForUserAndEmailTx(ctx, tx, userID, "")
	})
	s.observe("revoke_user_refresh_tokens", start, err)
	return err
}

func (s *PostgresStore) RevokeRefreshTokensByEmail(ctx context.Context, email string) error {
	start := time.Now()
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		return revokeTokensForUserAndEmailTx(ctx, tx, "", email)
	})
	s.observe("revoke_refresh_tokens_by_email", start, err)
	return err
}
