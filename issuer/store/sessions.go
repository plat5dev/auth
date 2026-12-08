package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/oklog/ulid/v2"
)

func (s *PostgresStore) CreateSession(ctx context.Context, sess AuthSession) error {
	start := time.Now()
	_, err := s.pool.Exec(ctx, `
		INSERT INTO auth_sessions (
			id, client_id, redirect_uri, audience, scope, nonce, state,
			code_challenge, code_challenge_method, expires_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
	`, sess.ID, sess.ClientID, sess.RedirectURI, nullableText(sess.Audience),
		sess.Scope, nullableText(sess.Nonce), nullableText(sess.State),
		sess.CodeChallenge, sess.CodeChallengeMethod, sess.ExpiresAt)
	s.observe("create_session", start, err)
	return err
}

func (s *PostgresStore) GetSession(ctx context.Context, id string) (*AuthSession, error) {
	start := time.Now()
	var sess AuthSession
	var aud, nonce, state *string
	err := s.pool.QueryRow(ctx, `
		SELECT id, client_id, redirect_uri, audience, scope, nonce, state,
		       code_challenge, code_challenge_method, expires_at
		FROM auth_sessions
		WHERE id = $1 AND expires_at > now()
		LIMIT 1
	`, id).Scan(&sess.ID, &sess.ClientID, &sess.RedirectURI, &aud, &sess.Scope, &nonce, &state,
		&sess.CodeChallenge, &sess.CodeChallengeMethod, &sess.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		s.observe("get_session", start, nil)
		return nil, nil
	}
	s.observe("get_session", start, err)
	if err != nil {
		return nil, err
	}
	sess.Audience = derefText(aud)
	sess.Nonce = derefText(nonce)
	sess.State = derefText(state)
	return &sess, nil
}

func (s *PostgresStore) ConsumeSession(ctx context.Context, id string) (bool, error) {
	start := time.Now()
	tag, err := s.pool.Exec(ctx, `DELETE FROM auth_sessions WHERE id = $1 AND expires_at > now()`, id)
	s.observe("consume_session", start, err)
	return tag.RowsAffected() > 0, err
}

func (s *PostgresStore) CreateVerificationCode(ctx context.Context, v VerificationCode) (string, error) {
	start := time.Now()
	id := ulid.Make().String()
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if v.Purpose == PurposeInvite {
			// Acquire FOR KEY SHARE on the parent invite row BEFORE updating
			// verification_codes so lock ordering (auth_invites -> verification_codes)
			// matches redeemInvite and RevokeInvite, preventing AB-BA deadlocks.
			if v.InviteID != "" {
				var ok int
				err := tx.QueryRow(ctx, `
					SELECT 1 FROM auth_invites
					WHERE id = $1 AND used_at IS NULL AND expires_at > now()
					FOR KEY SHARE
				`, v.InviteID).Scan(&ok)
				if errors.Is(err, pgx.ErrNoRows) {
					return ErrInviteInvalid
				}
				if err != nil {
					return err
				}
			}
			if _, err := tx.Exec(ctx, `
				UPDATE verification_codes
				SET used_at = now(), password_hash = NULL
				WHERE purpose = $1 AND email = $2 AND invite_id = $3 AND used_at IS NULL
			`, string(v.Purpose), v.Email, v.InviteID); err != nil {
				return err
			}
		} else {
			if _, err := tx.Exec(ctx, `
				UPDATE verification_codes
				SET used_at = now(), password_hash = NULL
				WHERE purpose = $1 AND email = $2 AND session_id = $3 AND used_at IS NULL
			`, string(v.Purpose), v.Email, v.SessionID); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, `
			INSERT INTO verification_codes (id, purpose, email, session_id, invite_id, code_hash, password_hash, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		`, id, string(v.Purpose), v.Email, nullableText(v.SessionID), nullableText(v.InviteID), v.CodeHash, nullableText(v.PasswordHash), v.ExpiresAt)
		return err
	})
	obsErr := err
	if errors.Is(err, ErrInviteInvalid) {
		obsErr = nil
	}
	s.observe("create_verification_code", start, obsErr)
	if err != nil {
		return "", err
	}
	return id, nil
}

// ClaimVerificationAttempt atomically increments the attempt counter for the
// newest active verification code matching (purpose, email, bindingID), where
// bindingID is session_id for register/reset and invite_id for invite.
func (s *PostgresStore) ClaimVerificationAttempt(ctx context.Context, purpose VerificationPurpose, email, bindingID string, maxAttempts int) (*VerificationCode, error) {
	start := time.Now()
	var v VerificationCode
	var purposeStr string
	var sessionID, inviteID, pwHash *string
	query := `
		UPDATE verification_codes
		SET attempts = attempts + 1
		WHERE id = (
			SELECT id FROM verification_codes
			WHERE purpose = $1 AND email = $2 AND session_id = $3
			  AND used_at IS NULL AND expires_at > now()
			ORDER BY created_at DESC
			LIMIT 1
		)
		  AND used_at IS NULL
		  AND expires_at > now()
		  AND attempts < $4
		RETURNING id, purpose, email, session_id, invite_id, code_hash, password_hash, attempts, expires_at, used_at
	`
	if purpose == PurposeInvite {
		query = `
			UPDATE verification_codes
			SET attempts = attempts + 1
			WHERE id = (
				SELECT id FROM verification_codes
				WHERE purpose = $1 AND email = $2 AND invite_id = $3
				  AND used_at IS NULL AND expires_at > now()
				ORDER BY created_at DESC
				LIMIT 1
			)
			  AND used_at IS NULL
			  AND expires_at > now()
			  AND attempts < $4
			RETURNING id, purpose, email, session_id, invite_id, code_hash, password_hash, attempts, expires_at, used_at
		`
	}
	err := s.pool.QueryRow(ctx, query, string(purpose), email, bindingID, maxAttempts).Scan(
		&v.ID, &purposeStr, &v.Email, &sessionID, &inviteID, &v.CodeHash, &pwHash, &v.Attempts, &v.ExpiresAt, &v.UsedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		s.observe("claim_verification_attempt", start, nil)
		return nil, nil
	}
	s.observe("claim_verification_attempt", start, err)
	if err != nil {
		return nil, err
	}
	v.Purpose = VerificationPurpose(purposeStr)
	v.SessionID = derefText(sessionID)
	v.InviteID = derefText(inviteID)
	v.PasswordHash = derefText(pwHash)
	return &v, nil
}

func (s *PostgresStore) ConsumeVerificationCode(ctx context.Context, id string) (bool, error) {
	start := time.Now()
	tag, err := s.pool.Exec(ctx, `
		UPDATE verification_codes
		SET used_at = now(), password_hash = NULL
		WHERE id = $1 AND used_at IS NULL AND expires_at > now()
	`, id)
	s.observe("consume_verification_code", start, err)
	return tag.RowsAffected() > 0, err
}
