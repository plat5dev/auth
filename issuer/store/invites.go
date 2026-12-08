package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/oklog/ulid/v2"

	"github.com/plat5dev/auth/crypto"
)

func (s *PostgresStore) CreateInvite(ctx context.Context, rawEmail string, ttl time.Duration) (*CreatedInvite, error) {
	start := time.Now()
	email := ""
	if strings.TrimSpace(rawEmail) != "" {
		email = NormalizeEmail(rawEmail)
		if !IsValidEmail(email) {
			return nil, fmt.Errorf("invalid email address: %q", rawEmail)
		}
	}
	if ttl <= 0 {
		ttl = 7 * 24 * time.Hour
	}
	id := ulid.Make().String()
	token, err := crypto.RandomToken(32)
	if err != nil {
		return nil, err
	}
	tokenHash := crypto.SHA256Hex(token)
	expiresAt := time.Now().Add(ttl)
	_, err = s.pool.Exec(ctx, `
		INSERT INTO auth_invites (id, token_hash, email, expires_at)
		VALUES ($1, $2, $3, $4)
	`, id, tokenHash, nullableText(email), expiresAt)
	s.observe("create_invite", start, err)
	if err != nil {
		return nil, err
	}
	return &CreatedInvite{ID: id, Token: token, Email: email, ExpiresAt: expiresAt}, nil
}

func (s *PostgresStore) FindValidInvite(ctx context.Context, token string) (*Invite, error) {
	start := time.Now()
	var inv Invite
	var email *string
	err := s.pool.QueryRow(ctx, `
		SELECT id, email, expires_at, used_at, created_at
		FROM auth_invites
		WHERE token_hash = $1 AND used_at IS NULL AND expires_at > now()
		LIMIT 1
	`, crypto.SHA256Hex(token)).Scan(&inv.ID, &email, &inv.ExpiresAt, &inv.UsedAt, &inv.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		s.observe("find_valid_invite", start, nil)
		return nil, nil
	}
	s.observe("find_valid_invite", start, err)
	if err != nil {
		return nil, err
	}
	inv.Email = derefText(email)
	return &inv, nil
}

// RedeemInvite atomically validates and marks an email-locked invite used,
// inserts the password credential, and creates the verified user account
// (email_verified = true). Unlocked invites require email verification via
// RedeemInviteWithCode and return RedeemCodeInvalid if called without a code.
func (s *PostgresStore) RedeemInvite(ctx context.Context, token, email, passwordHash string) (RedeemStatus, *Invite, User, error) {
	return s.redeemInvite(ctx, token, "", email, passwordHash)
}

// RedeemInviteWithCode atomically validates an invite, consumes the matching
// invite email verification code (codeID), inserts the password credential,
// marks the invite used, and creates the verified user account
// (email_verified = true).
func (s *PostgresStore) RedeemInviteWithCode(ctx context.Context, token, codeID, email, passwordHash string) (RedeemStatus, *Invite, User, error) {
	return s.redeemInvite(ctx, token, codeID, email, passwordHash)
}

func (s *PostgresStore) redeemInvite(ctx context.Context, token, codeID, email, passwordHash string) (RedeemStatus, *Invite, User, error) {
	start := time.Now()
	tokenHash := crypto.SHA256Hex(token)
	var status RedeemStatus
	var invOut *Invite
	var userOut User
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var inv Invite
		var lockedEmail *string
		err := tx.QueryRow(ctx, `
			SELECT id, email, expires_at, used_at, created_at
			FROM auth_invites
			WHERE token_hash = $1 AND used_at IS NULL AND expires_at > now()
			FOR NO KEY UPDATE
		`, tokenHash).Scan(&inv.ID, &lockedEmail, &inv.ExpiresAt, &inv.UsedAt, &inv.CreatedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			status = RedeemInvalid
			return nil
		}
		if err != nil {
			return err
		}
		inv.Email = derefText(lockedEmail)
		targetEmail := NormalizeEmail(email)
		emailLocked := inv.Email != ""
		if emailLocked {
			targetEmail = NormalizeEmail(inv.Email)
		} else {
			if codeID == "" {
				status = RedeemCodeInvalid
				return nil
			}
			codeTag, err := tx.Exec(ctx, `
				UPDATE verification_codes
				SET used_at = now(), password_hash = NULL
				WHERE id = $1
				  AND purpose = $2
				  AND invite_id = $3
				  AND email = $4
				  AND used_at IS NULL
				  AND expires_at > now()
			`, codeID, string(PurposeInvite), inv.ID, targetEmail)
			if err != nil {
				return err
			}
			if codeTag.RowsAffected() == 0 {
				status = RedeemCodeInvalid
				return nil
			}
		}
		tag, err := tx.Exec(ctx, `
			INSERT INTO password_credentials (email, password_hash, updated_at)
			VALUES ($1, $2, now())
			ON CONFLICT (email) DO NOTHING
		`, targetEmail, passwordHash)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			status = RedeemConflict
			return nil
		}
		if err := tx.QueryRow(ctx, `
			UPDATE auth_invites SET used_at = now()
			WHERE id = $1
			RETURNING used_at
		`, inv.ID).Scan(&inv.UsedAt); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			UPDATE verification_codes
			SET used_at = now(), password_hash = NULL
			WHERE invite_id = $1 AND used_at IS NULL
		`, inv.ID); err != nil {
			return err
		}
		userOut, err = getOrCreateUserTx(ctx, tx, "password", targetEmail, true)
		if err != nil {
			return err
		}
		status = RedeemOK
		invOut = &inv
		return nil
	})
	s.observe("redeem_invite", start, err)
	return status, invOut, userOut, err
}

func (s *PostgresStore) ListInvites(ctx context.Context) ([]Invite, error) {
	start := time.Now()
	rows, err := s.pool.Query(ctx, `
		SELECT id, email, expires_at, used_at, created_at
		FROM auth_invites
		ORDER BY created_at DESC
		LIMIT 100
	`)
	s.observe("list_invites", start, err)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Invite
	for rows.Next() {
		var inv Invite
		var email *string
		if err := rows.Scan(&inv.ID, &email, &inv.ExpiresAt, &inv.UsedAt, &inv.CreatedAt); err != nil {
			return nil, err
		}
		inv.Email = derefText(email)
		out = append(out, inv)
	}
	return out, rows.Err()
}

func (s *PostgresStore) RevokeInvite(ctx context.Context, id string) (bool, error) {
	start := time.Now()
	tag, err := s.pool.Exec(ctx, `DELETE FROM auth_invites WHERE id = $1`, id)
	s.observe("revoke_invite", start, err)
	return tag.RowsAffected() > 0, err
}
