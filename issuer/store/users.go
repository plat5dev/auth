package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/oklog/ulid/v2"
)

func getOrCreateUserTx(ctx context.Context, tx pgx.Tx, provider, identifier string, initialEmailVerified bool) (User, error) {
	var u User
	err := tx.QueryRow(ctx, `
		SELECT u.id, u.email_verified
		FROM user_identities ui
		JOIN users u ON u.id = ui.user_id
		WHERE ui.provider = $1 AND ui.identifier = $2
		LIMIT 1
	`, provider, identifier).Scan(&u.ID, &u.EmailVerified)
	if err == nil {
		if initialEmailVerified && !u.EmailVerified {
			if _, uerr := tx.Exec(ctx, `UPDATE users SET email_verified = true WHERE id = $1`, u.ID); uerr != nil {
				return User{}, uerr
			}
			u.EmailVerified = true
		}
		return u, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return User{}, err
	}

	userID := ulid.Make().String()
	identityID := ulid.Make().String()
	if _, err := tx.Exec(ctx, `SAVEPOINT ensure_user`); err != nil {
		return User{}, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO users (id, email_verified) VALUES ($1, $2)`, userID, initialEmailVerified); err != nil {
		_, _ = tx.Exec(ctx, `ROLLBACK TO SAVEPOINT ensure_user`)
		return User{}, err
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO user_identities (id, user_id, provider, identifier)
		VALUES ($1, $2, $3, $4)
	`, identityID, userID, provider, identifier); err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			if _, rerr := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT ensure_user`); rerr != nil {
				return User{}, rerr
			}
			var existing User
			if qerr := tx.QueryRow(ctx, `
				SELECT u.id, u.email_verified
				FROM user_identities ui
				JOIN users u ON u.id = ui.user_id
				WHERE ui.provider = $1 AND ui.identifier = $2
				LIMIT 1
			`, provider, identifier).Scan(&existing.ID, &existing.EmailVerified); qerr != nil {
				return User{}, qerr
			}
			return existing, nil
		}
		_, _ = tx.Exec(ctx, `ROLLBACK TO SAVEPOINT ensure_user`)
		return User{}, err
	}
	if _, err := tx.Exec(ctx, `RELEASE SAVEPOINT ensure_user`); err != nil {
		return User{}, err
	}
	return User{ID: userID, EmailVerified: initialEmailVerified}, nil
}

func revokeTokensForUserAndEmailTx(ctx context.Context, tx pgx.Tx, userID, email string) error {
	if userID != "" {
		if _, err := tx.Exec(ctx, `
			UPDATE refresh_token_families
			SET revoked_at = COALESCE(revoked_at, now())
			WHERE family_id IN (SELECT DISTINCT family_id FROM refresh_tokens WHERE user_id = $1)
			  AND revoked_at IS NULL
		`, userID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			UPDATE refresh_tokens SET revoked_at = now()
			WHERE user_id = $1 AND revoked_at IS NULL
		`, userID); err != nil {
			return err
		}
	}
	if email != "" {
		if _, err := tx.Exec(ctx, `
			UPDATE refresh_token_families
			SET revoked_at = COALESCE(revoked_at, now())
			WHERE family_id IN (SELECT DISTINCT family_id FROM refresh_tokens WHERE email = $1)
			  AND revoked_at IS NULL
		`, email); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			UPDATE refresh_tokens SET revoked_at = now()
			WHERE email = $1 AND revoked_at IS NULL
		`, email); err != nil {
			return err
		}
	}
	return nil
}

func (s *PostgresStore) GetOrCreateUser(ctx context.Context, provider, identifier string) (User, error) {
	start := time.Now()
	var u User
	err := s.pool.QueryRow(ctx, `
		SELECT u.id, u.email_verified
		FROM user_identities ui
		JOIN users u ON u.id = ui.user_id
		WHERE ui.provider = $1 AND ui.identifier = $2
		LIMIT 1
	`, provider, identifier).Scan(&u.ID, &u.EmailVerified)
	if err == nil {
		s.observe("get_or_create_user", start, nil)
		return u, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		s.observe("get_or_create_user", start, err)
		return User{}, err
	}

	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var txErr error
		u, txErr = getOrCreateUserTx(ctx, tx, provider, identifier, true)
		return txErr
	})
	s.observe("get_or_create_user", start, err)
	return u, err
}

// SetUserPasswordAtomic upserts the password credential, ensures the user record
// with the requested email_verified flag, and revokes all active refresh tokens
// in one atomic transaction (for `auth user set` and `AUTH_DEV_USERS`).
func (s *PostgresStore) SetUserPasswordAtomic(ctx context.Context, email, passwordHash string, emailVerified bool) (User, error) {
	start := time.Now()
	var u User
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			INSERT INTO password_credentials (email, password_hash, updated_at)
			VALUES ($1, $2, now())
			ON CONFLICT (email) DO UPDATE
			SET password_hash = EXCLUDED.password_hash,
			    updated_at = now()
		`, email, passwordHash); err != nil {
			return err
		}
		var err error
		u, err = getOrCreateUserTx(ctx, tx, "password", email, emailVerified)
		if err != nil {
			return err
		}
		return revokeTokensForUserAndEmailTx(ctx, tx, u.ID, email)
	})
	s.observe("set_user_password_atomic", start, err)
	return u, err
}

// CompleteRegistrationAtomic consumes the verification code, creates the
// password credential (if absent), and creates the verified user record in one
// atomic transaction so crashes never leave orphan credentials.
func (s *PostgresStore) CompleteRegistrationAtomic(ctx context.Context, codeID, email, passwordHash string) (RegistrationStatus, User, error) {
	start := time.Now()
	var status RegistrationStatus
	var u User
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			UPDATE verification_codes
			SET used_at = now(), password_hash = NULL
			WHERE id = $1 AND used_at IS NULL AND expires_at > now()
		`, codeID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			status = RegisterCodeInvalid
			return nil
		}
		tag, err = tx.Exec(ctx, `
			INSERT INTO password_credentials (email, password_hash, updated_at)
			VALUES ($1, $2, now())
			ON CONFLICT (email) DO NOTHING
		`, email, passwordHash)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			status = RegisterConflict
			return nil
		}
		u, err = getOrCreateUserTx(ctx, tx, "password", email, true)
		if err != nil {
			return err
		}
		status = RegisterOK
		return nil
	})
	s.observe("complete_registration_atomic", start, err)
	return status, u, err
}

// CompletePasswordResetAtomic consumes the reset verification code, updates the
// password, marks the user's email verified (since the reset code proved inbox
// control), and revokes all active refresh tokens in a single atomic transaction.
func (s *PostgresStore) CompletePasswordResetAtomic(ctx context.Context, codeID, email, passwordHash string) (bool, error) {
	start := time.Now()
	var ok bool
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			UPDATE verification_codes
			SET used_at = now(), password_hash = NULL
			WHERE id = $1 AND used_at IS NULL AND expires_at > now()
		`, codeID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return nil
		}
		tag, err = tx.Exec(ctx, `
			UPDATE password_credentials
			SET password_hash = $2, updated_at = now()
			WHERE email = $1
		`, email, passwordHash)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return nil
		}
		u, err := getOrCreateUserTx(ctx, tx, "password", email, true)
		if err != nil {
			return err
		}
		if err := revokeTokensForUserAndEmailTx(ctx, tx, u.ID, email); err != nil {
			return err
		}
		ok = true
		return nil
	})
	s.observe("complete_password_reset_atomic", start, err)
	return ok, err
}

func (s *PostgresStore) SetPassword(ctx context.Context, email, passwordHash string) error {
	start := time.Now()
	_, err := s.pool.Exec(ctx, `
		INSERT INTO password_credentials (email, password_hash, updated_at)
		VALUES ($1, $2, now())
		ON CONFLICT (email) DO UPDATE
		SET password_hash = EXCLUDED.password_hash,
		    updated_at = now()
	`, email, passwordHash)
	s.observe("set_password", start, err)
	return err
}

func (s *PostgresStore) UpdatePassword(ctx context.Context, email, passwordHash string) (bool, error) {
	start := time.Now()
	tag, err := s.pool.Exec(ctx, `
		UPDATE password_credentials
		SET password_hash = $2, updated_at = now()
		WHERE email = $1
	`, email, passwordHash)
	s.observe("update_password", start, err)
	return tag.RowsAffected() > 0, err
}

func (s *PostgresStore) CreatePasswordIfAbsent(ctx context.Context, email, passwordHash string) (bool, error) {
	start := time.Now()
	tag, err := s.pool.Exec(ctx, `
		INSERT INTO password_credentials (email, password_hash, updated_at)
		VALUES ($1, $2, now())
		ON CONFLICT (email) DO NOTHING
	`, email, passwordHash)
	s.observe("create_password_if_absent", start, err)
	return tag.RowsAffected() > 0, err
}

func (s *PostgresStore) GetPasswordHash(ctx context.Context, email string) (string, bool, error) {
	start := time.Now()
	var hash string
	err := s.pool.QueryRow(ctx, `SELECT password_hash FROM password_credentials WHERE email = $1 LIMIT 1`, email).Scan(&hash)
	if errors.Is(err, pgx.ErrNoRows) {
		s.observe("get_password_hash", start, nil)
		return "", false, nil
	}
	s.observe("get_password_hash", start, err)
	if err != nil {
		return "", false, err
	}
	return hash, true, nil
}

func (s *PostgresStore) ListPasswordUsers(ctx context.Context) ([]PasswordUser, error) {
	start := time.Now()
	rows, err := s.pool.Query(ctx, `
		SELECT ui.user_id, ui.identifier, u.email_verified, ui.created_at
		FROM user_identities ui
		JOIN users u ON u.id = ui.user_id
		WHERE ui.provider = 'password'
		ORDER BY ui.created_at ASC
	`)
	s.observe("list_password_users", start, err)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PasswordUser
	for rows.Next() {
		var u PasswordUser
		if err := rows.Scan(&u.UserID, &u.Email, &u.EmailVerified, &u.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// DeleteUserAccount removes a password user's credentials, revokes sessions,
// removes orphaned `users` rows when the connected role holds DELETE on `users`,
// and reports whether any matching account existed.
func (s *PostgresStore) DeleteUserAccount(ctx context.Context, rawEmail string) (string, bool, error) {
	start := time.Now()
	email := NormalizeEmail(rawEmail)
	var found bool
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT user_id FROM user_identities WHERE provider = 'password' AND identifier = $1`, email)
		if err != nil {
			return err
		}
		userIDs, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `DELETE FROM password_credentials WHERE email = $1`, email)
		if err != nil {
			return err
		}
		if len(userIDs) > 0 || tag.RowsAffected() > 0 {
			found = true
		}
		for _, uid := range userIDs {
			if err := revokeTokensForUserAndEmailTx(ctx, tx, uid, ""); err != nil {
				return err
			}
		}
		if err := revokeTokensForUserAndEmailTx(ctx, tx, "", email); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM auth_codes WHERE email = $1`, email); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM verification_codes WHERE email = $1`, email); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM auth_invites WHERE email = $1 AND used_at IS NULL`, email); err != nil {
			return err
		}
		idTag, err := tx.Exec(ctx, `DELETE FROM user_identities WHERE provider = 'password' AND identifier = $1`, email)
		if err != nil {
			return err
		}
		if idTag.RowsAffected() > 0 {
			found = true
		}
		// Clean up orphaned `users` rows when connected with an admin/owner role
		// that holds DELETE on `users` (least-privilege runtime roles intentionally omit DELETE).
		if len(userIDs) > 0 {
			var canDeleteUsers bool
			if err := tx.QueryRow(ctx, `SELECT has_table_privilege(current_schema() || '.users', 'DELETE')`).Scan(&canDeleteUsers); err != nil {
				return err
			}
			if canDeleteUsers {
				for _, uid := range userIDs {
					if _, err := tx.Exec(ctx, `
						DELETE FROM users
						WHERE id = $1
						  AND NOT EXISTS (SELECT 1 FROM user_identities WHERE user_id = $1)
						  AND NOT EXISTS (SELECT 1 FROM refresh_tokens WHERE user_id = $1)
					`, uid); err != nil {
						return err
					}
				}
			}
		}
		return nil
	})
	s.observe("delete_user_account", start, err)
	return email, found, err
}
