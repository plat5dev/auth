package store

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/oklog/ulid/v2"

	"github.com/plat5dev/auth/crypto"
)

const MaxRefreshFamilyTTL = 90 * 24 * time.Hour

var emailRe = regexp.MustCompile(`^[^\s@]+@[^\s@]+\.[^\s@]+$`)

// NormalizeEmail trims and lowercases an email address.
func NormalizeEmail(raw string) string {
	return strings.ToLower(strings.TrimSpace(raw))
}

// IsValidEmail checks basic email structure.
func IsValidEmail(email string) bool {
	return emailRe.MatchString(email)
}

// AuthSession represents a short-lived browser authorization session.
type AuthSession struct {
	ID                  string
	ClientID            string
	RedirectURI         string
	Audience            string
	Scope               string
	Nonce               string
	State               string
	CodeChallenge       string
	CodeChallengeMethod string
	ExpiresAt           time.Time
}

// AuthCode represents a single-use OAuth 2.0 / OIDC authorization code.
type AuthCode struct {
	CodeHash            string
	UserID              string
	Email               string
	ClientID            string
	RedirectURI         string
	Audience            string
	Scope               string
	Nonce               string
	CodeChallenge       string
	CodeChallengeMethod string
	ExpiresAt           time.Time
	UsedAt              *time.Time
}

// RefreshToken represents a rotating refresh token bound to a token family.
type RefreshToken struct {
	TokenHash string
	FamilyID  string
	UserID    string
	Email     string
	ClientID  string
	Audience  string
	Scope     string
	ExpiresAt time.Time
	RevokedAt *time.Time
}

type RotateStatus string

const (
	RotateOK               RotateStatus = "ok"
	RotateReused           RotateStatus = "reused"
	RotateClientMismatch   RotateStatus = "client_mismatch"
	RotateClientNotAllowed RotateStatus = "client_not_allowed"
	RotateInactiveUser     RotateStatus = "inactive_user"
	RotateInvalid          RotateStatus = "invalid"
)

type RotateInput struct {
	TokenHash     string
	NextTokenHash string
	NextExpiresAt time.Time
	ClientID      string
	IsAllowed     func(clientID, audience string) bool
	MaxFamilyTTL  time.Duration
}

type RotateResult struct {
	Status   RotateStatus
	Record   *RefreshToken
	FamilyID string
}

type VerificationPurpose string

const (
	PurposeRegister VerificationPurpose = "register"
	PurposeReset    VerificationPurpose = "reset"
)

type VerificationCode struct {
	ID           string
	Purpose      VerificationPurpose
	Email        string
	SessionID    string
	CodeHash     string
	PasswordHash string
	Attempts     int
	ExpiresAt    time.Time
	UsedAt       *time.Time
}

type Invite struct {
	ID        string
	Email     string
	ExpiresAt time.Time
	UsedAt    *time.Time
	CreatedAt time.Time
}

type CreatedInvite struct {
	ID        string
	Token     string
	Email     string
	ExpiresAt time.Time
}

type RedeemStatus string

const (
	RedeemOK       RedeemStatus = "ok"
	RedeemInvalid  RedeemStatus = "invalid"
	RedeemConflict RedeemStatus = "conflict"
)

type PasswordUser struct {
	UserID    string
	Email     string
	CreatedAt time.Time
}

// Store defines all persistence operations for the auth issuer & admin CLI.
type Store interface {
	// Users & credentials
	GetOrCreateUser(ctx context.Context, provider, identifier string) (string, error)
	SetPassword(ctx context.Context, email, passwordHash string) error
	UpdatePassword(ctx context.Context, email, passwordHash string) (bool, error)
	CreatePasswordIfAbsent(ctx context.Context, email, passwordHash string) (bool, error)
	GetPasswordHash(ctx context.Context, email string) (string, bool, error)
	ListPasswordUsers(ctx context.Context) ([]PasswordUser, error)
	DeleteUserAccount(ctx context.Context, email string) (string, error)

	// Sessions & verification codes
	CreateSession(ctx context.Context, s AuthSession) error
	GetSession(ctx context.Context, id string) (*AuthSession, error)
	ConsumeSession(ctx context.Context, id string) (bool, error)
	CreateVerificationCode(ctx context.Context, v VerificationCode) (string, error)
	ClaimVerificationAttempt(ctx context.Context, purpose VerificationPurpose, email, sessionID string, maxAttempts int) (*VerificationCode, error)
	ConsumeVerificationCode(ctx context.Context, id string) (bool, error)

	// Auth codes & refresh tokens
	CreateAuthCode(ctx context.Context, c AuthCode) error
	ConsumeAuthCode(ctx context.Context, codeHash string) (*AuthCode, error)
	CreateRefreshToken(ctx context.Context, t RefreshToken) error
	RotateRefreshToken(ctx context.Context, in RotateInput) (RotateResult, error)
	RevokeUserRefreshTokens(ctx context.Context, userID string) error
	RevokeRefreshTokensByEmail(ctx context.Context, email string) error

	// Invites
	CreateInvite(ctx context.Context, email string, ttl time.Duration) (*CreatedInvite, error)
	FindValidInvite(ctx context.Context, token string) (*Invite, error)
	RedeemInvite(ctx context.Context, token, email, passwordHash string) (RedeemStatus, *Invite, error)
	ListInvites(ctx context.Context) ([]Invite, error)
	RevokeInvite(ctx context.Context, id string) (bool, error)

	// Maintenance
	PurgeExpired(ctx context.Context) (int, error)
}

func nullableText(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func derefText(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// PostgresStore implements Store backed by PostgreSQL (`users` schema).
type PostgresStore struct {
	pool *pgxpool.Pool
}

func NewPostgresStore(pool *pgxpool.Pool) *PostgresStore {
	return &PostgresStore{pool: pool}
}

func (s *PostgresStore) GetOrCreateUser(ctx context.Context, provider, identifier string) (string, error) {
	var userID string
	err := s.pool.QueryRow(ctx, `
		SELECT user_id FROM user_identities
		WHERE provider = $1 AND identifier = $2
		LIMIT 1
	`, provider, identifier).Scan(&userID)
	if err == nil {
		return userID, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return "", err
	}

	userID = ulid.Make().String()
	identityID := ulid.Make().String()
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO users (id) VALUES ($1)`, userID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `
			INSERT INTO user_identities (id, user_id, provider, identifier)
			VALUES ($1, $2, $3, $4)
		`, identityID, userID, provider, identifier)
		return err
	})
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			var existing string
			if qerr := s.pool.QueryRow(ctx, `
				SELECT user_id FROM user_identities
				WHERE provider = $1 AND identifier = $2
				LIMIT 1
			`, provider, identifier).Scan(&existing); qerr == nil {
				return existing, nil
			}
		}
		return "", err
	}
	return userID, nil
}

func (s *PostgresStore) SetPassword(ctx context.Context, email, passwordHash string) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO password_credentials (email, password_hash, updated_at)
		VALUES ($1, $2, now())
		ON CONFLICT (email) DO UPDATE
		SET password_hash = EXCLUDED.password_hash,
		    updated_at = now()
	`, email, passwordHash)
	return err
}

func (s *PostgresStore) UpdatePassword(ctx context.Context, email, passwordHash string) (bool, error) {
	tag, err := s.pool.Exec(ctx, `
		UPDATE password_credentials
		SET password_hash = $2, updated_at = now()
		WHERE email = $1
	`, email, passwordHash)
	return tag.RowsAffected() > 0, err
}

func (s *PostgresStore) CreatePasswordIfAbsent(ctx context.Context, email, passwordHash string) (bool, error) {
	tag, err := s.pool.Exec(ctx, `
		INSERT INTO password_credentials (email, password_hash, updated_at)
		VALUES ($1, $2, now())
		ON CONFLICT (email) DO NOTHING
	`, email, passwordHash)
	return tag.RowsAffected() > 0, err
}

func (s *PostgresStore) GetPasswordHash(ctx context.Context, email string) (string, bool, error) {
	var hash string
	err := s.pool.QueryRow(ctx, `SELECT password_hash FROM password_credentials WHERE email = $1 LIMIT 1`, email).Scan(&hash)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return hash, true, nil
}

func (s *PostgresStore) ListPasswordUsers(ctx context.Context) ([]PasswordUser, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT user_id, identifier, created_at
		FROM user_identities
		WHERE provider = 'password'
		ORDER BY created_at ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PasswordUser
	for rows.Next() {
		var u PasswordUser
		if err := rows.Scan(&u.UserID, &u.Email, &u.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *PostgresStore) DeleteUserAccount(ctx context.Context, rawEmail string) (string, error) {
	email := NormalizeEmail(rawEmail)
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT user_id FROM user_identities WHERE provider = 'password' AND identifier = $1`, email)
		if err != nil {
			return err
		}
		userIDs, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM password_credentials WHERE email = $1`, email); err != nil {
			return err
		}
		for _, uid := range userIDs {
			if _, err := tx.Exec(ctx, `
				UPDATE refresh_token_families
				SET revoked_at = COALESCE(revoked_at, now())
				WHERE family_id IN (SELECT DISTINCT family_id FROM refresh_tokens WHERE user_id = $1)
				  AND revoked_at IS NULL
			`, uid); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `
				UPDATE refresh_tokens SET revoked_at = now()
				WHERE user_id = $1 AND revoked_at IS NULL
			`, uid); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `
			UPDATE refresh_token_families
			SET revoked_at = COALESCE(revoked_at, now())
			WHERE family_id IN (SELECT DISTINCT family_id FROM refresh_tokens WHERE email = $1)
			  AND revoked_at IS NULL
		`, email); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE refresh_tokens SET revoked_at = now() WHERE email = $1 AND revoked_at IS NULL`, email); err != nil {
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
		_, err = tx.Exec(ctx, `DELETE FROM user_identities WHERE provider = 'password' AND identifier = $1`, email)
		return err
	})
	return email, err
}

func (s *PostgresStore) CreateSession(ctx context.Context, sess AuthSession) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO auth_sessions (
			id, client_id, redirect_uri, audience, scope, nonce, state,
			code_challenge, code_challenge_method, expires_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
	`, sess.ID, sess.ClientID, sess.RedirectURI, nullableText(sess.Audience),
		sess.Scope, nullableText(sess.Nonce), nullableText(sess.State),
		sess.CodeChallenge, sess.CodeChallengeMethod, sess.ExpiresAt)
	return err
}

func (s *PostgresStore) GetSession(ctx context.Context, id string) (*AuthSession, error) {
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
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	sess.Audience = derefText(aud)
	sess.Nonce = derefText(nonce)
	sess.State = derefText(state)
	return &sess, nil
}

func (s *PostgresStore) ConsumeSession(ctx context.Context, id string) (bool, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM auth_sessions WHERE id = $1 AND expires_at > now()`, id)
	return tag.RowsAffected() > 0, err
}

func (s *PostgresStore) CreateVerificationCode(ctx context.Context, v VerificationCode) (string, error) {
	id := ulid.Make().String()
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			UPDATE verification_codes
			SET used_at = now(), password_hash = NULL
			WHERE purpose = $1 AND email = $2 AND session_id = $3 AND used_at IS NULL
		`, string(v.Purpose), v.Email, v.SessionID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `
			INSERT INTO verification_codes (id, purpose, email, session_id, code_hash, password_hash, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7)
		`, id, string(v.Purpose), v.Email, v.SessionID, v.CodeHash, nullableText(v.PasswordHash), v.ExpiresAt)
		return err
	})
	return id, err
}

func (s *PostgresStore) ClaimVerificationAttempt(ctx context.Context, purpose VerificationPurpose, email, sessionID string, maxAttempts int) (*VerificationCode, error) {
	var v VerificationCode
	var purposeStr string
	var pwHash *string
	err := s.pool.QueryRow(ctx, `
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
		RETURNING id, purpose, email, session_id, code_hash, password_hash, attempts, expires_at, used_at
	`, string(purpose), email, sessionID, maxAttempts).Scan(
		&v.ID, &purposeStr, &v.Email, &v.SessionID, &v.CodeHash, &pwHash, &v.Attempts, &v.ExpiresAt, &v.UsedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	v.Purpose = VerificationPurpose(purposeStr)
	v.PasswordHash = derefText(pwHash)
	return &v, nil
}

func (s *PostgresStore) ConsumeVerificationCode(ctx context.Context, id string) (bool, error) {
	tag, err := s.pool.Exec(ctx, `
		UPDATE verification_codes
		SET used_at = now(), password_hash = NULL
		WHERE id = $1 AND used_at IS NULL AND expires_at > now()
	`, id)
	return tag.RowsAffected() > 0, err
}

func (s *PostgresStore) CreateAuthCode(ctx context.Context, c AuthCode) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO auth_codes (
			code_hash, user_id, email, client_id, redirect_uri, audience, scope, nonce,
			code_challenge, code_challenge_method, expires_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
	`, c.CodeHash, c.UserID, c.Email, c.ClientID, c.RedirectURI, nullableText(c.Audience),
		c.Scope, nullableText(c.Nonce), c.CodeChallenge, c.CodeChallengeMethod, c.ExpiresAt)
	return err
}

func (s *PostgresStore) ConsumeAuthCode(ctx context.Context, codeHash string) (*AuthCode, error) {
	var c AuthCode
	var aud, nonce *string
	err := s.pool.QueryRow(ctx, `
		UPDATE auth_codes
		SET used_at = now()
		WHERE code_hash = $1 AND used_at IS NULL AND expires_at > now()
		RETURNING code_hash, user_id, email, client_id, redirect_uri, audience, scope, nonce,
		          code_challenge, code_challenge_method, expires_at, used_at
	`, codeHash).Scan(&c.CodeHash, &c.UserID, &c.Email, &c.ClientID, &c.RedirectURI, &aud, &c.Scope, &nonce,
		&c.CodeChallenge, &c.CodeChallengeMethod, &c.ExpiresAt, &c.UsedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	c.Audience = derefText(aud)
	c.Nonce = derefText(nonce)
	return &c, nil
}

func (s *PostgresStore) CreateRefreshToken(ctx context.Context, t RefreshToken) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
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
}

func (s *PostgresStore) RotateRefreshToken(ctx context.Context, in RotateInput) (RotateResult, error) {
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
			SELECT token_hash, family_id, user_id, email, client_id, audience, scope, expires_at, revoked_at,
			       (expires_at <= now()) AS expired
			FROM refresh_tokens
			WHERE token_hash = $1
			FOR UPDATE
		`, in.TokenHash).Scan(&rec.TokenHash, &rec.FamilyID, &rec.UserID, &rec.Email, &rec.ClientID, &aud, &rec.Scope, &rec.ExpiresAt, &rec.RevokedAt, &expired)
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
	return out, err
}

func (s *PostgresStore) RevokeUserRefreshTokens(ctx context.Context, userID string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			UPDATE refresh_token_families
			SET revoked_at = COALESCE(revoked_at, now())
			WHERE family_id IN (SELECT DISTINCT family_id FROM refresh_tokens WHERE user_id = $1)
			  AND revoked_at IS NULL
		`, userID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE refresh_tokens SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL`, userID)
		return err
	})
}

func (s *PostgresStore) RevokeRefreshTokensByEmail(ctx context.Context, email string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			UPDATE refresh_token_families
			SET revoked_at = COALESCE(revoked_at, now())
			WHERE family_id IN (SELECT DISTINCT family_id FROM refresh_tokens WHERE email = $1)
			  AND revoked_at IS NULL
		`, email); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE refresh_tokens SET revoked_at = now() WHERE email = $1 AND revoked_at IS NULL`, email)
		return err
	})
}

func (s *PostgresStore) CreateInvite(ctx context.Context, rawEmail string, ttl time.Duration) (*CreatedInvite, error) {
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
	if err != nil {
		return nil, err
	}
	return &CreatedInvite{ID: id, Token: token, Email: email, ExpiresAt: expiresAt}, nil
}

func (s *PostgresStore) FindValidInvite(ctx context.Context, token string) (*Invite, error) {
	var inv Invite
	var email *string
	err := s.pool.QueryRow(ctx, `
		SELECT id, email, expires_at, used_at, created_at
		FROM auth_invites
		WHERE token_hash = $1 AND used_at IS NULL AND expires_at > now()
		LIMIT 1
	`, crypto.SHA256Hex(token)).Scan(&inv.ID, &email, &inv.ExpiresAt, &inv.UsedAt, &inv.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	inv.Email = derefText(email)
	return &inv, nil
}

func (s *PostgresStore) RedeemInvite(ctx context.Context, token, email, passwordHash string) (RedeemStatus, *Invite, error) {
	tokenHash := crypto.SHA256Hex(token)
	var status RedeemStatus
	var invOut *Invite
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var inv Invite
		var lockedEmail *string
		err := tx.QueryRow(ctx, `
			SELECT id, email, expires_at, used_at, created_at
			FROM auth_invites
			WHERE token_hash = $1 AND used_at IS NULL AND expires_at > now()
			FOR UPDATE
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
		if inv.Email != "" {
			targetEmail = NormalizeEmail(inv.Email)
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
		status = RedeemOK
		invOut = &inv
		return nil
	})
	return status, invOut, err
}

func (s *PostgresStore) ListInvites(ctx context.Context) ([]Invite, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, email, expires_at, used_at, created_at
		FROM auth_invites
		ORDER BY created_at DESC
		LIMIT 100
	`)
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
	tag, err := s.pool.Exec(ctx, `DELETE FROM auth_invites WHERE id = $1`, id)
	return tag.RowsAffected() > 0, err
}

func (s *PostgresStore) PurgeExpired(ctx context.Context) (int, error) {
	queries := []string{
		`DELETE FROM auth_sessions WHERE expires_at < now()`,
		`DELETE FROM auth_codes WHERE expires_at < now() - interval '1 hour'`,
		`DELETE FROM verification_codes WHERE expires_at < now() - interval '1 hour'`,
		`DELETE FROM refresh_tokens WHERE expires_at < now() - interval '1 day' AND (revoked_at IS NULL OR revoked_at < now() - interval '30 days')`,
		`DELETE FROM refresh_token_families WHERE expires_at < now() - interval '1 day' AND (revoked_at IS NULL OR revoked_at < now() - interval '30 days') AND NOT EXISTS (SELECT 1 FROM refresh_tokens rt WHERE rt.family_id = refresh_token_families.family_id)`,
		`DELETE FROM auth_invites WHERE expires_at < now() - interval '7 days' OR (used_at IS NOT NULL AND used_at < now() - interval '7 days')`,
	}
	total := 0
	for _, q := range queries {
		tag, err := s.pool.Exec(ctx, q)
		if err != nil {
			return total, err
		}
		total += int(tag.RowsAffected())
	}
	return total, nil
}

// MemoryStore is an in-memory Store for fast unit tests.
type MemoryStore struct {
	mu            sync.Mutex
	now           func() time.Time
	users         map[string]string // provider|identifier -> userID
	passwords     map[string]string
	sessions      map[string]AuthSession
	verifications []*VerificationCode
	codes         map[string]*AuthCode
	families      map[string]*memFamily
	refreshes     map[string]*RefreshToken
	invites       map[string]*Invite // tokenHash -> Invite
}

type memFamily struct {
	revokedAt *time.Time
	expiresAt time.Time
	createdAt time.Time
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		now:       time.Now,
		users:     make(map[string]string),
		passwords: make(map[string]string),
		sessions:  make(map[string]AuthSession),
		codes:     make(map[string]*AuthCode),
		families:  make(map[string]*memFamily),
		refreshes: make(map[string]*RefreshToken),
		invites:   make(map[string]*Invite),
	}
}

func (m *MemoryStore) GetOrCreateUser(_ context.Context, provider, identifier string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := provider + "|" + identifier
	if id, ok := m.users[k]; ok {
		return id, nil
	}
	id := ulid.Make().String()
	m.users[k] = id
	return id, nil
}

func (m *MemoryStore) SetPassword(_ context.Context, email, passwordHash string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.passwords[email] = passwordHash
	return nil
}

func (m *MemoryStore) UpdatePassword(_ context.Context, email, passwordHash string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.passwords[email]; !ok {
		return false, nil
	}
	m.passwords[email] = passwordHash
	return true, nil
}

func (m *MemoryStore) CreatePasswordIfAbsent(_ context.Context, email, passwordHash string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.passwords[email]; ok {
		return false, nil
	}
	m.passwords[email] = passwordHash
	return true, nil
}

func (m *MemoryStore) GetPasswordHash(_ context.Context, email string) (string, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	h, ok := m.passwords[email]
	return h, ok, nil
}

func (m *MemoryStore) ListPasswordUsers(_ context.Context) ([]PasswordUser, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []PasswordUser
	for k, uid := range m.users {
		if email, ok := strings.CutPrefix(k, "password|"); ok {
			out = append(out, PasswordUser{UserID: uid, Email: email, CreatedAt: m.now()})
		}
	}
	return out, nil
}

func (m *MemoryStore) DeleteUserAccount(_ context.Context, rawEmail string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	email := NormalizeEmail(rawEmail)
	delete(m.passwords, email)
	delete(m.users, "password|"+email)
	now := m.now()
	for _, rt := range m.refreshes {
		if rt.Email == email {
			m.revokeFamilyLocked(rt.FamilyID, now)
		}
	}
	return email, nil
}

func (m *MemoryStore) CreateSession(_ context.Context, s AuthSession) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sessions[s.ID] = s
	return nil
}

func (m *MemoryStore) GetSession(_ context.Context, id string) (*AuthSession, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[id]
	if !ok || !s.ExpiresAt.After(m.now()) {
		return nil, nil
	}
	cp := s
	return &cp, nil
}

func (m *MemoryStore) ConsumeSession(_ context.Context, id string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[id]
	if !ok || !s.ExpiresAt.After(m.now()) {
		return false, nil
	}
	delete(m.sessions, id)
	return true, nil
}

func (m *MemoryStore) CreateVerificationCode(_ context.Context, v VerificationCode) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	for _, existing := range m.verifications {
		if existing.Purpose == v.Purpose && existing.Email == v.Email && existing.SessionID == v.SessionID && existing.UsedAt == nil {
			t := now
			existing.UsedAt = &t
			existing.PasswordHash = ""
		}
	}
	id := ulid.Make().String()
	cp := v
	cp.ID = id
	cp.Attempts = 0
	cp.UsedAt = nil
	m.verifications = append(m.verifications, &cp)
	return id, nil
}

func (m *MemoryStore) ClaimVerificationAttempt(_ context.Context, purpose VerificationPurpose, email, sessionID string, maxAttempts int) (*VerificationCode, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	for i := len(m.verifications) - 1; i >= 0; i-- {
		v := m.verifications[i]
		if v.Purpose == purpose && v.Email == email && v.SessionID == sessionID && v.UsedAt == nil && v.ExpiresAt.After(now) {
			if v.Attempts >= maxAttempts {
				return nil, nil
			}
			v.Attempts++
			cp := *v
			return &cp, nil
		}
	}
	return nil, nil
}

func (m *MemoryStore) ConsumeVerificationCode(_ context.Context, id string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	for _, v := range m.verifications {
		if v.ID == id {
			if v.UsedAt != nil || !v.ExpiresAt.After(now) {
				return false, nil
			}
			t := now
			v.UsedAt = &t
			v.PasswordHash = ""
			return true, nil
		}
	}
	return false, nil
}

func (m *MemoryStore) CreateAuthCode(_ context.Context, c AuthCode) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := c
	cp.UsedAt = nil
	m.codes[c.CodeHash] = &cp
	return nil
}

func (m *MemoryStore) ConsumeAuthCode(_ context.Context, codeHash string) (*AuthCode, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	c, ok := m.codes[codeHash]
	if !ok || c.UsedAt != nil || !c.ExpiresAt.After(now) {
		return nil, nil
	}
	t := now
	c.UsedAt = &t
	cp := *c
	return &cp, nil
}

func (m *MemoryStore) CreateRefreshToken(_ context.Context, t RefreshToken) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.families[t.FamilyID]; !ok {
		m.families[t.FamilyID] = &memFamily{expiresAt: t.ExpiresAt, createdAt: m.now()}
	}
	cp := t
	cp.RevokedAt = nil
	m.refreshes[t.TokenHash] = &cp
	return nil
}

func (m *MemoryStore) RotateRefreshToken(_ context.Context, in RotateInput) (RotateResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	maxFamilyTTL := in.MaxFamilyTTL
	if maxFamilyTTL <= 0 {
		maxFamilyTTL = MaxRefreshFamilyTTL
	}
	now := m.now()
	rec, ok := m.refreshes[in.TokenHash]
	if !ok {
		return RotateResult{Status: RotateInvalid}, nil
	}
	fam, ok := m.families[rec.FamilyID]
	if !ok {
		return RotateResult{Status: RotateInvalid}, nil
	}
	if fam.revokedAt != nil || rec.RevokedAt != nil {
		m.revokeFamilyLocked(rec.FamilyID, now)
		return RotateResult{Status: RotateReused, FamilyID: rec.FamilyID}, nil
	}
	familyCap := fam.createdAt.Add(maxFamilyTTL)
	if !rec.ExpiresAt.After(now) || !familyCap.After(now) {
		return RotateResult{Status: RotateInvalid}, nil
	}
	if in.ClientID != "" && rec.ClientID != in.ClientID {
		return RotateResult{Status: RotateClientMismatch}, nil
	}
	if in.IsAllowed != nil && !in.IsAllowed(rec.ClientID, rec.Audience) {
		return RotateResult{Status: RotateClientNotAllowed}, nil
	}
	if _, active := m.passwords[rec.Email]; !active {
		m.revokeFamilyLocked(rec.FamilyID, now)
		return RotateResult{Status: RotateInactiveUser}, nil
	}
	cappedNext := in.NextExpiresAt
	if cappedNext.After(familyCap) {
		cappedNext = familyCap
	}
	if !cappedNext.After(now) {
		return RotateResult{Status: RotateInvalid}, nil
	}
	t := now
	rec.RevokedAt = &t
	if cappedNext.After(fam.expiresAt) {
		fam.expiresAt = cappedNext
	}
	if fam.expiresAt.After(familyCap) {
		fam.expiresAt = familyCap
	}
	m.refreshes[in.NextTokenHash] = &RefreshToken{
		TokenHash: in.NextTokenHash,
		FamilyID:  rec.FamilyID,
		UserID:    rec.UserID,
		Email:     rec.Email,
		ClientID:  rec.ClientID,
		Audience:  rec.Audience,
		Scope:     rec.Scope,
		ExpiresAt: cappedNext,
	}
	cp := *rec
	return RotateResult{Status: RotateOK, Record: &cp}, nil
}

func (m *MemoryStore) revokeFamilyLocked(familyID string, now time.Time) {
	if fam, ok := m.families[familyID]; ok && fam.revokedAt == nil {
		t := now
		fam.revokedAt = &t
	}
	for _, rt := range m.refreshes {
		if rt.FamilyID == familyID && rt.RevokedAt == nil {
			t := now
			rt.RevokedAt = &t
		}
	}
}

func (m *MemoryStore) RevokeUserRefreshTokens(_ context.Context, userID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	for _, rt := range m.refreshes {
		if rt.UserID == userID {
			m.revokeFamilyLocked(rt.FamilyID, now)
		}
	}
	return nil
}

func (m *MemoryStore) RevokeRefreshTokensByEmail(_ context.Context, email string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	for _, rt := range m.refreshes {
		if rt.Email == email {
			m.revokeFamilyLocked(rt.FamilyID, now)
		}
	}
	return nil
}

func (m *MemoryStore) CreateInvite(_ context.Context, rawEmail string, ttl time.Duration) (*CreatedInvite, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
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
	now := m.now()
	exp := now.Add(ttl)
	m.invites[crypto.SHA256Hex(token)] = &Invite{
		ID:        id,
		Email:     email,
		ExpiresAt: exp,
		CreatedAt: now,
	}
	return &CreatedInvite{ID: id, Token: token, Email: email, ExpiresAt: exp}, nil
}

func (m *MemoryStore) FindValidInvite(_ context.Context, token string) (*Invite, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	inv, ok := m.invites[crypto.SHA256Hex(token)]
	if !ok || inv.UsedAt != nil || !inv.ExpiresAt.After(m.now()) {
		return nil, nil
	}
	cp := *inv
	return &cp, nil
}

func (m *MemoryStore) RedeemInvite(_ context.Context, token, email, passwordHash string) (RedeemStatus, *Invite, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	inv, ok := m.invites[crypto.SHA256Hex(token)]
	if !ok || inv.UsedAt != nil || !inv.ExpiresAt.After(now) {
		return RedeemInvalid, nil, nil
	}
	target := NormalizeEmail(email)
	if inv.Email != "" {
		target = NormalizeEmail(inv.Email)
	}
	if _, exists := m.passwords[target]; exists {
		return RedeemConflict, nil, nil
	}
	m.passwords[target] = passwordHash
	t := now
	inv.UsedAt = &t
	cp := *inv
	return RedeemOK, &cp, nil
}

func (m *MemoryStore) ListInvites(_ context.Context) ([]Invite, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Invite
	for _, inv := range m.invites {
		out = append(out, *inv)
	}
	return out, nil
}

func (m *MemoryStore) RevokeInvite(_ context.Context, id string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for h, inv := range m.invites {
		if inv.ID == id {
			delete(m.invites, h)
			return true, nil
		}
	}
	return false, nil
}

func (m *MemoryStore) PurgeExpired(_ context.Context) (int, error) {
	return 0, nil
}
