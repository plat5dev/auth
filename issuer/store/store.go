package store

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/plat5dev/auth/telemetry"
)

const (
	MaxRefreshFamilyTTL = 90 * 24 * time.Hour
	MaxEmailLength      = 254
)

var emailRe = regexp.MustCompile(`^[^\s@]+@[^\s@]+\.[^\s@]+$`)

// NormalizeEmail trims and lowercases an email address.
func NormalizeEmail(raw string) string {
	return strings.ToLower(strings.TrimSpace(raw))
}

// IsValidEmail checks basic email structure and RFC 5321 maximum length (254).
func IsValidEmail(email string) bool {
	return len(email) > 0 && len(email) <= MaxEmailLength && emailRe.MatchString(email)
}

// User represents a persisted auth user account.
type User struct {
	ID            string
	EmailVerified bool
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
	EmailVerified       bool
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
	TokenHash     string
	FamilyID      string
	UserID        string
	Email         string
	EmailVerified bool
	ClientID      string
	Audience      string
	Scope         string
	ExpiresAt     time.Time
	RevokedAt     *time.Time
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
	PurposeInvite   VerificationPurpose = "invite"
)

type VerificationCode struct {
	ID           string
	Purpose      VerificationPurpose
	Email        string
	SessionID    string
	InviteID     string
	CodeHash     string
	PasswordHash string
	Attempts     int
	ExpiresAt    time.Time
	UsedAt       *time.Time
}

type RegistrationStatus string

const (
	RegisterOK          RegistrationStatus = "ok"
	RegisterCodeInvalid RegistrationStatus = "code_invalid"
	RegisterConflict    RegistrationStatus = "conflict"
)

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

// ErrInviteInvalid is returned when an invite referenced by a verification
// code does not exist, has already been used, or has expired.
var ErrInviteInvalid = errors.New("invite invalid or expired")

type RedeemStatus string

const (
	RedeemOK          RedeemStatus = "ok"
	RedeemInvalid     RedeemStatus = "invalid"
	RedeemConflict    RedeemStatus = "conflict"
	RedeemCodeInvalid RedeemStatus = "code_invalid"
)

type PasswordUser struct {
	UserID        string
	Email         string
	EmailVerified bool
	CreatedAt     time.Time
}

// Store defines all persistence operations for the auth issuer & admin CLI.
type Store interface {
	// Users & credentials
	GetOrCreateUser(ctx context.Context, provider, identifier string) (User, error)
	SetUserPasswordAtomic(ctx context.Context, email, passwordHash string, emailVerified bool) (User, error)
	CompleteRegistrationAtomic(ctx context.Context, codeID, email, passwordHash string) (RegistrationStatus, User, error)
	CompletePasswordResetAtomic(ctx context.Context, codeID, email, passwordHash string) (bool, error)
	SetPassword(ctx context.Context, email, passwordHash string) error
	UpdatePassword(ctx context.Context, email, passwordHash string) (bool, error)
	CreatePasswordIfAbsent(ctx context.Context, email, passwordHash string) (bool, error)
	GetPasswordHash(ctx context.Context, email string) (string, bool, error)
	ListPasswordUsers(ctx context.Context) ([]PasswordUser, error)
	DeleteUserAccount(ctx context.Context, email string) (string, bool, error)

	// Sessions & verification codes
	CreateSession(ctx context.Context, s AuthSession) error
	GetSession(ctx context.Context, id string) (*AuthSession, error)
	ConsumeSession(ctx context.Context, id string) (bool, error)
	CreateVerificationCode(ctx context.Context, v VerificationCode) (string, error)
	ClaimVerificationAttempt(ctx context.Context, purpose VerificationPurpose, email, bindingID string, maxAttempts int) (*VerificationCode, error)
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
	RedeemInvite(ctx context.Context, token, email, passwordHash string) (RedeemStatus, *Invite, User, error)
	RedeemInviteWithCode(ctx context.Context, token, codeID, email, passwordHash string) (RedeemStatus, *Invite, User, error)
	ListInvites(ctx context.Context) ([]Invite, error)
	RevokeInvite(ctx context.Context, id string) (bool, error)

	// Maintenance
	PurgeExpired(ctx context.Context) (int, error)
}

// Option configures PostgresStore.
type Option func(*PostgresStore)

// WithMetrics attaches DB Prometheus telemetry to PostgresStore operations.
func WithMetrics(m *telemetry.Metrics) Option {
	return func(s *PostgresStore) {
		s.metrics = m
	}
}

// PostgresStore implements Store backed by PostgreSQL (`users` schema).
type PostgresStore struct {
	pool    *pgxpool.Pool
	metrics *telemetry.Metrics
}

// NewPostgresStore constructs a PostgresStore backed by pool.
func NewPostgresStore(pool *pgxpool.Pool, opts ...Option) *PostgresStore {
	s := &PostgresStore{pool: pool}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s
}

func (s *PostgresStore) observe(op string, start time.Time, err error) {
	s.metrics.ObserveDB(op, time.Since(start), err)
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
