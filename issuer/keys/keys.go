package keys

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/oklog/ulid/v2"
	"golang.org/x/sync/singleflight"

	"github.com/plat5dev/auth/crypto"
	"github.com/plat5dev/auth/telemetry"
)

const (
	SigningAlg          = string(jose.ES256)
	AccessTokenType     = "at+jwt"
	AccessTokenTTLSecs  = 60 * 60
	activeKeyCacheTTL   = 60 * time.Second
	jwksCacheTTL        = 60 * time.Second
	unknownKidCooldown  = 5 * time.Second
	keyLoadTimeout      = 5 * time.Second
	keyGenLockNamespace = 1886151028
	keyGenLockKey       = 1801812339
)

// ActiveSigningKey holds the currently active ES256 private signing key and its public JWK.
type ActiveSigningKey struct {
	Kid        string
	Alg        string
	PrivateKey *ecdsa.PrivateKey
	PublicJWK  jose.JSONWebKey
}

// KeyMetadata describes a signing key stored in Postgres (never includes private material).
type KeyMetadata struct {
	Kid       string
	Alg       string
	Active    bool
	Encrypted bool
	CreatedAt time.Time
	RevokedAt *time.Time
}

// VerifiedTokenClaims holds verified claims extracted from an access token for /userinfo.
type VerifiedTokenClaims struct {
	Subject       string
	Issuer        string
	Audiences     []string
	ClientID      string
	Email         string
	EmailVerified bool
	JTI           string
}

// SigningKeyStore loads, persists, rotates, and exposes ES256 signing keys.
type SigningKeyStore interface {
	ActiveKey(ctx context.Context) (*ActiveSigningKey, error)
	PublicJWKS(ctx context.Context) (jose.JSONWebKeySet, error)
	VerifyAccessToken(ctx context.Context, rawToken, expectedIssuer string) (*VerifiedTokenClaims, error)
}

// StoreOption configures PostgresSigningKeyStore.
type StoreOption func(*PostgresSigningKeyStore)

// WithAllowPlaintext permits unencrypted private_jwk rows (AUTH_DEV_MODE only).
func WithAllowPlaintext(allow bool) StoreOption {
	return func(s *PostgresSigningKeyStore) {
		s.allowPlaintext = allow
	}
}

// WithMetrics attaches DB telemetry to key-store queries.
func WithMetrics(m *telemetry.Metrics) StoreOption {
	return func(s *PostgresSigningKeyStore) {
		s.metrics = m
	}
}

// WithLogger attaches a structured logger to key-store operations.
func WithLogger(l *slog.Logger) StoreOption {
	return func(s *PostgresSigningKeyStore) {
		if l != nil {
			s.logger = l
		}
	}
}

func generateES256Key() (*ActiveSigningKey, []byte, []byte, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("generate P-256 key: %w", err)
	}
	kid := ulid.Make().String()
	pubJWK := jose.JSONWebKey{
		Key:       &priv.PublicKey,
		KeyID:     kid,
		Algorithm: SigningAlg,
		Use:       "sig",
	}
	privJWK := jose.JSONWebKey{
		Key:       priv,
		KeyID:     kid,
		Algorithm: SigningAlg,
		Use:       "sig",
	}
	pubJSON, err := json.Marshal(pubJWK)
	if err != nil {
		return nil, nil, nil, err
	}
	privJSON, err := json.Marshal(privJWK)
	if err != nil {
		return nil, nil, nil, err
	}
	return &ActiveSigningKey{
		Kid:        kid,
		Alg:        SigningAlg,
		PrivateKey: priv,
		PublicJWK:  pubJWK,
	}, pubJSON, privJSON, nil
}

func keyAAD(kid, alg string) string {
	return kid + ":" + alg
}

func (s *PostgresSigningKeyStore) sealPrivateJWK(kid, alg string, privJSON []byte) (string, error) {
	if s.keyRing != nil {
		return s.keyRing.Encrypt(keyAAD(kid, alg), privJSON)
	}
	if !s.allowPlaintext {
		return "", errors.New("AUTH_KEY_ENCRYPTION_KEY is required to persist signing keys")
	}
	return string(privJSON), nil
}

func (s *PostgresSigningKeyStore) parseKeyRow(kid, alg string, pubRaw []byte, storedPriv string) (*ActiveSigningKey, error) {
	var pubJWK jose.JSONWebKey
	if err := json.Unmarshal(pubRaw, &pubJWK); err != nil {
		return nil, fmt.Errorf("decode public JWK %s: %w", kid, err)
	}
	privRaw, err := s.keyRing.Decrypt(keyAAD(kid, alg), storedPriv, s.allowPlaintext)
	if err != nil {
		return nil, fmt.Errorf("decrypt private JWK %s: %w", kid, err)
	}
	var privJWK jose.JSONWebKey
	if err := json.Unmarshal(privRaw, &privJWK); err != nil {
		return nil, fmt.Errorf("decode private JWK %s: %w", kid, err)
	}
	ecPriv, ok := privJWK.Key.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("signing key %s is not an ECDSA private key", kid)
	}
	return &ActiveSigningKey{
		Kid:        kid,
		Alg:        alg,
		PrivateKey: ecPriv,
		PublicJWK:  pubJWK,
	}, nil
}

// PostgresSigningKeyStore persists ES256 keys in users.signing_keys with a
// singleflight-protected 60s cache, AES-256-GCM envelope encryption (S-4),
// and stale-while-error fallback for PublicJWKS.
type PostgresSigningKeyStore struct {
	pool           *pgxpool.Pool
	keyRing        *crypto.KeyRing
	allowPlaintext bool
	metrics        *telemetry.Metrics
	logger         *slog.Logger
	now            func() time.Time
	loadActiveFn   func(context.Context) (*ActiveSigningKey, error)
	loadJWKSFn     func(context.Context) (jose.JSONWebKeySet, error)

	sfActive singleflight.Group
	sfJWKS   singleflight.Group

	mu             sync.Mutex
	cachedActive   *ActiveSigningKey
	activeExp      time.Time
	cachedJWKS     *jose.JSONWebKeySet
	jwksExp        time.Time
	lastForcedJWKS time.Time
}

// NewPostgresSigningKeyStore constructs a PostgresSigningKeyStore.
// When keyRing is nil, WithAllowPlaintext(true) must be passed (dev mode only).
func NewPostgresSigningKeyStore(pool *pgxpool.Pool, keyRing *crypto.KeyRing, opts ...StoreOption) *PostgresSigningKeyStore {
	s := &PostgresSigningKeyStore{
		pool:    pool,
		keyRing: keyRing,
		logger:  slog.Default(),
		now:     time.Now,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s
}

func cloneJWKS(src *jose.JSONWebKeySet) jose.JSONWebKeySet {
	if src == nil {
		return jose.JSONWebKeySet{}
	}
	cp := make([]jose.JSONWebKey, len(src.Keys))
	copy(cp, src.Keys)
	return jose.JSONWebKeySet{Keys: cp}
}

func (s *PostgresSigningKeyStore) InvalidateCache() {
	s.mu.Lock()
	s.cachedActive = nil
	s.activeExp = time.Time{}
	s.cachedJWKS = nil
	s.jwksExp = time.Time{}
	s.mu.Unlock()
}

func (s *PostgresSigningKeyStore) ActiveKey(ctx context.Context) (*ActiveSigningKey, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	s.mu.Lock()
	if s.cachedActive != nil && s.now().Before(s.activeExp) {
		k := s.cachedActive
		s.mu.Unlock()
		return k, nil
	}
	s.mu.Unlock()

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	loadActive := s.loadOrCreateActive
	if s.loadActiveFn != nil {
		loadActive = s.loadActiveFn
	}

	ch := s.sfActive.DoChan("active", func() (any, error) {
		// Re-check cache after winning singleflight slot.
		s.mu.Lock()
		if s.cachedActive != nil && s.now().Before(s.activeExp) {
			k := s.cachedActive
			s.mu.Unlock()
			return k, nil
		}
		s.mu.Unlock()

		sfCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), keyLoadTimeout)
		defer cancel()

		k, err := loadActive(sfCtx)
		if err != nil {
			return nil, err
		}
		s.mu.Lock()
		s.cachedActive = k
		s.activeExp = s.now().Add(activeKeyCacheTTL)
		s.mu.Unlock()
		return k, nil
	})

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case res := <-ch:
		if res.Err != nil {
			return nil, res.Err
		}
		return res.Val.(*ActiveSigningKey), nil
	}
}

func (s *PostgresSigningKeyStore) loadOrCreateActive(ctx context.Context) (*ActiveSigningKey, error) {
	start := time.Now()
	var kid, alg, privStored string
	var pubRaw []byte
	err := s.pool.QueryRow(ctx, `
		SELECT kid, alg, public_jwk, private_jwk::text
		FROM signing_keys
		WHERE active = true AND revoked_at IS NULL
		ORDER BY created_at DESC
		LIMIT 1
	`).Scan(&kid, &alg, &pubRaw, &privStored)
	if err == nil {
		s.metrics.ObserveDB("keys_load_active", time.Since(start), nil)
		return s.parseKeyRow(kid, alg, pubRaw, privStored)
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		s.metrics.ObserveDB("keys_load_active", time.Since(start), err)
		return nil, fmt.Errorf("load active signing key: %w", err)
	}

	genKey, pubJSON, privJSON, err := generateES256Key()
	if err != nil {
		return nil, err
	}
	sealedPriv, err := s.sealPrivateJWK(genKey.Kid, genKey.Alg, privJSON)
	if err != nil {
		return nil, err
	}

	var existing *ActiveSigningKey
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1, $2)`, keyGenLockNamespace, keyGenLockKey); err != nil {
			return err
		}
		var ekid, ealg, epriv string
		var epub []byte
		qerr := tx.QueryRow(ctx, `
			SELECT kid, alg, public_jwk, private_jwk::text
			FROM signing_keys
			WHERE active = true AND revoked_at IS NULL
			ORDER BY created_at DESC
			LIMIT 1
		`).Scan(&ekid, &ealg, &epub, &epriv)
		if qerr == nil {
			k, perr := s.parseKeyRow(ekid, ealg, epub, epriv)
			if perr != nil {
				return perr
			}
			existing = k
			return nil
		}
		if !errors.Is(qerr, pgx.ErrNoRows) {
			return qerr
		}
		_, err := tx.Exec(ctx, `
			INSERT INTO signing_keys (kid, alg, public_jwk, private_jwk, active)
			VALUES ($1, $2, $3::jsonb, $4, true)
		`, genKey.Kid, genKey.Alg, string(pubJSON), sealedPriv)
		return err
	})
	s.metrics.ObserveDB("keys_create_active", time.Since(start), err)
	if err != nil {
		return nil, fmt.Errorf("create active signing key: %w", err)
	}

	s.mu.Lock()
	s.cachedJWKS = nil
	s.jwksExp = time.Time{}
	s.mu.Unlock()

	if existing != nil {
		return existing, nil
	}
	return genKey, nil
}

// RotateKey creates and activates a new ES256 signing key, deactivating the
// previously active key (and optionally revoking it immediately so it is dropped
// from /.well-known/jwks.json).
func (s *PostgresSigningKeyStore) RotateKey(ctx context.Context, revokePrevious bool) (*ActiveSigningKey, string, error) {
	start := time.Now()
	genKey, pubJSON, privJSON, err := generateES256Key()
	if err != nil {
		return nil, "", err
	}
	sealedPriv, err := s.sealPrivateJWK(genKey.Kid, genKey.Alg, privJSON)
	if err != nil {
		return nil, "", err
	}

	var prevKid string
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1, $2)`, keyGenLockNamespace, keyGenLockKey); err != nil {
			return err
		}
		var prev string
		qerr := tx.QueryRow(ctx, `
			SELECT kid FROM signing_keys WHERE active = true ORDER BY created_at DESC LIMIT 1
		`).Scan(&prev)
		if qerr != nil && !errors.Is(qerr, pgx.ErrNoRows) {
			return qerr
		}
		prevKid = prev
		if prevKid != "" {
			if revokePrevious {
				if _, err := tx.Exec(ctx, `
					UPDATE signing_keys SET active = false, revoked_at = COALESCE(revoked_at, now())
					WHERE active = true
				`); err != nil {
					return err
				}
			} else {
				if _, err := tx.Exec(ctx, `
					UPDATE signing_keys SET active = false
					WHERE active = true
				`); err != nil {
					return err
				}
			}
		}
		_, err := tx.Exec(ctx, `
			INSERT INTO signing_keys (kid, alg, public_jwk, private_jwk, active)
			VALUES ($1, $2, $3::jsonb, $4, true)
		`, genKey.Kid, genKey.Alg, string(pubJSON), sealedPriv)
		return err
	})
	s.metrics.ObserveDB("keys_rotate", time.Since(start), err)
	if err != nil {
		return nil, "", fmt.Errorf("rotate signing key: %w", err)
	}

	s.InvalidateCache()
	return genKey, prevKid, nil
}

// RevokeKey marks a non-active signing key as revoked (removing it from JWKS).
// To revoke the currently active key, rotate first or use RotateKey(ctx, true).
func (s *PostgresSigningKeyStore) RevokeKey(ctx context.Context, kid string) (bool, error) {
	start := time.Now()
	var found, wasActive bool
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1, $2)`, keyGenLockNamespace, keyGenLockKey); err != nil {
			return err
		}
		var active bool
		err := tx.QueryRow(ctx, `SELECT active FROM signing_keys WHERE kid = $1`, kid).Scan(&active)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		found = true
		if active {
			wasActive = true
			return nil
		}
		_, err = tx.Exec(ctx, `
			UPDATE signing_keys SET revoked_at = COALESCE(revoked_at, now()) WHERE kid = $1
		`, kid)
		return err
	})
	s.metrics.ObserveDB("keys_revoke", time.Since(start), err)
	if err != nil {
		return false, err
	}
	if wasActive {
		return false, fmt.Errorf("key %s is currently active; run `auth keys rotate --revoke-previous` instead", kid)
	}
	if found {
		s.InvalidateCache()
	}
	return found, nil
}

// ListKeys returns metadata for all signing keys ordered newest first.
func (s *PostgresSigningKeyStore) ListKeys(ctx context.Context) ([]KeyMetadata, error) {
	start := time.Now()
	rows, err := s.pool.Query(ctx, `
		SELECT kid, alg, active, private_jwk::text, created_at, revoked_at
		FROM signing_keys
		ORDER BY created_at DESC
	`)
	s.metrics.ObserveDB("keys_list", time.Since(start), err)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []KeyMetadata
	for rows.Next() {
		var m KeyMetadata
		var priv string
		if err := rows.Scan(&m.Kid, &m.Alg, &m.Active, &priv, &m.CreatedAt, &m.RevokedAt); err != nil {
			return nil, err
		}
		m.Encrypted = crypto.IsEncrypted(priv)
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *PostgresSigningKeyStore) PublicJWKS(ctx context.Context) (jose.JSONWebKeySet, error) {
	return s.publicJWKS(ctx, false)
}

func (s *PostgresSigningKeyStore) publicJWKS(ctx context.Context, force bool) (jose.JSONWebKeySet, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	s.mu.Lock()
	if !force && s.cachedJWKS != nil && s.now().Before(s.jwksExp) {
		jwks := cloneJWKS(s.cachedJWKS)
		s.mu.Unlock()
		return jwks, nil
	}
	stale := s.cachedJWKS
	s.mu.Unlock()

	if err := ctx.Err(); err != nil {
		return jose.JSONWebKeySet{}, err
	}

	loadJWKS := s.loadPublicJWKS
	if s.loadJWKSFn != nil {
		loadJWKS = s.loadJWKSFn
	}

	key := "jwks"
	if force {
		key = "jwks-force"
	}
	ch := s.sfJWKS.DoChan(key, func() (any, error) {
		if !force {
			s.mu.Lock()
			if s.cachedJWKS != nil && s.now().Before(s.jwksExp) {
				jwks := cloneJWKS(s.cachedJWKS)
				s.mu.Unlock()
				return jwks, nil
			}
			s.mu.Unlock()
		}

		sfCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), keyLoadTimeout)
		defer cancel()

		jwks, err := loadJWKS(sfCtx)
		if err != nil {
			return nil, err
		}
		cached := cloneJWKS(&jwks)
		s.mu.Lock()
		s.cachedJWKS = &cached
		s.jwksExp = s.now().Add(jwksCacheTTL)
		s.mu.Unlock()
		return cached, nil
	})

	select {
	case <-ctx.Done():
		return jose.JSONWebKeySet{}, ctx.Err()
	case res := <-ch:
		if res.Err != nil {
			if ctx.Err() != nil {
				return jose.JSONWebKeySet{}, ctx.Err()
			}
			if !force && stale != nil {
				s.logger.WarnContext(ctx, "serving stale JWKS after database error", "err", res.Err)
				return cloneJWKS(stale), nil
			}
			return jose.JSONWebKeySet{}, res.Err
		}
		got := res.Val.(jose.JSONWebKeySet)
		return cloneJWKS(&got), nil
	}
}

func (s *PostgresSigningKeyStore) loadPublicJWKS(ctx context.Context) (jose.JSONWebKeySet, error) {
	if _, err := s.ActiveKey(ctx); err != nil {
		return jose.JSONWebKeySet{}, err
	}
	start := time.Now()
	rows, err := s.pool.Query(ctx, `
		SELECT public_jwk
		FROM signing_keys
		WHERE revoked_at IS NULL
		ORDER BY created_at DESC
	`)
	if err != nil {
		s.metrics.ObserveDB("keys_public_jwks", time.Since(start), err)
		return jose.JSONWebKeySet{}, fmt.Errorf("list public signing keys: %w", err)
	}
	defer rows.Close()

	var keys []jose.JSONWebKey
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			s.metrics.ObserveDB("keys_public_jwks", time.Since(start), err)
			return jose.JSONWebKeySet{}, err
		}
		var jwk jose.JSONWebKey
		if err := json.Unmarshal(raw, &jwk); err != nil {
			s.metrics.ObserveDB("keys_public_jwks", time.Since(start), err)
			return jose.JSONWebKeySet{}, err
		}
		keys = append(keys, jwk)
	}
	if err := rows.Err(); err != nil {
		s.metrics.ObserveDB("keys_public_jwks", time.Since(start), err)
		return jose.JSONWebKeySet{}, err
	}
	s.metrics.ObserveDB("keys_public_jwks", time.Since(start), nil)
	return jose.JSONWebKeySet{Keys: keys}, nil
}

func (s *PostgresSigningKeyStore) VerifyAccessToken(ctx context.Context, rawToken, expectedIssuer string) (*VerifiedTokenClaims, error) {
	tok, err := jwt.ParseSigned(rawToken, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil || len(tok.Headers) == 0 {
		return nil, errors.New("invalid token signature or encoding")
	}
	kid := tok.Headers[0].KeyID
	if kid == "" {
		return nil, errors.New("token missing kid header")
	}
	jwks, err := s.PublicJWKS(ctx)
	if err != nil {
		return nil, err
	}
	if len(jwks.Key(kid)) == 0 {
		// Unknown kid: force one singleflight DB refresh subject to cooldown so
		// key rotations across replicas take effect immediately without DB floods.
		s.mu.Lock()
		canRefresh := s.now().Sub(s.lastForcedJWKS) >= unknownKidCooldown
		if canRefresh {
			s.lastForcedJWKS = s.now()
		}
		s.mu.Unlock()
		if canRefresh {
			if refreshed, rerr := s.publicJWKS(ctx, true); rerr == nil {
				jwks = refreshed
			}
		}
	}
	return verifyTokenWithJWKS(rawToken, expectedIssuer, jwks, s.now())
}

// AccessTokenInput configures signing of an RFC 9068 OAuth 2.0 JWT access token.
type AccessTokenInput struct {
	Key           *ActiveSigningKey
	Issuer        string
	Subject       string
	Audience      string
	ClientID      string
	Email         string // When non-empty, sets email and email_verified.
	EmailVerified bool
	TTLSeconds    int
	Now           time.Time
}

type tokenClaims struct {
	jwt.Claims
	ClientID      string `json:"client_id,omitempty"`
	Email         string `json:"email,omitempty"`
	EmailVerified *bool  `json:"email_verified,omitempty"`
	Nonce         string `json:"nonce,omitempty"`
}

// SignAccessToken signs an ES256 RFC 9068 OAuth 2.0 JWT access token (typ="at+jwt").
func SignAccessToken(in AccessTokenInput) (string, error) {
	ttl := in.TTLSeconds
	if ttl <= 0 {
		ttl = AccessTokenTTLSecs
	}
	now := in.Now
	if now.IsZero() {
		now = time.Now()
	}
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.ES256, Key: in.Key.PrivateKey},
		(&jose.SignerOptions{}).WithType(AccessTokenType).WithHeader("kid", in.Key.Kid),
	)
	if err != nil {
		return "", fmt.Errorf("create JWS signer: %w", err)
	}
	claims := tokenClaims{
		Claims: jwt.Claims{
			Issuer:   in.Issuer,
			Subject:  in.Subject,
			Audience: jwt.Audience{in.Audience},
			ID:       ulid.Make().String(),
			IssuedAt: jwt.NewNumericDate(now),
			Expiry:   jwt.NewNumericDate(now.Add(time.Duration(ttl) * time.Second)),
		},
		ClientID: in.ClientID,
	}
	if in.Email != "" {
		verified := in.EmailVerified
		claims.Email = in.Email
		claims.EmailVerified = &verified
	}
	return jwt.Signed(signer).Claims(claims).Serialize()
}

// IDTokenInput configures signing of an OIDC Core 1.0 ID Token.
type IDTokenInput struct {
	Key           *ActiveSigningKey
	Issuer        string
	Subject       string
	ClientID      string
	Nonce         string
	Email         string // When non-empty, sets email and email_verified.
	EmailVerified bool
	TTLSeconds    int
	Now           time.Time
}

// SignIDToken signs an ES256 OIDC 1.0 ID Token (typ="JWT", aud = client_id, optional nonce).
func SignIDToken(in IDTokenInput) (string, error) {
	ttl := in.TTLSeconds
	if ttl <= 0 {
		ttl = AccessTokenTTLSecs
	}
	now := in.Now
	if now.IsZero() {
		now = time.Now()
	}
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.ES256, Key: in.Key.PrivateKey},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", in.Key.Kid),
	)
	if err != nil {
		return "", fmt.Errorf("create JWS signer: %w", err)
	}
	claims := tokenClaims{
		Claims: jwt.Claims{
			Issuer:   in.Issuer,
			Subject:  in.Subject,
			Audience: jwt.Audience{in.ClientID},
			IssuedAt: jwt.NewNumericDate(now),
			Expiry:   jwt.NewNumericDate(now.Add(time.Duration(ttl) * time.Second)),
		},
		Nonce: in.Nonce,
	}
	if in.Email != "" {
		verified := in.EmailVerified
		claims.Email = in.Email
		claims.EmailVerified = &verified
	}
	return jwt.Signed(signer).Claims(claims).Serialize()
}

func isAccessTokenType(typ string) bool {
	norm := strings.ToLower(strings.TrimSpace(typ))
	norm = strings.TrimPrefix(norm, "application/")
	return norm == AccessTokenType
}

func verifyTokenWithJWKS(rawToken, expectedIssuer string, jwks jose.JSONWebKeySet, now time.Time) (*VerifiedTokenClaims, error) {
	tok, err := jwt.ParseSigned(rawToken, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		return nil, errors.New("invalid token signature or encoding")
	}
	if len(tok.Headers) == 0 {
		return nil, errors.New("missing JWT header")
	}
	hdr := tok.Headers[0]
	typ, _ := hdr.ExtraHeaders[jose.HeaderType].(string)
	if !isAccessTokenType(typ) {
		return nil, errors.New("token is not an access token")
	}
	kid := hdr.KeyID
	if kid == "" {
		return nil, errors.New("missing JWT kid header")
	}
	candidates := jwks.Key(kid)
	if len(candidates) == 0 {
		return nil, errors.New("unknown signing key")
	}
	var claims tokenClaims
	var verified bool
	for _, k := range candidates {
		if err := tok.Claims(k.Public(), &claims); err == nil {
			verified = true
			break
		}
	}
	if !verified {
		return nil, errors.New("token signature verification failed")
	}
	if claims.Expiry == nil {
		return nil, errors.New("token missing exp claim")
	}
	if err := claims.ValidateWithLeeway(jwt.Expected{
		Issuer: expectedIssuer,
		Time:   now,
	}, 30*time.Second); err != nil {
		return nil, fmt.Errorf("token claims invalid: %w", err)
	}
	if claims.Subject == "" || len(claims.Audience) == 0 || claims.ID == "" {
		return nil, errors.New("token missing subject, audience, or jti")
	}
	out := &VerifiedTokenClaims{
		Subject:   claims.Subject,
		Issuer:    claims.Issuer,
		Audiences: []string(claims.Audience),
		ClientID:  claims.ClientID,
		Email:     claims.Email,
		JTI:       claims.ID,
	}
	if claims.EmailVerified != nil {
		out.EmailVerified = *claims.EmailVerified
	}
	return out, nil
}
