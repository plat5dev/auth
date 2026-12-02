package keys

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/oklog/ulid/v2"
)

const (
	SigningAlg          = string(jose.ES256)
	AccessTokenTTLSecs  = 60 * 60
	activeKeyCacheTTL   = 60 * time.Second
	jwksCacheTTL        = 60 * time.Second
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

// VerifiedTokenClaims holds verified claims extracted from an access token for /userinfo.
type VerifiedTokenClaims struct {
	Subject       string
	Issuer        string
	Audiences     []string
	Email         string
	EmailVerified bool
	JTI           string
}

// SigningKeyStore loads, persists, and exposes ES256 signing keys.
type SigningKeyStore interface {
	ActiveKey(ctx context.Context) (*ActiveSigningKey, error)
	PublicJWKS(ctx context.Context) (jose.JSONWebKeySet, error)
	VerifyAccessToken(ctx context.Context, rawToken, expectedIssuer string) (*VerifiedTokenClaims, error)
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

func parseKeyRow(kid, alg string, pubRaw, privRaw []byte) (*ActiveSigningKey, error) {
	var pubJWK jose.JSONWebKey
	if err := json.Unmarshal(pubRaw, &pubJWK); err != nil {
		return nil, fmt.Errorf("decode public JWK %s: %w", kid, err)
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

// PostgresSigningKeyStore persists ES256 keys in users.signing_keys with a 60s in-memory cache.
type PostgresSigningKeyStore struct {
	pool *pgxpool.Pool
	now  func() time.Time

	mu           sync.Mutex
	cachedActive *ActiveSigningKey
	activeExp    time.Time
	cachedJWKS   *jose.JSONWebKeySet
	jwksExp      time.Time
}

func NewPostgresSigningKeyStore(pool *pgxpool.Pool) *PostgresSigningKeyStore {
	return &PostgresSigningKeyStore{
		pool: pool,
		now:  time.Now,
	}
}

func (s *PostgresSigningKeyStore) ActiveKey(ctx context.Context) (*ActiveSigningKey, error) {
	s.mu.Lock()
	if s.cachedActive != nil && s.now().Before(s.activeExp) {
		k := s.cachedActive
		s.mu.Unlock()
		return k, nil
	}
	s.mu.Unlock()

	k, err := s.loadOrCreateActive(ctx)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.cachedActive = k
	s.activeExp = s.now().Add(activeKeyCacheTTL)
	s.mu.Unlock()
	return k, nil
}

func (s *PostgresSigningKeyStore) loadOrCreateActive(ctx context.Context) (*ActiveSigningKey, error) {
	var kid, alg string
	var pubRaw, privRaw []byte
	err := s.pool.QueryRow(ctx, `
		SELECT kid, alg, public_jwk, private_jwk
		FROM signing_keys
		WHERE active = true
		ORDER BY created_at DESC
		LIMIT 1
	`).Scan(&kid, &alg, &pubRaw, &privRaw)
	if err == nil {
		return parseKeyRow(kid, alg, pubRaw, privRaw)
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("load active signing key: %w", err)
	}

	genKey, pubJSON, privJSON, err := generateES256Key()
	if err != nil {
		return nil, err
	}

	var existing *ActiveSigningKey
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1, $2)`, keyGenLockNamespace, keyGenLockKey); err != nil {
			return err
		}
		var ekid, ealg string
		var epub, epriv []byte
		qerr := tx.QueryRow(ctx, `
			SELECT kid, alg, public_jwk, private_jwk
			FROM signing_keys
			WHERE active = true
			ORDER BY created_at DESC
			LIMIT 1
		`).Scan(&ekid, &ealg, &epub, &epriv)
		if qerr == nil {
			k, perr := parseKeyRow(ekid, ealg, epub, epriv)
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
			VALUES ($1, $2, $3::jsonb, $4::jsonb, true)
		`, genKey.Kid, genKey.Alg, string(pubJSON), string(privJSON))
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("create active signing key: %w", err)
	}

	s.mu.Lock()
	s.cachedJWKS = nil
	s.mu.Unlock()

	if existing != nil {
		return existing, nil
	}
	return genKey, nil
}

func (s *PostgresSigningKeyStore) PublicJWKS(ctx context.Context) (jose.JSONWebKeySet, error) {
	s.mu.Lock()
	if s.cachedJWKS != nil && s.now().Before(s.jwksExp) {
		jwks := *s.cachedJWKS
		s.mu.Unlock()
		return jwks, nil
	}
	s.mu.Unlock()

	if _, err := s.ActiveKey(ctx); err != nil {
		return jose.JSONWebKeySet{}, err
	}
	rows, err := s.pool.Query(ctx, `SELECT public_jwk FROM signing_keys ORDER BY created_at DESC`)
	if err != nil {
		return jose.JSONWebKeySet{}, fmt.Errorf("list public signing keys: %w", err)
	}
	defer rows.Close()

	var keys []jose.JSONWebKey
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return jose.JSONWebKeySet{}, err
		}
		var jwk jose.JSONWebKey
		if err := json.Unmarshal(raw, &jwk); err != nil {
			return jose.JSONWebKeySet{}, err
		}
		keys = append(keys, jwk)
	}
	if err := rows.Err(); err != nil {
		return jose.JSONWebKeySet{}, err
	}
	jwks := jose.JSONWebKeySet{Keys: keys}
	s.mu.Lock()
	s.cachedJWKS = &jwks
	s.jwksExp = s.now().Add(jwksCacheTTL)
	s.mu.Unlock()
	return jwks, nil
}

func (s *PostgresSigningKeyStore) VerifyAccessToken(ctx context.Context, rawToken, expectedIssuer string) (*VerifiedTokenClaims, error) {
	jwks, err := s.PublicJWKS(ctx)
	if err != nil {
		return nil, err
	}
	return verifyTokenWithJWKS(rawToken, expectedIssuer, jwks, s.now())
}

// MemorySigningKeyStore is an in-memory SigningKeyStore for unit tests.
type MemorySigningKeyStore struct {
	mu  sync.Mutex
	key *ActiveSigningKey
	now func() time.Time
}

func NewMemorySigningKeyStore() *MemorySigningKeyStore {
	return &MemorySigningKeyStore{now: time.Now}
}

func (m *MemorySigningKeyStore) ActiveKey(_ context.Context) (*ActiveSigningKey, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.key == nil {
		k, _, _, err := generateES256Key()
		if err != nil {
			return nil, err
		}
		m.key = k
	}
	return m.key, nil
}

func (m *MemorySigningKeyStore) PublicJWKS(ctx context.Context) (jose.JSONWebKeySet, error) {
	k, err := m.ActiveKey(ctx)
	if err != nil {
		return jose.JSONWebKeySet{}, err
	}
	return jose.JSONWebKeySet{Keys: []jose.JSONWebKey{k.PublicJWK}}, nil
}

func (m *MemorySigningKeyStore) VerifyAccessToken(ctx context.Context, rawToken, expectedIssuer string) (*VerifiedTokenClaims, error) {
	jwks, err := m.PublicJWKS(ctx)
	if err != nil {
		return nil, err
	}
	return verifyTokenWithJWKS(rawToken, expectedIssuer, jwks, m.now())
}

// AccessTokenInput configures signing of an OAuth 2.0 JWT access token.
type AccessTokenInput struct {
	Key        *ActiveSigningKey
	Issuer     string
	Subject    string
	Audience   string
	Email      string // When non-empty, sets email and email_verified=true.
	TTLSeconds int
	Now        time.Time
}

type tokenClaims struct {
	jwt.Claims
	Email         string `json:"email,omitempty"`
	EmailVerified *bool  `json:"email_verified,omitempty"`
	Nonce         string `json:"nonce,omitempty"`
}

// SignAccessToken signs an ES256 OAuth 2.0 JWT access token.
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
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", in.Key.Kid),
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
	}
	if in.Email != "" {
		verified := true
		claims.Email = in.Email
		claims.EmailVerified = &verified
	}
	return jwt.Signed(signer).Claims(claims).Serialize()
}

// IDTokenInput configures signing of an OIDC Core 1.0 ID Token.
type IDTokenInput struct {
	Key        *ActiveSigningKey
	Issuer     string
	Subject    string
	ClientID   string
	Nonce      string
	Email      string // When non-empty, sets email and email_verified=true.
	TTLSeconds int
	Now        time.Time
}

// SignIDToken signs an ES256 OIDC 1.0 ID Token (aud = client_id, optional nonce).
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
		verified := true
		claims.Email = in.Email
		claims.EmailVerified = &verified
	}
	return jwt.Signed(signer).Claims(claims).Serialize()
}

func verifyTokenWithJWKS(rawToken, expectedIssuer string, jwks jose.JSONWebKeySet, now time.Time) (*VerifiedTokenClaims, error) {
	tok, err := jwt.ParseSigned(rawToken, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		return nil, errors.New("invalid token signature or encoding")
	}
	if len(tok.Headers) == 0 {
		return nil, errors.New("missing JWT header")
	}
	kid := tok.Headers[0].KeyID
	var candidates []jose.JSONWebKey
	if kid != "" {
		candidates = jwks.Key(kid)
	}
	if len(candidates) == 0 {
		candidates = jwks.Keys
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
	if err := claims.ValidateWithLeeway(jwt.Expected{
		Issuer: expectedIssuer,
		Time:   now,
	}, 30*time.Second); err != nil {
		return nil, fmt.Errorf("token claims invalid: %w", err)
	}
	if claims.Subject == "" || len(claims.Audience) == 0 {
		return nil, errors.New("token missing subject or audience")
	}
	out := &VerifiedTokenClaims{
		Subject:   claims.Subject,
		Issuer:    claims.Issuer,
		Audiences: []string(claims.Audience),
		Email:     claims.Email,
		JTI:       claims.ID,
	}
	if claims.EmailVerified != nil {
		out.EmailVerified = *claims.EmailVerified
	}
	return out, nil
}
