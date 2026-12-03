package keys

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/oklog/ulid/v2"

	"github.com/plat5dev/auth/crypto"
	"github.com/plat5dev/auth/db"
)

var (
	testPool   *pgxpool.Pool
	testSchema string
)

func TestMain(m *testing.M) {
	dsn := db.EnvTestDatabaseURL()
	if dsn == "" {
		if strings.EqualFold(strings.TrimSpace(os.Getenv("CI")), "true") {
			fmt.Fprintln(os.Stderr, "AUTH_TEST_DATABASE_URL or TEST_DATABASE_URL must be set when CI=true")
			os.Exit(1)
		}
		os.Exit(m.Run())
	}
	ctx := context.Background()
	testSchema = "test_auth_keys_" + strings.ToLower(ulid.Make().String()[:10])
	var err error
	testPool, err = db.ConnectSchema(ctx, dsn, testSchema)
	if err != nil {
		fmt.Fprintf(os.Stderr, "connect test db: %v\n", err)
		os.Exit(1)
	}
	if err := db.MigrateSchema(ctx, testPool, testSchema); err != nil {
		fmt.Fprintf(os.Stderr, "migrate test db: %v\n", err)
		testPool.Close()
		os.Exit(1)
	}
	code := m.Run()
	_, _ = testPool.Exec(context.Background(), fmt.Sprintf("DROP SCHEMA IF EXISTS %s CASCADE", testSchema))
	testPool.Close()
	os.Exit(code)
}

func requirePool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	if testPool == nil {
		t.Skip("AUTH_TEST_DATABASE_URL / TEST_DATABASE_URL not set")
	}
	if err := db.TruncateSchema(context.Background(), testPool, testSchema); err != nil {
		t.Fatalf("TruncateSchema: %v", err)
	}
	return testPool
}

func mustKeyRing(t *testing.T, spec string) *crypto.KeyRing {
	t.Helper()
	kr, err := crypto.ParseKeyRing(spec)
	if err != nil {
		t.Fatalf("ParseKeyRing: %v", err)
	}
	return kr
}

func TestPostgresSigningKeyEncryptionRotationRevocationAndStaleJWKS(t *testing.T) {
	pool := requirePool(t)
	ctx := context.Background()

	k1 := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x31}, 32))
	k2 := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x32}, 32))

	ks1 := NewPostgresSigningKeyStore(pool, mustKeyRing(t, "k1:"+k1))
	active1, err := ks1.ActiveKey(ctx)
	if err != nil {
		t.Fatalf("ActiveKey: %v", err)
	}

	// Verify private_jwk in Postgres is AES-256-GCM encrypted (never plaintext JWK).
	var storedPriv string
	if err := pool.QueryRow(ctx, `SELECT private_jwk FROM signing_keys WHERE kid = $1`, active1.Kid).Scan(&storedPriv); err != nil {
		t.Fatalf("query stored private_jwk: %v", err)
	}
	if !strings.HasPrefix(storedPriv, "enc:v1:k1:") || strings.Contains(storedPriv, `"d"`) {
		t.Fatalf("expected encrypted private_jwk with enc:v1:k1:, got %q", storedPriv)
	}

	// PublicJWKS exposes public key only (no private "d" parameter).
	jwks, err := ks1.PublicJWKS(ctx)
	if err != nil || len(jwks.Keys) != 1 || !jwks.Keys[0].IsPublic() {
		t.Fatalf("unexpected JWKS: %+v err=%v", jwks, err)
	}
	rawJWK, _ := json.Marshal(jwks.Keys[0])
	var jwkMap map[string]any
	_ = json.Unmarshal(rawJWK, &jwkMap)
	if _, hasPrivate := jwkMap["d"]; hasPrivate {
		t.Fatal("public JWK leaked private parameter d")
	}

	// KEK rotation: a new store with k2 primary + k1 secondary reads k1-encrypted active key,
	// then rotates signing key encrypting the new key under k2 while keeping k1 in JWKS.
	ksRot := NewPostgresSigningKeyStore(pool, mustKeyRing(t, "k2:"+k2+",k1:"+k1))
	loaded1, err := ksRot.ActiveKey(ctx)
	if err != nil || loaded1.Kid != active1.Kid {
		t.Fatalf("loaded1=%+v err=%v", loaded1, err)
	}
	active2, prevKid, err := ksRot.RotateKey(ctx, false)
	if err != nil || prevKid != active1.Kid || active2.Kid == active1.Kid {
		t.Fatalf("RotateKey: active2=%+v prev=%q err=%v", active2, prevKid, err)
	}
	var storedPriv2 string
	if err := pool.QueryRow(ctx, `SELECT private_jwk FROM signing_keys WHERE kid = $1`, active2.Kid).Scan(&storedPriv2); err != nil {
		t.Fatalf("query rotated private_jwk: %v", err)
	}
	if !strings.HasPrefix(storedPriv2, "enc:v1:k2:") {
		t.Fatalf("expected rotated key encrypted under k2, got %q", storedPriv2)
	}
	jwksBoth, err := ksRot.PublicJWKS(ctx)
	if err != nil || len(jwksBoth.Keys) != 2 {
		t.Fatalf("expected both active and deactivated keys in JWKS, got %d err=%v", len(jwksBoth.Keys), err)
	}

	// Unknown-kid verification forces a singleflight DB refresh on ks1 (which only had active1 cached).
	tok2, err := SignAccessToken(AccessTokenInput{
		Key:           active2,
		Issuer:        "https://auth.example.com",
		Subject:       "01ARZ3NDEKTSV4RRFFQ69G5FAV",
		Audience:      "https://api.example.com",
		ClientID:      "web-app",
		Email:         "alice@example.com",
		EmailVerified: true,
	})
	if err != nil {
		t.Fatalf("SignAccessToken: %v", err)
	}
	verified, err := ks1.VerifyAccessToken(ctx, tok2, "https://auth.example.com")
	if err != nil || verified.ClientID != "web-app" || !verified.EmailVerified {
		t.Fatalf("expected ks1 unknown-kid refresh to verify active2 token: %+v err=%v", verified, err)
	}

	// Revoking active key directly is refused; revoking inactive key drops it from JWKS.
	if _, err := ksRot.RevokeKey(ctx, active2.Kid); err == nil {
		t.Fatal("expected revoking active key to fail")
	}
	revoked, err := ksRot.RevokeKey(ctx, active1.Kid)
	if err != nil || !revoked {
		t.Fatalf("RevokeKey(active1): revoked=%v err=%v", revoked, err)
	}
	jwksAfterRevoke, err := ksRot.PublicJWKS(ctx)
	if err != nil || len(jwksAfterRevoke.Keys) != 1 || jwksAfterRevoke.Keys[0].KeyID != active2.Kid {
		t.Fatalf("expected only active2 in JWKS after revoke, got %+v err=%v", jwksAfterRevoke, err)
	}

	// ListKeys reports encryption and revocation metadata.
	meta, err := ksRot.ListKeys(ctx)
	if err != nil || len(meta) != 2 || !meta[0].Encrypted {
		t.Fatalf("ListKeys: %+v err=%v", meta, err)
	}

	// Stale-while-error: when cache expires and Postgres context is cancelled, PublicJWKS serves cached copy.
	ksRot.mu.Lock()
	ksRot.jwksExp = time.Now().Add(-time.Minute)
	ksRot.mu.Unlock()
	cancelledCtx, cancel := context.WithCancel(ctx)
	cancel()
	staleJWKS, err := ksRot.PublicJWKS(cancelledCtx)
	if err != nil || len(staleJWKS.Keys) != 1 || staleJWKS.Keys[0].KeyID != active2.Kid {
		t.Fatalf("expected stale-while-error JWKS, got %+v err=%v", staleJWKS, err)
	}
}

func TestSignAndVerifyTokenContracts(t *testing.T) {
	pool := requirePool(t)
	ctx := context.Background()
	k1 := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x55}, 32))
	ks := NewPostgresSigningKeyStore(pool, mustKeyRing(t, k1))
	key, err := ks.ActiveKey(ctx)
	if err != nil {
		t.Fatalf("ActiveKey: %v", err)
	}
	jwks, err := ks.PublicJWKS(ctx)
	if err != nil {
		t.Fatalf("PublicJWKS: %v", err)
	}

	// Access token carries RFC 9068 typ="at+jwt", client_id, and real email_verified.
	at, err := SignAccessToken(AccessTokenInput{
		Key:           key,
		Issuer:        "https://auth.example.com",
		Subject:       "01ARZ3NDEKTSV4RRFFQ69G5FAV",
		Audience:      "https://api.example.com",
		ClientID:      "web-app",
		Email:         "unverified@example.com",
		EmailVerified: false,
	})
	if err != nil {
		t.Fatalf("SignAccessToken: %v", err)
	}
	parsedAT, err := jwt.ParseSigned(at, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatalf("ParseSigned AT: %v", err)
	}
	if typ, _ := parsedAT.Headers[0].ExtraHeaders[jose.HeaderType].(string); typ != AccessTokenType {
		t.Fatalf("access token typ=%q, want %q", typ, AccessTokenType)
	}
	verified, err := ks.VerifyAccessToken(ctx, at, "https://auth.example.com")
	if err != nil {
		t.Fatalf("VerifyAccessToken: %v", err)
	}
	if verified.Subject != "01ARZ3NDEKTSV4RRFFQ69G5FAV" || verified.ClientID != "web-app" || verified.Email != "unverified@example.com" || verified.EmailVerified {
		t.Fatalf("unexpected verified claims: %+v", verified)
	}
	if _, err := ks.VerifyAccessToken(ctx, at, "https://other.example.com"); err == nil {
		t.Fatal("expected issuer mismatch to fail")
	}

	// ID token MUST be rejected by VerifyAccessToken (typ != at+jwt).
	idTok, err := SignIDToken(IDTokenInput{
		Key:           key,
		Issuer:        "https://auth.example.com",
		Subject:       "01ARZ3NDEKTSV4RRFFQ69G5FAV",
		ClientID:      "web-app",
		Nonce:         "nonce-123",
		Email:         "alice@example.com",
		EmailVerified: true,
	})
	if err != nil {
		t.Fatalf("SignIDToken: %v", err)
	}
	if _, err := ks.VerifyAccessToken(ctx, idTok, "https://auth.example.com"); err == nil {
		t.Fatal("expected ID token to be rejected by VerifyAccessToken")
	}

	// Missing exp claim MUST be rejected.
	signerNoExp, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.ES256, Key: key.PrivateKey},
		(&jose.SignerOptions{}).WithType(AccessTokenType).WithHeader("kid", key.Kid),
	)
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	noExpTok, err := jwt.Signed(signerNoExp).Claims(map[string]any{
		"iss": "https://auth.example.com",
		"sub": "u1",
		"aud": []string{"api"},
		"jti": "j1",
	}).Serialize()
	if err != nil {
		t.Fatalf("serialize no-exp: %v", err)
	}
	if _, err := verifyTokenWithJWKS(noExpTok, "https://auth.example.com", jwks, time.Now()); err == nil {
		t.Fatal("expected token without exp to fail verification")
	}

	// Unknown kid MUST NOT fall back to scanning all JWKS keys.
	signerBadKid, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.ES256, Key: key.PrivateKey},
		(&jose.SignerOptions{}).WithType(AccessTokenType).WithHeader("kid", "unknown-kid"),
	)
	if err != nil {
		t.Fatalf("NewSigner bad kid: %v", err)
	}
	badKidTok, err := jwt.Signed(signerBadKid).Claims(tokenClaims{
		Claims: jwt.Claims{
			Issuer:   "https://auth.example.com",
			Subject:  "u1",
			Audience: jwt.Audience{"api"},
			ID:       "j2",
			Expiry:   jwt.NewNumericDate(time.Now().Add(time.Hour)),
		},
	}).Serialize()
	if err != nil {
		t.Fatalf("serialize bad-kid: %v", err)
	}
	if _, err := verifyTokenWithJWKS(badKidTok, "https://auth.example.com", jwks, time.Now()); err == nil {
		t.Fatal("expected unknown kid to fail even though key material matches another JWKS entry")
	}

	// Expired token rejected.
	expired, err := SignAccessToken(AccessTokenInput{
		Key:        key,
		Issuer:     "https://auth.example.com",
		Subject:    "u1",
		Audience:   "plat5",
		TTLSeconds: 10,
		Now:        time.Now().Add(-5 * time.Minute),
	})
	if err != nil {
		t.Fatalf("SignAccessToken expired: %v", err)
	}
	if _, err := ks.VerifyAccessToken(ctx, expired, "https://auth.example.com"); err == nil {
		t.Fatal("expected expired token to fail verification")
	}
}
