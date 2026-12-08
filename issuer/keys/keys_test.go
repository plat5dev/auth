package keys

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync/atomic"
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

	// Expired cache with cancelled caller context returns context.Canceled (never swallows cancellation).
	ksRot.mu.Lock()
	ksRot.jwksExp = time.Now().Add(-time.Minute)
	ksRot.mu.Unlock()
	cancelledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := ksRot.PublicJWKS(cancelledCtx); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled for cancelled ctx with expired cache, got %v", err)
	}

	// Stale-while-error: when cache expires and the DB load fails, PublicJWKS serves cached copy.
	ksRot.loadJWKSFn = func(context.Context) (jose.JSONWebKeySet, error) {
		return jose.JSONWebKeySet{}, errors.New("db unavailable")
	}
	defer func() { ksRot.loadJWKSFn = nil }()
	staleJWKS, err := ksRot.PublicJWKS(ctx)
	if err != nil || len(staleJWKS.Keys) != 1 || staleJWKS.Keys[0].KeyID != active2.Kid {
		t.Fatalf("expected stale-while-error JWKS on DB error, got %+v err=%v", staleJWKS, err)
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

func TestSingleflightLeaderCancellationDoesNotFailFollower(t *testing.T) {
	wantKey, _, _, err := generateES256Key()
	if err != nil {
		t.Fatalf("generateES256Key: %v", err)
	}

	t.Run("ActiveKey", func(t *testing.T) {
		ks := NewPostgresSigningKeyStore(nil, nil, WithLogger(slog.New(slog.NewTextHandler(io.Discard, nil))))

		started := make(chan struct{})
		release := make(chan struct{})
		var calls atomic.Int32
		var sawDeadline atomic.Bool
		var sfCanceled atomic.Bool

		ks.loadActiveFn = func(sfCtx context.Context) (*ActiveSigningKey, error) {
			calls.Add(1)
			if dl, ok := sfCtx.Deadline(); ok && time.Until(dl) <= keyLoadTimeout+time.Second {
				sawDeadline.Store(true)
			}
			close(started)
			select {
			case <-sfCtx.Done():
				sfCanceled.Store(true)
				return nil, sfCtx.Err()
			case <-release:
				return wantKey, nil
			}
		}

		leaderCtx, leaderCancel := context.WithCancel(context.Background())
		defer leaderCancel()
		leaderErrCh := make(chan error, 1)
		go func() {
			_, err := ks.ActiveKey(leaderCtx)
			leaderErrCh <- err
		}()

		// Wait until leader owns the singleflight slot.
		<-started

		// Launch concurrent follower sharing the in-flight DB load.
		type followerRes struct {
			key *ActiveSigningKey
			err error
		}
		followerCh := make(chan followerRes, 1)
		go func() {
			k, err := ks.ActiveKey(context.Background())
			followerCh <- followerRes{key: k, err: err}
		}()

		// Give the follower a moment to subscribe to the same singleflight group,
		// then cancel the leader before the DB query completes.
		time.Sleep(15 * time.Millisecond)
		leaderCancel()

		select {
		case err := <-leaderErrCh:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("leader err = %v, want context.Canceled", err)
			}
		case <-time.After(time.Second):
			t.Fatal("leader did not return promptly after cancellation")
		}

		// Complete the detached singleflight load; follower MUST succeed!
		close(release)

		select {
		case res := <-followerCh:
			if res.err != nil {
				t.Fatalf("follower failed after leader cancellation: %v", res.err)
			}
			if res.key == nil || res.key.Kid != wantKey.Kid {
				t.Fatalf("follower key = %+v, want kid %q", res.key, wantKey.Kid)
			}
		case <-time.After(time.Second):
			t.Fatal("follower timed out waiting for singleflight result")
		}

		if sfCanceled.Load() {
			t.Fatal("detached singleflight context was cancelled when leader cancelled")
		}
		if !sawDeadline.Load() {
			t.Fatal("detached singleflight context missing bounded timeout deadline")
		}
		if got := calls.Load(); got != 1 {
			t.Fatalf("loadActiveFn calls = %d, want 1", got)
		}

		// Subsequent call hits warm cache without invoking loadActiveFn again.
		cached, err := ks.ActiveKey(context.Background())
		if err != nil || cached.Kid != wantKey.Kid || calls.Load() != 1 {
			t.Fatalf("expected warm cache hit: key=%+v err=%v calls=%d", cached, err, calls.Load())
		}
	})

	t.Run("PublicJWKS", func(t *testing.T) {
		ks := NewPostgresSigningKeyStore(nil, nil, WithLogger(slog.New(slog.NewTextHandler(io.Discard, nil))))

		started := make(chan struct{})
		release := make(chan struct{})
		var calls atomic.Int32
		var sawDeadline atomic.Bool
		var sfCanceled atomic.Bool

		ks.loadJWKSFn = func(sfCtx context.Context) (jose.JSONWebKeySet, error) {
			calls.Add(1)
			if dl, ok := sfCtx.Deadline(); ok && time.Until(dl) <= keyLoadTimeout+time.Second {
				sawDeadline.Store(true)
			}
			close(started)
			select {
			case <-sfCtx.Done():
				sfCanceled.Store(true)
				return jose.JSONWebKeySet{}, sfCtx.Err()
			case <-release:
				return jose.JSONWebKeySet{Keys: []jose.JSONWebKey{wantKey.PublicJWK}}, nil
			}
		}

		leaderCtx, leaderCancel := context.WithCancel(context.Background())
		defer leaderCancel()
		leaderErrCh := make(chan error, 1)
		go func() {
			_, err := ks.PublicJWKS(leaderCtx)
			leaderErrCh <- err
		}()

		<-started

		type followerRes struct {
			jwks jose.JSONWebKeySet
			err  error
		}
		followerCh := make(chan followerRes, 1)
		go func() {
			jwks, err := ks.PublicJWKS(context.Background())
			followerCh <- followerRes{jwks: jwks, err: err}
		}()

		time.Sleep(15 * time.Millisecond)
		leaderCancel()

		select {
		case err := <-leaderErrCh:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("leader err = %v, want context.Canceled", err)
			}
		case <-time.After(time.Second):
			t.Fatal("leader did not return promptly after cancellation")
		}

		close(release)

		select {
		case res := <-followerCh:
			if res.err != nil {
				t.Fatalf("follower PublicJWKS failed after leader cancellation: %v", res.err)
			}
			if len(res.jwks.Keys) != 1 || res.jwks.Keys[0].KeyID != wantKey.Kid {
				t.Fatalf("follower jwks = %+v, want kid %q", res.jwks, wantKey.Kid)
			}
		case <-time.After(time.Second):
			t.Fatal("follower PublicJWKS timed out waiting for singleflight result")
		}

		if sfCanceled.Load() {
			t.Fatal("detached JWKS singleflight context was cancelled when leader cancelled")
		}
		if !sawDeadline.Load() {
			t.Fatal("detached JWKS singleflight context missing bounded timeout deadline")
		}
		if got := calls.Load(); got != 1 {
			t.Fatalf("loadJWKSFn calls = %d, want 1", got)
		}
	})

	t.Run("PublicJWKSWithWarmExpiredCache", func(t *testing.T) {
		staleKey, _, _, err := generateES256Key()
		if err != nil {
			t.Fatalf("generateES256Key stale: %v", err)
		}
		var logBuf bytes.Buffer
		ks := NewPostgresSigningKeyStore(nil, nil, WithLogger(slog.New(slog.NewTextHandler(&logBuf, nil))))
		ks.cachedJWKS = &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{staleKey.PublicJWK}}
		ks.jwksExp = time.Now().Add(-time.Minute)

		started := make(chan struct{})
		release := make(chan struct{})
		var calls atomic.Int32
		ks.loadJWKSFn = func(sfCtx context.Context) (jose.JSONWebKeySet, error) {
			calls.Add(1)
			close(started)
			select {
			case <-sfCtx.Done():
				return jose.JSONWebKeySet{}, sfCtx.Err()
			case <-release:
				return jose.JSONWebKeySet{Keys: []jose.JSONWebKey{wantKey.PublicJWK}}, nil
			}
		}

		leaderCtx, leaderCancel := context.WithCancel(context.Background())
		defer leaderCancel()
		type jwksRes struct {
			jwks jose.JSONWebKeySet
			err  error
		}
		leaderCh := make(chan jwksRes, 1)
		go func() {
			got, err := ks.PublicJWKS(leaderCtx)
			leaderCh <- jwksRes{jwks: got, err: err}
		}()

		<-started

		followerCh := make(chan jwksRes, 1)
		go func() {
			got, err := ks.PublicJWKS(context.Background())
			followerCh <- jwksRes{jwks: got, err: err}
		}()

		time.Sleep(15 * time.Millisecond)
		leaderCancel()

		select {
		case res := <-leaderCh:
			if !errors.Is(res.err, context.Canceled) {
				t.Fatalf("leader err = %v (jwks=%+v), want context.Canceled", res.err, res.jwks)
			}
			if len(res.jwks.Keys) != 0 {
				t.Fatalf("cancelled leader must not receive stale JWKS, got %+v", res.jwks)
			}
		case <-time.After(time.Second):
			t.Fatal("leader did not return promptly after cancellation")
		}

		close(release)

		select {
		case res := <-followerCh:
			if res.err != nil {
				t.Fatalf("follower failed after leader cancellation: %v", res.err)
			}
			if len(res.jwks.Keys) != 1 || res.jwks.Keys[0].KeyID != wantKey.Kid {
				t.Fatalf("follower jwks = %+v, want refreshed kid %q", res.jwks, wantKey.Kid)
			}
		case <-time.After(time.Second):
			t.Fatal("follower timed out waiting for refreshed JWKS")
		}

		if strings.Contains(logBuf.String(), "serving stale JWKS") {
			t.Fatalf("leader cancellation must not log stale JWKS fallback, got logs: %s", logBuf.String())
		}
		if got := calls.Load(); got != 1 {
			t.Fatalf("loadJWKSFn calls = %d, want 1", got)
		}
	})

	t.Run("PublicJWKSStaleFallbackOnlyOnDBErrorWhenNotForced", func(t *testing.T) {
		staleKey, _, _, err := generateES256Key()
		if err != nil {
			t.Fatalf("generateES256Key stale: %v", err)
		}
		var logBuf bytes.Buffer
		ks := NewPostgresSigningKeyStore(nil, nil, WithLogger(slog.New(slog.NewTextHandler(&logBuf, nil))))
		ks.cachedJWKS = &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{staleKey.PublicJWK}}
		ks.jwksExp = time.Now().Add(-time.Minute)

		dbErr := errors.New("connection refused")
		var calls atomic.Int32
		ks.loadJWKSFn = func(context.Context) (jose.JSONWebKeySet, error) {
			calls.Add(1)
			return jose.JSONWebKeySet{}, dbErr
		}

		// Pre-cancelled context returns context.Canceled even with expired cached JWKS and never calls DB.
		cancelled, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := ks.PublicJWKS(cancelled); !errors.Is(err, context.Canceled) {
			t.Fatalf("PublicJWKS(cancelled) err = %v, want context.Canceled", err)
		}
		if calls.Load() != 0 {
			t.Fatalf("expected 0 DB loads for pre-cancelled ctx, got %d", calls.Load())
		}

		// Live context with DB load error falls back to stale JWKS when !force.
		got, err := ks.PublicJWKS(context.Background())
		if err != nil || len(got.Keys) != 1 || got.Keys[0].KeyID != staleKey.Kid {
			t.Fatalf("PublicJWKS DB error fallback: got=%+v err=%v, want stale kid %q", got, err, staleKey.Kid)
		}
		if !strings.Contains(logBuf.String(), "serving stale JWKS after database error") {
			t.Fatalf("expected stale JWKS warning log on DB error, got: %s", logBuf.String())
		}

		// Forced refresh (unknown-kid path) returns the DB error instead of stale JWKS.
		if _, err := ks.publicJWKS(context.Background(), true); !errors.Is(err, dbErr) {
			t.Fatalf("publicJWKS(force=true) err = %v, want %v", err, dbErr)
		}
	})

	t.Run("AlreadyCancelledContextDoesNotStartFlight", func(t *testing.T) {
		ks := NewPostgresSigningKeyStore(nil, nil, WithLogger(slog.New(slog.NewTextHandler(io.Discard, nil))))
		var activeCalls, jwksCalls atomic.Int32
		ks.loadActiveFn = func(context.Context) (*ActiveSigningKey, error) {
			activeCalls.Add(1)
			return wantKey, nil
		}
		ks.loadJWKSFn = func(context.Context) (jose.JSONWebKeySet, error) {
			jwksCalls.Add(1)
			return jose.JSONWebKeySet{Keys: []jose.JSONWebKey{wantKey.PublicJWK}}, nil
		}

		cancelled, cancel := context.WithCancel(context.Background())
		cancel()

		if _, err := ks.ActiveKey(cancelled); !errors.Is(err, context.Canceled) {
			t.Fatalf("ActiveKey(cancelled) err = %v, want context.Canceled", err)
		}
		if _, err := ks.PublicJWKS(cancelled); !errors.Is(err, context.Canceled) {
			t.Fatalf("PublicJWKS(cancelled) err = %v, want context.Canceled", err)
		}
		if activeCalls.Load() != 0 || jwksCalls.Load() != 0 {
			t.Fatalf("expected 0 flights started for pre-cancelled ctx, got active=%d jwks=%d", activeCalls.Load(), jwksCalls.Load())
		}
	})
}
