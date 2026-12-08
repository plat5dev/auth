package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/oklog/ulid/v2"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/plat5dev/auth/config"
	"github.com/plat5dev/auth/crypto"
	"github.com/plat5dev/auth/db"
	"github.com/plat5dev/auth/keys"
	"github.com/plat5dev/auth/store"
	"github.com/plat5dev/auth/telemetry"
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
	testSchema = "test_auth_srv_" + strings.ToLower(ulid.Make().String()[:10])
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

type testHarness struct {
	srv      *Server
	st       *store.PostgresStore
	ks       *keys.PostgresSigningKeyStore
	reg      *prometheus.Registry
	metrics  *telemetry.Metrics
	lastCode *string
}

func newTestServer(t *testing.T, opts ...func(*config.Config, *Deps)) testHarness {
	t.Helper()
	if testPool == nil {
		t.Skip("AUTH_TEST_DATABASE_URL / TEST_DATABASE_URL not set")
	}
	if err := db.TruncateSchema(context.Background(), testPool, testSchema); err != nil {
		t.Fatalf("TruncateSchema: %v", err)
	}
	pubURL, _ := config.ParsePublicIssuerURL("https://auth.example.com")
	kr, _ := crypto.ParseKeyRing(base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x77}, 32)))
	tp, _ := config.ParseTrustedProxies("10.0.0.0/8")

	cfg := &config.Config{
		DisplayName:     "Plat5",
		Theme:           config.DefaultTheme("Plat5"),
		PublicIssuerURL: pubURL,
		KeyRing:         kr,
		Clients: config.NewClientRegistry([]config.OAuthClientConfig{{
			ID:           "web-client",
			RedirectURIs: []string{"https://app.example.com/callback"},
			Audiences:    []string{"https://api.example.com"},
		}}),
		AllowedOrigins: []string{"https://app.example.com"},
		TrustedProxies: tp,
		TokenEmail:     true,
		DevMode:        true,
	}
	reg := prometheus.NewRegistry()
	metrics := telemetry.NewMetrics(reg)
	st := store.NewPostgresStore(testPool, store.WithMetrics(metrics))
	ks := keys.NewPostgresSigningKeyStore(testPool, kr, keys.WithMetrics(metrics))
	var lastCode string
	staticFS := fstest.MapFS{
		"favicon.svg":       &fstest.MapFile{Data: []byte(`<svg xmlns="http://www.w3.org/2000/svg"/>`)},
		"inter-latin.woff2": &fstest.MapFile{Data: []byte(`woff2`)},
	}
	deps := Deps{
		Config:   cfg,
		Store:    st,
		Keys:     ks,
		StaticFS: staticFS,
		Metrics:  metrics,
		SendCode: func(_ context.Context, _ string, code string) error {
			lastCode = code
			return nil
		},
		Logger:        slog.New(slog.NewTextHandler(io.Discard, nil)),
		DisableLimits: true,
	}
	for _, fn := range opts {
		fn(cfg, &deps)
	}
	return testHarness{
		srv:      New(deps),
		st:       st,
		ks:       ks,
		reg:      reg,
		metrics:  metrics,
		lastCode: &lastCode,
	}
}

func pkcePair() (verifier, challenge string) {
	verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	sum := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(sum[:])
	return verifier, challenge
}

func TestOIDCDiscoveryPKCEAtJWTAndUserInfoAndMetrics(t *testing.T) {
	h := newTestServer(t)
	ctx := context.Background()

	pwHash, err := crypto.HashPassword("correct-horse-battery")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if _, err := h.st.SetUserPasswordAtomic(ctx, "alice@example.com", pwHash, true); err != nil {
		t.Fatalf("SetUserPasswordAtomic: %v", err)
	}

	// 1. OIDC discovery includes offline_access, CORS headers + Vary: Origin, HSTS on HTTPS.
	req := httptest.NewRequest(http.MethodGet, "https://auth.example.com/.well-known/openid-configuration", nil)
	req.Header.Set("Origin", "https://app.example.com")
	rec := httptest.NewRecorder()
	h.srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("discovery status=%d", rec.Code)
	}
	if rec.Header().Get("Access-Control-Allow-Origin") != "https://app.example.com" || !strings.Contains(rec.Header().Get("Vary"), "Origin") {
		t.Fatalf("missing CORS/Vary on discovery: %+v", rec.Header())
	}
	if !strings.Contains(rec.Header().Get("Strict-Transport-Security"), "max-age=") {
		t.Fatalf("expected HSTS on https issuer, got %q", rec.Header().Get("Strict-Transport-Security"))
	}
	var disc map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &disc); err != nil {
		t.Fatalf("decode discovery: %v", err)
	}
	if disc["issuer"] != "https://auth.example.com" || disc["userinfo_endpoint"] != "https://auth.example.com/userinfo" {
		t.Fatalf("unexpected discovery doc: %+v", disc)
	}

	// 2. JWKS
	rec = httptest.NewRecorder()
	h.srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://auth.example.com/.well-known/jwks.json", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("jwks status=%d", rec.Code)
	}
	var jwks jose.JSONWebKeySet
	if err := json.Unmarshal(rec.Body.Bytes(), &jwks); err != nil || len(jwks.Keys) != 1 {
		t.Fatalf("bad jwks: %v %+v", err, jwks)
	}

	// 3. /authorize with scope=openid email offline_access & nonce
	verifier, challenge := pkcePair()
	authURL := "https://auth.example.com/authorize?" + url.Values{
		"client_id":             {"web-client"},
		"redirect_uri":          {"https://app.example.com/callback"},
		"audience":              {"https://api.example.com"},
		"response_type":         {"code"},
		"scope":                 {"openid email offline_access"},
		"nonce":                 {"n-xyz-789"},
		"state":                 {"st-1"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}.Encode()
	rec = httptest.NewRecorder()
	h.srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, authURL, nil))
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/login" {
		t.Fatalf("authorize got %d loc=%q body=%s", rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}
	sessCookie := rec.Result().Cookies()[0]
	if sessCookie.Name != sessionCookieHTTPS {
		t.Fatalf("expected %s cookie, got %q", sessionCookieHTTPS, sessCookie.Name)
	}

	// 4. POST /login (must NOT emit CORS headers on browser form routes)
	loginForm := url.Values{"email": {"alice@example.com"}, "password": {"correct-horse-battery"}}.Encode()
	req = httptest.NewRequest(http.MethodPost, "https://auth.example.com/login", strings.NewReader(loginForm))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://app.example.com")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.AddCookie(sessCookie)
	rec = httptest.NewRecorder()
	h.srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("login status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("unexpected CORS header on /login: %q", rec.Header().Get("Access-Control-Allow-Origin"))
	}
	redir, _ := url.Parse(rec.Header().Get("Location"))
	code := redir.Query().Get("code")
	if code == "" || redir.Query().Get("state") != "st-1" {
		t.Fatalf("unexpected callback redirect: %s", redir.String())
	}

	// 5. POST /token -> verify RFC 9068 typ="at+jwt" and client_id on access_token
	tokBody := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {"https://app.example.com/callback"},
		"client_id":     {"web-client"},
		"code_verifier": {verifier},
	}.Encode()
	req = httptest.NewRequest(http.MethodPost, "https://auth.example.com/token", strings.NewReader(tokBody))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	h.srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("token status=%d body=%s", rec.Code, rec.Body.String())
	}
	var tokResp struct {
		AccessToken  string `json:"access_token"`
		IDToken      string `json:"id_token"`
		RefreshToken string `json:"refresh_token"`
		Scope        string `json:"scope"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &tokResp)

	parsedAT, err := jwt.ParseSigned(tokResp.AccessToken, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatalf("parse AT: %v", err)
	}
	if typ, _ := parsedAT.Headers[0].ExtraHeaders[jose.HeaderType].(string); typ != keys.AccessTokenType {
		t.Fatalf("AT typ=%q, want %q", typ, keys.AccessTokenType)
	}
	var atClaims map[string]any
	if err := parsedAT.Claims(jwks.Keys[0].Public(), &atClaims); err != nil {
		t.Fatalf("verify AT: %v", err)
	}
	if atClaims["aud"] != "https://api.example.com" || atClaims["client_id"] != "web-client" || atClaims["email"] != "alice@example.com" || atClaims["email_verified"] != true {
		t.Fatalf("unexpected AT claims: %+v", atClaims)
	}

	// 6. GET /userinfo accepts AT, rejects ID token
	req = httptest.NewRequest(http.MethodGet, "https://auth.example.com/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+tokResp.AccessToken)
	rec = httptest.NewRecorder()
	h.srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("userinfo status=%d body=%s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "https://auth.example.com/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+tokResp.IDToken)
	rec = httptest.NewRecorder()
	h.srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when presenting id_token to /userinfo, got %d", rec.Code)
	}

	// 7. Refresh token rotation + replay revocation
	refBody := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {tokResp.RefreshToken},
		"client_id":     {"web-client"},
	}.Encode()
	req = httptest.NewRequest(http.MethodPost, "https://auth.example.com/token", strings.NewReader(refBody))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	h.srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("refresh status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Replay fails + records auth_failures_total{provider="refresh_token",reason="token_reuse"}
	req = httptest.NewRequest(http.MethodPost, "https://auth.example.com/token", strings.NewReader(refBody))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	h.srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on replay, got %d", rec.Code)
	}

	// Scrape metrics and assert documented HTTP, DB, and auth_* series are emitted.
	mrec := httptest.NewRecorder()
	promhttp.HandlerFor(h.reg, promhttp.HandlerOpts{}).ServeHTTP(mrec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	mbody := mrec.Body.String()
	for _, want := range []string{
		`http_requests_total{method="POST",route="/token",status_code="200"}`,
		`db_operations_total{operation="rotate_refresh_token",status="ok"}`,
		`auth_decisions_total{outcome="allow"}`,
		`auth_success_total{provider="password"}`,
		`auth_failures_total{provider="refresh_token",reason="token_reuse"} 1`,
	} {
		if !strings.Contains(mbody, want) {
			t.Fatalf("expected metric %q in /metrics output", want)
		}
	}
}

func TestAuthorizeRFC6749RedirectsAndScopeAllowlist(t *testing.T) {
	h := newTestServer(t)
	_, challenge := pkcePair()

	// Bad client_id / redirect_uri MUST NOT redirect (400 JSON).
	rec := httptest.NewRecorder()
	h.srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://auth.example.com/authorize?"+url.Values{
		"client_id":             {"web-client"},
		"redirect_uri":          {"https://evil.example.com/callback"},
		"response_type":         {"code"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}.Encode(), nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid redirect_uri, got %d", rec.Code)
	}

	// Post-client/redirect errors MUST redirect to redirect_uri with error & state (A4-1).
	for _, tc := range []struct {
		name      string
		params    url.Values
		wantError string
	}{
		{
			name: "unsupported scope",
			params: url.Values{
				"client_id":             {"web-client"},
				"redirect_uri":          {"https://app.example.com/callback"},
				"audience":              {"https://api.example.com"},
				"response_type":         {"code"},
				"scope":                 {"openid admin:all"},
				"state":                 {"s-scope"},
				"code_challenge":        {challenge},
				"code_challenge_method": {"S256"},
			},
			wantError: "invalid_scope",
		},
		{
			name: "unsupported response_type",
			params: url.Values{
				"client_id":             {"web-client"},
				"redirect_uri":          {"https://app.example.com/callback"},
				"audience":              {"https://api.example.com"},
				"response_type":         {"token"},
				"state":                 {"s-rt"},
				"code_challenge":        {challenge},
				"code_challenge_method": {"S256"},
			},
			wantError: "unsupported_response_type",
		},
		{
			name: "bad PKCE method",
			params: url.Values{
				"client_id":             {"web-client"},
				"redirect_uri":          {"https://app.example.com/callback"},
				"audience":              {"https://api.example.com"},
				"response_type":         {"code"},
				"state":                 {"s-pkce"},
				"code_challenge":        {challenge},
				"code_challenge_method": {"plain"},
			},
			wantError: "invalid_request",
		},
	} {
		rec := httptest.NewRecorder()
		h.srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://auth.example.com/authorize?"+tc.params.Encode(), nil))
		if rec.Code != http.StatusFound {
			t.Fatalf("%s: expected 302 redirect, got %d body=%s", tc.name, rec.Code, rec.Body.String())
		}
		loc, err := url.Parse(rec.Header().Get("Location"))
		if err != nil {
			t.Fatalf("%s: parse Location: %v", tc.name, err)
		}
		if loc.Host != "app.example.com" || loc.Query().Get("error") != tc.wantError || loc.Query().Get("state") != tc.params.Get("state") {
			t.Fatalf("%s: unexpected redirect %q", tc.name, loc.String())
		}
	}
}

func TestUnlockedInviteRequiresEmailVerificationAndSetsVerified(t *testing.T) {
	h := newTestServer(t)
	ctx := context.Background()

	// Create unlocked invite (no pre-bound email).
	inv, err := h.st.CreateInvite(ctx, "", time.Hour)
	if err != nil {
		t.Fatalf("CreateInvite: %v", err)
	}

	// Step 1: submit email + password -> dispatches 6-digit code and renders verify form.
	invForm := url.Values{
		"email":    {"selfclaimed@example.com"},
		"password": {"invite-pass-1"},
		"confirm":  {"invite-pass-1"},
	}.Encode()
	req := httptest.NewRequest(http.MethodPost, "https://auth.example.com/invite/"+inv.Token, strings.NewReader(invForm))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `name="step" value="verify"`) {
		t.Fatalf("expected verify step on unlocked invite, got status=%d body=%s", rec.Code, rec.Body.String())
	}
	if *h.lastCode == "" {
		t.Fatal("expected 6-digit verification code to be dispatched")
	}
	inviteCookie := findCookie(rec, inviteVerifyCookieHTTPS)
	if inviteCookie == nil || inviteCookie.Value == "" || !inviteCookie.HttpOnly || !inviteCookie.Secure {
		t.Fatalf("expected HttpOnly Secure %s cookie on step 1, got %+v", inviteVerifyCookieHTTPS, inviteCookie)
	}

	// Invite must not be consumed before the code is verified.
	if found, err := h.st.FindValidInvite(ctx, inv.Token); err != nil || found == nil {
		t.Fatalf("invite should still be valid before code verification: found=%+v err=%v", found, err)
	}

	// Step 2a: wrong code is rejected without consuming the invite.
	badVerify := url.Values{
		"step":  {"verify"},
		"email": {"selfclaimed@example.com"},
		"code":  {"000000"},
	}.Encode()
	if *h.lastCode == "000000" {
		badVerify = url.Values{"step": {"verify"}, "email": {"selfclaimed@example.com"}, "code": {"111111"}}.Encode()
	}
	req = httptest.NewRequest(http.MethodPost, "https://auth.example.com/invite/"+inv.Token, strings.NewReader(badVerify))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(inviteCookie)
	rec = httptest.NewRecorder()
	h.srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "Invalid verification code.") {
		t.Fatalf("expected 400 on wrong code, got status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Step 2b: valid code + challenge cookie redeems the invite atomically with email_verified = true.
	goodVerify := url.Values{
		"step":  {"verify"},
		"email": {"selfclaimed@example.com"},
		"code":  {*h.lastCode},
	}.Encode()
	req = httptest.NewRequest(http.MethodPost, "https://auth.example.com/invite/"+inv.Token, strings.NewReader(goodVerify))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(inviteCookie)
	rec = httptest.NewRecorder()
	h.srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Account ready") {
		t.Fatalf("verify unlocked invite status=%d body=%s", rec.Code, rec.Body.String())
	}
	if cleared := findCookie(rec, inviteVerifyCookieHTTPS); cleared == nil || cleared.MaxAge >= 0 {
		t.Fatalf("expected %s cookie cleared on redemption, got %+v", inviteVerifyCookieHTTPS, cleared)
	}

	// Subsequent GET must report 410 Gone (invite consumed).
	rec = httptest.NewRecorder()
	h.srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://auth.example.com/invite/"+inv.Token, nil))
	if rec.Code != http.StatusGone {
		t.Fatalf("expected 410 after invite redemption, got %d", rec.Code)
	}

	// Sign in via PKCE -> access token & /userinfo MUST report email_verified: true.
	verifier, challenge := pkcePair()
	rec = httptest.NewRecorder()
	h.srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://auth.example.com/authorize?"+url.Values{
		"client_id":             {"web-client"},
		"redirect_uri":          {"https://app.example.com/callback"},
		"audience":              {"https://api.example.com"},
		"response_type":         {"code"},
		"scope":                 {"openid email"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}.Encode(), nil))
	sessCookie := rec.Result().Cookies()[0]

	loginReq := httptest.NewRequest(http.MethodPost, "https://auth.example.com/login",
		strings.NewReader(url.Values{"email": {"selfclaimed@example.com"}, "password": {"invite-pass-1"}}.Encode()))
	loginReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	loginReq.AddCookie(sessCookie)
	rec = httptest.NewRecorder()
	h.srv.ServeHTTP(rec, loginReq)
	redir, _ := url.Parse(rec.Header().Get("Location"))
	code := redir.Query().Get("code")

	tokReq := httptest.NewRequest(http.MethodPost, "https://auth.example.com/token", strings.NewReader(url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {"https://app.example.com/callback"},
		"client_id":     {"web-client"},
		"code_verifier": {verifier},
	}.Encode()))
	tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	h.srv.ServeHTTP(rec, tokReq)
	var tokResp struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &tokResp)
	claims, err := h.ks.VerifyAccessToken(ctx, tokResp.AccessToken, "https://auth.example.com")
	if err != nil {
		t.Fatalf("VerifyAccessToken: %v", err)
	}
	if claims.Email != "selfclaimed@example.com" || !claims.EmailVerified {
		t.Fatalf("expected email_verified=true for verified unlocked invite user, got %+v", claims)
	}

	uiReq := httptest.NewRequest(http.MethodGet, "https://auth.example.com/userinfo", nil)
	uiReq.Header.Set("Authorization", "Bearer "+tokResp.AccessToken)
	rec = httptest.NewRecorder()
	h.srv.ServeHTTP(rec, uiReq)
	var uiBody map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &uiBody)
	if uiBody["email_verified"] != true {
		t.Fatalf("expected /userinfo email_verified=true, got %+v", uiBody)
	}
}

func TestUnlockedInviteRefusedWithoutSMTPInProd(t *testing.T) {
	h := newTestServer(t, func(cfg *config.Config, _ *Deps) {
		cfg.DevMode = false
		cfg.SMTP = config.SMTPConfig{}
	})
	ctx := context.Background()

	unlockedInv, err := h.st.CreateInvite(ctx, "", time.Hour)
	if err != nil {
		t.Fatalf("CreateInvite unlocked: %v", err)
	}
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		var body io.Reader
		if method == http.MethodPost {
			body = strings.NewReader(url.Values{
				"email":    {"open@example.com"},
				"password": {"invite-pass-1"},
				"confirm":  {"invite-pass-1"},
			}.Encode())
		}
		req := httptest.NewRequest(method, "https://auth.example.com/invite/"+unlockedInv.Token, body)
		if method == http.MethodPost {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		rec := httptest.NewRecorder()
		h.srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "Unlocked invites require SMTP email verification to be configured; ask your administrator for an email-locked invite.") {
			t.Fatalf("%s unlocked invite without SMTP: status=%d body=%s", method, rec.Code, rec.Body.String())
		}
	}

	// Email-locked invite continues to work in prod without SMTP.
	lockedInv, err := h.st.CreateInvite(ctx, "locked@example.com", time.Hour)
	if err != nil {
		t.Fatalf("CreateInvite locked: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "https://auth.example.com/invite/"+lockedInv.Token, strings.NewReader(url.Values{
		"email":    {"locked@example.com"},
		"password": {"invite-pass-1"},
		"confirm":  {"invite-pass-1"},
	}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Account ready") {
		t.Fatalf("locked invite without SMTP should succeed: status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestDevTokenCORSAndFieldErrorsAndSVGSandboxAndBrowserErrors(t *testing.T) {
	h := newTestServer(t, func(cfg *config.Config, d *Deps) {
		cfg.PublicIssuerURL = nil // Dev mode without PUBLIC_ISSUER_URL -> discovery no-store (A4-2)
		d.DisableLimits = false
	})

	// Discovery sets Cache-Control: no-store when PublicIssuerURL is nil.
	rec := httptest.NewRecorder()
	h.srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://localhost:5000/.well-known/openid-configuration", nil))
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected Cache-Control: no-store without PUBLIC_ISSUER_URL, got %q", rec.Header().Get("Cache-Control"))
	}

	// /dev/token receives CORS + returns details.fields on 422.
	req := httptest.NewRequest(http.MethodPost, "http://localhost:5000/dev/token", strings.NewReader(`{"email":"bad","client_id":"nope"}`))
	req.Header.Set("Origin", "https://app.example.com")
	rec = httptest.NewRecorder()
	h.srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 on /dev/token validation error, got %d body=%s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Access-Control-Allow-Origin") != "https://app.example.com" {
		t.Fatalf("expected CORS on /dev/token, headers=%+v", rec.Header())
	}
	var errResp struct {
		Error struct {
			Details struct {
				Fields map[string]string `json:"fields"`
			} `json:"details"`
		} `json:"error"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &errResp)
	if errResp.Error.Details.Fields["email"] == "" || errResp.Error.Details.Fields["client_id"] == "" {
		t.Fatalf("expected details.fields on /dev/token 422, got %s", rec.Body.String())
	}

	// SVG static assets carry Content-Security-Policy: sandbox.
	rec = httptest.NewRecorder()
	h.srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://localhost:5000/static/favicon.svg", nil))
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Security-Policy") != "sandbox" {
		t.Fatalf("expected 200 + CSP: sandbox on SVG, got %d csp=%q", rec.Code, rec.Header().Get("Content-Security-Policy"))
	}

	// Browser 405 renders styled HTML page, not bare text.
	_, challenge := pkcePair()
	rec = httptest.NewRecorder()
	h.srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://localhost:5000/authorize?"+url.Values{
		"client_id":             {"web-client"},
		"redirect_uri":          {"https://app.example.com/callback"},
		"audience":              {"https://api.example.com"},
		"response_type":         {"code"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}.Encode(), nil))
	sessCookie := rec.Result().Cookies()[0]
	putReq := httptest.NewRequest(http.MethodPut, "http://localhost:5000/login", nil)
	putReq.AddCookie(sessCookie)
	rec = httptest.NewRecorder()
	h.srv.ServeHTTP(rec, putReq)
	if rec.Code != http.StatusMethodNotAllowed || !strings.Contains(rec.Body.String(), "<!doctype html>") {
		t.Fatalf("expected styled HTML 405 page, got %d body=%q", rec.Code, rec.Body.String())
	}

	// Multi-header X-Forwarded-For + GET /invite rate limiting.
	for i := range 21 {
		invReq := httptest.NewRequest(http.MethodGet, "http://localhost:5000/invite/aaaaaaaaaaaaaaaaaaaaaaaa", nil)
		invReq.RemoteAddr = "10.0.0.5:1234"
		invReq.Header.Add("X-Forwarded-For", "198.51.100.77")
		invReq.Header.Add("X-Forwarded-For", "10.0.0.2")
		rec = httptest.NewRecorder()
		h.srv.ServeHTTP(rec, invReq)
		if i == 20 && rec.Code != http.StatusTooManyRequests {
			t.Fatalf("expected 429 on 21st invite GET from same XFF IP, got %d", rec.Code)
		}
	}

	// Internal health endpoints report healthy/unhealthy + draining 503 flip.
	var draining atomic.Bool
	ih := NewInternalHandler(func(context.Context) error { return nil }, &draining, nil)

	rec = httptest.NewRecorder()
	ih.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/health/live", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"healthy"`) {
		t.Fatalf("/health/live=%d %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	ih.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/health/ready", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"healthy"`) {
		t.Fatalf("/health/ready=%d %s", rec.Code, rec.Body.String())
	}

	draining.Store(true)
	rec = httptest.NewRecorder()
	ih.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/health/ready", nil))
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), `"unhealthy"`) || !strings.Contains(rec.Body.String(), `"shutting_down"`) {
		t.Fatalf("/health/ready draining=%d %s", rec.Code, rec.Body.String())
	}
}
