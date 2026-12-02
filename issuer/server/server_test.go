package server

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/plat5dev/auth/config"
	"github.com/plat5dev/auth/crypto"
	"github.com/plat5dev/auth/keys"
	"github.com/plat5dev/auth/store"
)

func newTestServer(t *testing.T, opts ...func(*config.Config)) (*Server, *store.MemoryStore, *keys.MemorySigningKeyStore, *string) {
	t.Helper()
	pubURL, _ := config.ParsePublicIssuerURL("https://auth.example.com")
	cfg := &config.Config{
		DisplayName:     "Plat5",
		Theme:           config.DefaultTheme("Plat5"),
		PublicIssuerURL: pubURL,
		Clients: config.NewClientRegistry([]config.OAuthClientConfig{{
			ID:           "web-client",
			RedirectURIs: []string{"https://app.example.com/callback"},
			Audiences:    []string{"https://api.example.com"},
		}}),
		AllowedOrigins: []string{"https://app.example.com"},
		TrustedProxies: &config.TrustedProxies{},
		TokenEmail:     true,
		DevMode:        true,
	}
	for _, fn := range opts {
		fn(cfg)
	}
	st := store.NewMemoryStore()
	ks := keys.NewMemorySigningKeyStore()
	var lastCode string
	srv := New(Deps{
		Config: cfg,
		Store:  st,
		Keys:   ks,
		SendCode: func(_ context.Context, _ string, code string) error {
			lastCode = code
			return nil
		},
		Logger:        slog.New(slog.NewTextHandler(io.Discard, nil)),
		DisableLimits: true,
	})
	return srv, st, ks, &lastCode
}

func pkcePair() (verifier, challenge string) {
	verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	sum := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(sum[:])
	return verifier, challenge
}

func TestOIDCDiscoveryPKCEIDTokenAndUserInfo(t *testing.T) {
	srv, st, _, _ := newTestServer(t)
	ctx := context.Background()

	// Seed user
	pwHash, err := crypto.HashPassword("correct-horse-battery")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	_ = st.SetPassword(ctx, "alice@example.com", pwHash)

	// 1. OIDC discovery
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://auth.example.com/.well-known/openid-configuration", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("discovery status=%d", rec.Code)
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
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://auth.example.com/.well-known/jwks.json", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("jwks status=%d", rec.Code)
	}
	var jwks jose.JSONWebKeySet
	if err := json.Unmarshal(rec.Body.Bytes(), &jwks); err != nil || len(jwks.Keys) != 1 {
		t.Fatalf("bad jwks: %v %+v", err, jwks)
	}

	// 3. /authorize with scope=openid email & nonce
	verifier, challenge := pkcePair()
	authURL := "https://auth.example.com/authorize?" + url.Values{
		"client_id":             {"web-client"},
		"redirect_uri":          {"https://app.example.com/callback"},
		"audience":              {"https://api.example.com"},
		"response_type":         {"code"},
		"scope":                 {"openid email"},
		"nonce":                 {"n-xyz-789"},
		"state":                 {"st-1"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}.Encode()
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, authURL, nil))
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/login" {
		t.Fatalf("authorize got %d loc=%q body=%s", rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}
	cookies := rec.Result().Cookies()
	if len(cookies) == 0 || cookies[0].Name != sessionCookieHTTPS {
		t.Fatalf("expected %s cookie, got %+v", sessionCookieHTTPS, cookies)
	}
	sessCookie := cookies[0]

	// 4. POST /login
	loginForm := url.Values{"email": {"alice@example.com"}, "password": {"correct-horse-battery"}}.Encode()
	req := httptest.NewRequest(http.MethodPost, "https://auth.example.com/login", strings.NewReader(loginForm))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.AddCookie(sessCookie)
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("login status=%d body=%s", rec.Code, rec.Body.String())
	}
	redir, err := url.Parse(rec.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse redirect: %v", err)
	}
	code := redir.Query().Get("code")
	if code == "" || redir.Query().Get("state") != "st-1" {
		t.Fatalf("unexpected callback redirect: %s", redir.String())
	}

	// 5. POST /token (authorization_code)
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
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("token status=%d body=%s", rec.Code, rec.Body.String())
	}
	var tokResp struct {
		AccessToken  string `json:"access_token"`
		IDToken      string `json:"id_token"`
		RefreshToken string `json:"refresh_token"`
		Scope        string `json:"scope"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &tokResp); err != nil {
		t.Fatalf("decode token resp: %v", err)
	}
	if tokResp.AccessToken == "" || tokResp.IDToken == "" || tokResp.RefreshToken == "" {
		t.Fatalf("missing token fields: %+v", tokResp)
	}

	// Verify access_token claims
	parsedAT, err := jwt.ParseSigned(tokResp.AccessToken, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatalf("parse AT: %v", err)
	}
	var atClaims map[string]any
	if err := parsedAT.Claims(jwks.Keys[0].Public(), &atClaims); err != nil {
		t.Fatalf("verify AT: %v", err)
	}
	if atClaims["aud"] != "https://api.example.com" || atClaims["email"] != "alice@example.com" || atClaims["email_verified"] != true {
		t.Fatalf("unexpected AT claims: %+v", atClaims)
	}

	// Verify id_token claims (aud MUST be client_id, nonce MUST match)
	parsedID, err := jwt.ParseSigned(tokResp.IDToken, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatalf("parse ID token: %v", err)
	}
	var idClaims map[string]any
	if err := parsedID.Claims(jwks.Keys[0].Public(), &idClaims); err != nil {
		t.Fatalf("verify ID token: %v", err)
	}
	if idClaims["aud"] != "web-client" || idClaims["nonce"] != "n-xyz-789" || idClaims["email"] != "alice@example.com" || idClaims["email_verified"] != true {
		t.Fatalf("unexpected id_token claims: %+v", idClaims)
	}

	// 6. GET /userinfo with access_token
	req = httptest.NewRequest(http.MethodGet, "https://auth.example.com/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+tokResp.AccessToken)
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("userinfo status=%d body=%s", rec.Code, rec.Body.String())
	}
	var uiResp map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &uiResp)
	if uiResp["sub"] != atClaims["sub"] || uiResp["email"] != "alice@example.com" || uiResp["email_verified"] != true {
		t.Fatalf("unexpected userinfo: %+v", uiResp)
	}

	// ID token must NOT be accepted as a Bearer access token at /userinfo.
	req = httptest.NewRequest(http.MethodGet, "https://auth.example.com/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+tokResp.IDToken)
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when presenting id_token to /userinfo, got %d", rec.Code)
	}

	// 7. Refresh token rotation + replay revocation + fresh id_token
	refBody := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {tokResp.RefreshToken},
		"client_id":     {"web-client"},
	}.Encode()
	req = httptest.NewRequest(http.MethodPost, "https://auth.example.com/token", strings.NewReader(refBody))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("refresh status=%d body=%s", rec.Code, rec.Body.String())
	}
	var refResp struct {
		AccessToken  string `json:"access_token"`
		IDToken      string `json:"id_token"`
		RefreshToken string `json:"refresh_token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &refResp)
	if refResp.IDToken == "" || refResp.RefreshToken == "" || refResp.RefreshToken == tokResp.RefreshToken {
		t.Fatalf("expected rotated refresh_token + id_token, got %+v", refResp)
	}

	// Replaying old refresh token revokes the entire family.
	req = httptest.NewRequest(http.MethodPost, "https://auth.example.com/token", strings.NewReader(refBody))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on refresh replay, got %d", rec.Code)
	}

	// Descendant refresh token is now also revoked.
	refBody2 := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refResp.RefreshToken},
		"client_id":     {"web-client"},
	}.Encode()
	req = httptest.NewRequest(http.MethodPost, "https://auth.example.com/token", strings.NewReader(refBody2))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on descendant after family revocation, got %d", rec.Code)
	}
}

func TestTokenEmailOptOutAndDevTokenAndInvite(t *testing.T) {
	srv, st, ks, lastCode := newTestServer(t, func(c *config.Config) {
		c.TokenEmail = false
	})
	ctx := context.Background()

	// Dev token omits email when TokenEmail=false.
	req := httptest.NewRequest(http.MethodPost, "https://auth.example.com/dev/token", strings.NewReader(`{"email":"bob@example.com","client_id":"web-client","audience":"https://api.example.com"}`))
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("dev/token status=%d body=%s", rec.Code, rec.Body.String())
	}
	var devResp struct {
		AccessToken string `json:"access_token"`
		UserID      string `json:"user_id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &devResp)
	claims, err := ks.VerifyAccessToken(ctx, devResp.AccessToken, "https://auth.example.com")
	if err != nil {
		t.Fatalf("verify dev token: %v", err)
	}
	if claims.Email != "" || claims.EmailVerified {
		t.Fatalf("expected email omitted when AUTH_TOKEN_EMAIL=false, got %+v", claims)
	}

	// /userinfo also omits email when AUTH_TOKEN_EMAIL=false.
	req = httptest.NewRequest(http.MethodGet, "https://auth.example.com/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+devResp.AccessToken)
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("userinfo status=%d", rec.Code)
	}
	var uiMap map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &uiMap)
	if _, hasEmail := uiMap["email"]; hasEmail {
		t.Fatalf("expected email omitted in userinfo, got %+v", uiMap)
	}

	// Registration flow with verification code
	_, challenge := pkcePair()
	authURL := "https://auth.example.com/authorize?" + url.Values{
		"client_id":             {"web-client"},
		"redirect_uri":          {"https://app.example.com/callback"},
		"audience":              {"https://api.example.com"},
		"response_type":         {"code"},
		"prompt":                {"create"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}.Encode()
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, authURL, nil))
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/register" {
		t.Fatalf("prompt=create expected /register, got %d %q", rec.Code, rec.Header().Get("Location"))
	}
	sessCookie := rec.Result().Cookies()[0]

	regForm := url.Values{
		"email":    {"carol@example.com"},
		"password": {"super-secret-1"},
		"confirm":  {"super-secret-1"},
	}.Encode()
	req = httptest.NewRequest(http.MethodPost, "https://auth.example.com/register", strings.NewReader(regForm))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(sessCookie)
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || len(*lastCode) != 6 {
		t.Fatalf("register failed status=%d code=%q", rec.Code, *lastCode)
	}

	verForm := url.Values{"email": {"carol@example.com"}, "code": {*lastCode}}.Encode()
	req = httptest.NewRequest(http.MethodPost, "https://auth.example.com/register/verify", strings.NewReader(verForm))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(sessCookie)
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound || !strings.HasPrefix(rec.Header().Get("Location"), "https://app.example.com/callback?code=") {
		t.Fatalf("register/verify failed status=%d loc=%q", rec.Code, rec.Header().Get("Location"))
	}

	// Invite single-use redemption + 410 on reuse
	inv, err := st.CreateInvite(ctx, "dave@example.com", time.Hour)
	if err != nil {
		t.Fatalf("CreateInvite: %v", err)
	}
	invForm := url.Values{"email": {"ignored@example.com"}, "password": {"invite-pass-1"}, "confirm": {"invite-pass-1"}}.Encode()
	req = httptest.NewRequest(http.MethodPost, "https://auth.example.com/invite/"+inv.Token, strings.NewReader(invForm))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("invite redeem status=%d body=%s", rec.Code, rec.Body.String())
	}
	// Second GET returns 410 Gone
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://auth.example.com/invite/"+inv.Token, nil))
	if rec.Code != http.StatusGone {
		t.Fatalf("expected 410 Gone on used invite, got %d", rec.Code)
	}
}

func TestCrossOriginPostBlockedAndUnauthorizedUserInfo(t *testing.T) {
	srv, _, _, _ := newTestServer(t)

	// Missing bearer token -> 401 with WWW-Authenticate
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://auth.example.com/userinfo", nil))
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Header().Get("WWW-Authenticate"), "Bearer") {
		t.Fatalf("expected 401 Bearer on /userinfo, got %d hdr=%q", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}

	// Cross-origin POST to /login rejected with 403
	_, challenge := pkcePair()
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://auth.example.com/authorize?"+url.Values{
		"client_id":             {"web-client"},
		"redirect_uri":          {"https://app.example.com/callback"},
		"audience":              {"https://api.example.com"},
		"response_type":         {"code"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}.Encode(), nil))
	sessCookie := rec.Result().Cookies()[0]

	req := httptest.NewRequest(http.MethodPost, "https://auth.example.com/login", strings.NewReader("email=a@b.com&password=secretpassword"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	req.AddCookie(sessCookie)
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-site POST, got %d", rec.Code)
	}
}
