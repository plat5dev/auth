package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/oklog/ulid/v2"

	"github.com/plat5dev/auth/config"
	"github.com/plat5dev/auth/crypto"
	"github.com/plat5dev/auth/keys"
	"github.com/plat5dev/auth/store"
	"github.com/plat5dev/auth/ui"
)

const (
	sessionCookieHTTP       = "plat5_auth_session"
	sessionCookieHTTPS      = "__Host-plat5_auth_session"
	sessionTTL              = 20 * time.Minute
	authCodeTTL             = 60 * time.Second
	verificationCodeTTL     = 10 * time.Minute
	maxVerificationAttempts = 5
	refreshTokenTTL         = 30 * 24 * time.Hour
	maxRequestBodyBytes     = 64 * 1024
	maxNonceLength          = 512
	maxScopeLength          = 512
)

var (
	invitePathRe = regexp.MustCompile(`^/invite/([A-Za-z0-9_-]{16,128})$`)
	requestIDRe  = regexp.MustCompile(`^[A-Za-z0-9._:/-]{1,128}$`)
)

type rateLimitSpec struct {
	limit  int
	window time.Duration
}

type scopeLimits struct {
	ip    rateLimitSpec
	email rateLimitSpec
}

var rateLimits = map[string]scopeLimits{
	"login":          {ip: rateLimitSpec{20, time.Minute}, email: rateLimitSpec{10, time.Minute}},
	"register":       {ip: rateLimitSpec{10, time.Minute}, email: rateLimitSpec{5, 10 * time.Minute}},
	"registerVerify": {ip: rateLimitSpec{20, time.Minute}, email: rateLimitSpec{10, time.Minute}},
	"reset":          {ip: rateLimitSpec{10, time.Minute}, email: rateLimitSpec{5, 10 * time.Minute}},
	"resetVerify":    {ip: rateLimitSpec{20, time.Minute}, email: rateLimitSpec{10, time.Minute}},
}

var staticAssets = map[string]struct {
	file        string
	contentType string
}{
	"/static/wordmark.svg":      {file: "wordmark.svg", contentType: "image/svg+xml"},
	"/static/wordmark-dark.svg": {file: "wordmark-dark.svg", contentType: "image/svg+xml"},
	"/static/favicon.svg":       {file: "favicon.svg", contentType: "image/svg+xml"},
	"/static/inter-latin.woff2": {file: "inter-latin.woff2", contentType: "font/woff2"},
}

// Deps supplies all dependencies for the auth HTTP server.
type Deps struct {
	Config        *config.Config
	Store         store.Store
	Keys          keys.SigningKeyStore
	SendCode      ui.CodeSender
	StaticFS      fs.FS
	Logger        *slog.Logger
	IPRateLimiter ui.RateLimiter
	EmailLimiter  ui.RateLimiter
	DisableLimits bool
}

// Server serves the public OIDC 1.0 + OAuth 2.0 + hosted auth HTTP surface.
type Server struct {
	cfg           *config.Config
	store         store.Store
	keys          keys.SigningKeyStore
	sendCode      ui.CodeSender
	staticFS      fs.FS
	logger        *slog.Logger
	ipLimiter     ui.RateLimiter
	emailLimiter  ui.RateLimiter
	disableLimits bool

	dummyOnce sync.Once
	dummyHash string
}

// New constructs a Server from Deps.
func New(d Deps) *Server {
	logger := d.Logger
	if logger == nil {
		logger = slog.Default()
	}
	ipLim := d.IPRateLimiter
	emLim := d.EmailLimiter
	if !d.DisableLimits {
		if ipLim == nil {
			ipLim = ui.NewMemoryRateLimiter(10_000)
		}
		if emLim == nil {
			emLim = ui.NewMemoryRateLimiter(10_000)
		}
	}
	return &Server{
		cfg:           d.Config,
		store:         d.Store,
		keys:          d.Keys,
		sendCode:      d.SendCode,
		staticFS:      d.StaticFS,
		logger:        logger,
		ipLimiter:     ipLim,
		emailLimiter:  emLim,
		disableLimits: d.DisableLimits,
	}
}

// NewInternalHandler builds the internal HTTP handler for /health/live, /health/ready, and /metrics.
func NewInternalHandler(checkReady func(context.Context) error, metricsHandler http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/health/live", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		}
	})
	mux.HandleFunc("/health/ready", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		w.Header().Set("Content-Type", "application/json")
		if checkReady != nil {
			if err := checkReady(ctx); err != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				if r.Method != http.MethodHead {
					_, _ = w.Write([]byte(`{"status":"unavailable"}`))
				}
				return
			}
		}
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		}
	})
	if metricsHandler != nil {
		mux.Handle("/metrics", metricsHandler)
	}
	return mux
}

func (s *Server) getDummyPasswordHash() string {
	s.dummyOnce.Do(func() {
		h, err := crypto.HashPassword("dummy-timing-equalization-password")
		if err == nil {
			s.dummyHash = h
		}
	})
	return s.dummyHash
}

func resolveRequestID(r *http.Request) string {
	if raw := strings.TrimSpace(r.Header.Get("X-Request-ID")); requestIDRe.MatchString(raw) {
		return raw
	}
	return ulid.Make().String()
}

func (s *Server) resolveIssuerURL(r *http.Request) string {
	if s.cfg.PublicIssuerURL != nil {
		return config.FormatOrigin(s.cfg.PublicIssuerURL)
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

func (s *Server) isSecure(r *http.Request) bool {
	return strings.HasPrefix(s.resolveIssuerURL(r), "https://")
}

func (s *Server) applyCORS(w http.ResponseWriter, r *http.Request) {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return
	}
	for _, allowed := range s.cfg.AllowedOrigins {
		if origin == allowed {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
			w.Header().Set("Access-Control-Max-Age", "86400")
			w.Header().Add("Vary", "Origin")
			return
		}
	}
}

// ServeHTTP dispatches all public auth routes.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	reqID := resolveRequestID(r)
	w.Header().Set("X-Request-ID", reqID)
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)

	if r.Method == http.MethodOptions {
		s.applyCORS(w, r)
		w.WriteHeader(http.StatusNoContent)
		return
	}

	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		if asset, ok := staticAssets[r.URL.Path]; ok && s.staticFS != nil {
			data, err := fs.ReadFile(s.staticFS, asset.file)
			if err != nil {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", asset.contentType)
			w.Header().Set("Cache-Control", "public, max-age=86400")
			w.WriteHeader(http.StatusOK)
			if r.Method != http.MethodHead {
				_, _ = w.Write(data)
			}
			return
		}
	}

	if m := invitePathRe.FindStringSubmatch(r.URL.Path); m != nil {
		s.handleInvite(w, r, m[1], reqID)
		return
	}

	if s.cfg.DevMode && r.URL.Path == "/dev/token" {
		s.handleDevToken(w, r, reqID)
		return
	}

	s.applyCORS(w, r)

	switch r.URL.Path {
	case "/.well-known/jwks.json":
		s.handleJWKS(w, r, reqID)
	case "/.well-known/openid-configuration":
		s.handleOIDCDiscovery(w, r)
	case "/.well-known/oauth-authorization-server":
		s.handleOAuthDiscovery(w, r)
	case "/userinfo":
		s.handleUserInfo(w, r, reqID)
	case "/authorize":
		s.handleAuthorize(w, r, reqID)
	case "/token":
		s.handleToken(w, r, reqID)
	case "/login":
		s.handleLogin(w, r, reqID)
	case "/register":
		s.handleRegister(w, r, reqID)
	case "/register/verify":
		s.handleRegisterVerify(w, r, reqID)
	case "/reset":
		s.handleReset(w, r, reqID)
	case "/reset/verify":
		s.handleResetVerify(w, r, reqID)
	default:
		s.writeAPIError(w, http.StatusNotFound, "invalid_request_error", "NOT_FOUND", "Route not found", reqID)
	}
}

func (s *Server) handleJWKS(w http.ResponseWriter, r *http.Request, reqID string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		s.writeOAuthError(w, http.StatusMethodNotAllowed, "invalid_request", "GET required")
		return
	}
	jwks, err := s.keys.PublicJWKS(r.Context())
	if err != nil {
		s.logger.Error("load JWKS failed", "request_id", reqID, "err", err)
		s.writeAPIError(w, http.StatusServiceUnavailable, "api_error", "SERVICE_UNAVAILABLE", "Service temporarily unavailable", reqID)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_ = json.NewEncoder(w).Encode(jwks)
	}
}

func (s *Server) handleOIDCDiscovery(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		s.writeOAuthError(w, http.StatusMethodNotAllowed, "invalid_request", "GET required")
		return
	}
	issuer := s.resolveIssuerURL(r)
	doc := map[string]any{
		"issuer":                                issuer,
		"authorization_endpoint":                issuer + "/authorize",
		"token_endpoint":                        issuer + "/token",
		"userinfo_endpoint":                     issuer + "/userinfo",
		"jwks_uri":                              issuer + "/.well-known/jwks.json",
		"response_types_supported":              []string{"code"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{keys.SigningAlg},
		"scopes_supported":                      []string{"openid", "email"},
		"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
		"code_challenge_methods_supported":      []string{"S256"},
		"token_endpoint_auth_methods_supported": []string{"none"},
		"claims_supported":                      []string{"sub", "iss", "aud", "exp", "iat", "nonce", "email", "email_verified"},
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_ = json.NewEncoder(w).Encode(doc)
	}
}

func (s *Server) handleOAuthDiscovery(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		s.writeOAuthError(w, http.StatusMethodNotAllowed, "invalid_request", "GET required")
		return
	}
	issuer := s.resolveIssuerURL(r)
	doc := map[string]any{
		"issuer":                                issuer,
		"authorization_endpoint":                issuer + "/authorize",
		"token_endpoint":                        issuer + "/token",
		"userinfo_endpoint":                     issuer + "/userinfo",
		"jwks_uri":                              issuer + "/.well-known/jwks.json",
		"response_types_supported":              []string{"code"},
		"scopes_supported":                      []string{"openid", "email"},
		"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
		"code_challenge_methods_supported":      []string{"S256"},
		"token_endpoint_auth_methods_supported": []string{"none"},
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_ = json.NewEncoder(w).Encode(doc)
	}
}

func (s *Server) handleUserInfo(w http.ResponseWriter, r *http.Request, _ string) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, POST, HEAD")
		s.writeOAuthError(w, http.StatusMethodNotAllowed, "invalid_request", "GET or POST required")
		return
	}
	authz := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(authz) < 8 || !strings.EqualFold(authz[:7], "Bearer ") {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token", error_description="Missing bearer token"`)
		s.writeOAuthError(w, http.StatusUnauthorized, "invalid_token", "Missing bearer token")
		return
	}
	rawToken := strings.TrimSpace(authz[7:])
	issuer := s.resolveIssuerURL(r)
	claims, err := s.keys.VerifyAccessToken(r.Context(), rawToken, issuer)
	if err != nil || claims.JTI == "" {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token", error_description="Invalid or expired access token"`)
		s.writeOAuthError(w, http.StatusUnauthorized, "invalid_token", "Invalid or expired access token")
		return
	}
	resp := map[string]any{
		"sub": claims.Subject,
	}
	if s.cfg.TokenEmail && claims.Email != "" {
		resp["email"] = claims.Email
		resp["email_verified"] = true
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_ = json.NewEncoder(w).Encode(resp)
	}
}

func (s *Server) handleAuthorize(w http.ResponseWriter, r *http.Request, reqID string) {
	if r.Method != http.MethodGet {
		s.writeOAuthError(w, http.StatusMethodNotAllowed, "invalid_request", "Method not allowed")
		return
	}
	q := r.URL.Query()
	clientID := strings.TrimSpace(q.Get("client_id"))
	redirectURI := strings.TrimSpace(q.Get("redirect_uri"))
	responseType := strings.TrimSpace(q.Get("response_type"))
	audience := strings.TrimSpace(q.Get("audience"))
	state := q.Get("state")
	scope := normalizeScope(q.Get("scope"))
	nonce := strings.TrimSpace(q.Get("nonce"))
	codeChallenge := strings.TrimSpace(q.Get("code_challenge"))
	codeChallengeMethod := strings.TrimSpace(q.Get("code_challenge_method"))
	prompt := strings.TrimSpace(q.Get("prompt"))

	decision := s.cfg.Clients.CheckAuthorize(clientID, redirectURI, audience)
	if !decision.Allowed {
		s.logger.Warn("authorization request denied",
			"request_id", reqID,
			"client_id", clientID,
			"redirect_uri", redirectURI,
			"audience", audience,
			"client_allowed", decision.ClientAllowed,
			"redirect_allowed", decision.RedirectAllowed,
			"audience_allowed", decision.AudienceAllowed,
		)
		s.writeOAuthError(w, http.StatusBadRequest, "invalid_request", "Client, redirect_uri, or audience is not allowed")
		return
	}
	if responseType != "code" {
		s.writeOAuthError(w, http.StatusBadRequest, "unsupported_response_type", `Only response_type="code" is supported`)
		return
	}
	if codeChallenge == "" {
		s.writeOAuthError(w, http.StatusBadRequest, "invalid_request", "code_challenge is required")
		return
	}
	if codeChallengeMethod != "S256" {
		s.writeOAuthError(w, http.StatusBadRequest, "invalid_request", `code_challenge_method must be "S256"`)
		return
	}
	if !crypto.IsValidPKCEChallenge(codeChallenge) {
		s.writeOAuthError(w, http.StatusBadRequest, "invalid_request", "code_challenge must be a 43-character base64url SHA-256 digest")
		return
	}
	if len(nonce) > maxNonceLength {
		s.writeOAuthError(w, http.StatusBadRequest, "invalid_request", "nonce is too long")
		return
	}
	if len(scope) > maxScopeLength {
		s.writeOAuthError(w, http.StatusBadRequest, "invalid_request", "scope is too long")
		return
	}

	sessionID, err := crypto.RandomToken(32)
	if err != nil {
		s.writeAPIError(w, http.StatusInternalServerError, "api_error", "INTERNAL_ERROR", "An unexpected error occurred", reqID)
		return
	}
	if err := s.store.CreateSession(r.Context(), store.AuthSession{
		ID:                  sessionID,
		ClientID:            clientID,
		RedirectURI:         redirectURI,
		Audience:            audience,
		Scope:               scope,
		Nonce:               nonce,
		State:               state,
		CodeChallenge:       codeChallenge,
		CodeChallengeMethod: codeChallengeMethod,
		ExpiresAt:           time.Now().Add(sessionTTL),
	}); err != nil {
		s.logger.Error("create auth session failed", "request_id", reqID, "err", err)
		s.writeAPIError(w, http.StatusServiceUnavailable, "api_error", "SERVICE_UNAVAILABLE", "Service temporarily unavailable", reqID)
		return
	}

	wantsCreate := false
	if !s.cfg.DisableSignup {
		for _, p := range strings.Fields(prompt) {
			if p == "create" {
				wantsCreate = true
				break
			}
		}
	}
	destination := "/login"
	if wantsCreate {
		destination = "/register"
	}

	http.SetCookie(w, buildSessionCookie(sessionID, s.isSecure(r)))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Location", destination)
	w.WriteHeader(http.StatusFound)
}

func (s *Server) handleToken(w http.ResponseWriter, r *http.Request, reqID string) {
	if r.Method != http.MethodPost {
		s.writeOAuthError(w, http.StatusMethodNotAllowed, "invalid_request", "POST required")
		return
	}
	params, ok := parseTokenParams(r)
	if !ok {
		s.writeOAuthError(w, http.StatusBadRequest, "invalid_request", "Malformed request body")
		return
	}
	grantType := strings.TrimSpace(params.Get("grant_type"))
	issuer := s.resolveIssuerURL(r)

	switch grantType {
	case "authorization_code":
		code := strings.TrimSpace(params.Get("code"))
		redirectURI := strings.TrimSpace(params.Get("redirect_uri"))
		clientID := strings.TrimSpace(params.Get("client_id"))
		codeVerifier := strings.TrimSpace(params.Get("code_verifier"))

		if code == "" || redirectURI == "" || clientID == "" {
			s.writeOAuthError(w, http.StatusBadRequest, "invalid_request", "code, redirect_uri, and client_id are required")
			return
		}
		rec, err := s.store.ConsumeAuthCode(r.Context(), crypto.SHA256Hex(code))
		if err != nil {
			s.logger.Error("consume auth code failed", "request_id", reqID, "err", err)
			s.writeAPIError(w, http.StatusServiceUnavailable, "api_error", "SERVICE_UNAVAILABLE", "Service temporarily unavailable", reqID)
			return
		}
		if rec == nil {
			s.writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "Authorization code is invalid or expired")
			return
		}
		if rec.ClientID != clientID || rec.RedirectURI != redirectURI {
			s.writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "Client or redirect_uri mismatch")
			return
		}
		if !s.cfg.Clients.CheckAuthorize(rec.ClientID, rec.RedirectURI, rec.Audience).Allowed {
			s.writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "Client, redirect_uri, or audience is no longer allowed")
			return
		}
		if codeVerifier == "" || !crypto.VerifyPKCES256(codeVerifier, rec.CodeChallenge) {
			s.writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "PKCE verification failed")
			return
		}

		activeKey, err := s.keys.ActiveKey(r.Context())
		if err != nil {
			s.logger.Error("load active key failed", "request_id", reqID, "err", err)
			s.writeAPIError(w, http.StatusServiceUnavailable, "api_error", "SERVICE_UNAVAILABLE", "Service temporarily unavailable", reqID)
			return
		}

		aud := rec.Audience
		if aud == "" {
			aud = rec.ClientID
		}
		emailClaim := ""
		if s.cfg.TokenEmail {
			emailClaim = rec.Email
		}
		accessToken, err := keys.SignAccessToken(keys.AccessTokenInput{
			Key:      activeKey,
			Issuer:   issuer,
			Subject:  rec.UserID,
			Audience: aud,
			Email:    emailClaim,
		})
		if err != nil {
			s.writeAPIError(w, http.StatusInternalServerError, "api_error", "INTERNAL_ERROR", "An unexpected error occurred", reqID)
			return
		}

		var idToken string
		if hasScope(rec.Scope, "openid") {
			idToken, err = keys.SignIDToken(keys.IDTokenInput{
				Key:      activeKey,
				Issuer:   issuer,
				Subject:  rec.UserID,
				ClientID: rec.ClientID,
				Nonce:    rec.Nonce,
				Email:    emailClaim,
			})
			if err != nil {
				s.writeAPIError(w, http.StatusInternalServerError, "api_error", "INTERNAL_ERROR", "An unexpected error occurred", reqID)
				return
			}
		}

		refreshRaw, err := crypto.RandomToken(32)
		if err != nil {
			s.writeAPIError(w, http.StatusInternalServerError, "api_error", "INTERNAL_ERROR", "An unexpected error occurred", reqID)
			return
		}
		if err := s.store.CreateRefreshToken(r.Context(), store.RefreshToken{
			TokenHash: crypto.SHA256Hex(refreshRaw),
			FamilyID:  ulid.Make().String(),
			UserID:    rec.UserID,
			Email:     rec.Email,
			ClientID:  rec.ClientID,
			Audience:  rec.Audience,
			Scope:     rec.Scope,
			ExpiresAt: time.Now().Add(refreshTokenTTL),
		}); err != nil {
			s.logger.Error("create refresh token failed", "request_id", reqID, "err", err)
			s.writeAPIError(w, http.StatusServiceUnavailable, "api_error", "SERVICE_UNAVAILABLE", "Service temporarily unavailable", reqID)
			return
		}

		resp := map[string]any{
			"access_token":  accessToken,
			"token_type":    "Bearer",
			"expires_in":    keys.AccessTokenTTLSecs,
			"refresh_token": refreshRaw,
		}
		if idToken != "" {
			resp["id_token"] = idToken
		}
		if rec.Scope != "" {
			resp["scope"] = rec.Scope
		}
		writeJSONNoStore(w, http.StatusOK, resp)

	case "refresh_token":
		refreshToken := strings.TrimSpace(params.Get("refresh_token"))
		clientID := strings.TrimSpace(params.Get("client_id"))
		if refreshToken == "" {
			s.writeOAuthError(w, http.StatusBadRequest, "invalid_request", "refresh_token is required")
			return
		}
		nextRefresh, err := crypto.RandomToken(32)
		if err != nil {
			s.writeAPIError(w, http.StatusInternalServerError, "api_error", "INTERNAL_ERROR", "An unexpected error occurred", reqID)
			return
		}
		res, err := s.store.RotateRefreshToken(r.Context(), store.RotateInput{
			TokenHash:     crypto.SHA256Hex(refreshToken),
			NextTokenHash: crypto.SHA256Hex(nextRefresh),
			NextExpiresAt: time.Now().Add(refreshTokenTTL),
			ClientID:      clientID,
			IsAllowed:     s.cfg.Clients.CheckRefresh,
			MaxFamilyTTL:  store.MaxRefreshFamilyTTL,
		})
		if err != nil {
			s.logger.Error("rotate refresh token failed", "request_id", reqID, "err", err)
			s.writeAPIError(w, http.StatusServiceUnavailable, "api_error", "SERVICE_UNAVAILABLE", "Service temporarily unavailable", reqID)
			return
		}
		switch res.Status {
		case store.RotateReused:
			s.writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "Refresh token reuse detected")
			return
		case store.RotateClientMismatch:
			s.writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "Client mismatch")
			return
		case store.RotateClientNotAllowed:
			s.writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "Client or audience is no longer allowed")
			return
		case store.RotateInactiveUser:
			s.writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "Account is no longer active")
			return
		case store.RotateOK:
		default:
			s.writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "Refresh token is invalid or expired")
			return
		}

		rec := res.Record
		activeKey, err := s.keys.ActiveKey(r.Context())
		if err != nil {
			s.writeAPIError(w, http.StatusServiceUnavailable, "api_error", "SERVICE_UNAVAILABLE", "Service temporarily unavailable", reqID)
			return
		}
		aud := rec.Audience
		if aud == "" {
			aud = rec.ClientID
		}
		emailClaim := ""
		if s.cfg.TokenEmail {
			emailClaim = rec.Email
		}
		accessToken, err := keys.SignAccessToken(keys.AccessTokenInput{
			Key:      activeKey,
			Issuer:   issuer,
			Subject:  rec.UserID,
			Audience: aud,
			Email:    emailClaim,
		})
		if err != nil {
			s.writeAPIError(w, http.StatusInternalServerError, "api_error", "INTERNAL_ERROR", "An unexpected error occurred", reqID)
			return
		}
		resp := map[string]any{
			"access_token":  accessToken,
			"token_type":    "Bearer",
			"expires_in":    keys.AccessTokenTTLSecs,
			"refresh_token": nextRefresh,
		}
		if hasScope(rec.Scope, "openid") {
			idToken, err := keys.SignIDToken(keys.IDTokenInput{
				Key:      activeKey,
				Issuer:   issuer,
				Subject:  rec.UserID,
				ClientID: rec.ClientID,
				Email:    emailClaim,
			})
			if err != nil {
				s.writeAPIError(w, http.StatusInternalServerError, "api_error", "INTERNAL_ERROR", "An unexpected error occurred", reqID)
				return
			}
			resp["id_token"] = idToken
		}
		if rec.Scope != "" {
			resp["scope"] = rec.Scope
		}
		writeJSONNoStore(w, http.StatusOK, resp)

	default:
		s.writeOAuthError(w, http.StatusBadRequest, "unsupported_grant_type", `Supported grant_types are "authorization_code" and "refresh_token"`)
	}
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request, reqID string) {
	sess, err := s.requireSession(r)
	if err != nil {
		s.writeAPIError(w, http.StatusServiceUnavailable, "api_error", "SERVICE_UNAVAILABLE", "Service temporarily unavailable", reqID)
		return
	}
	if sess == nil {
		s.renderSessionExpired(w)
		return
	}
	secHeaders := sessionFormActionHeaders(sess)

	switch r.Method {
	case http.MethodGet:
		notice := ""
		if r.URL.Query().Get("reset") == "1" {
			notice = "Your password has been updated. Sign in with your new password."
		}
		writeHTML(w, http.StatusOK, s.renderLogin("", "", notice), secHeaders, nil)

	case http.MethodPost:
		if ui.IsCrossOriginPost(r, s.cfg.PublicIssuerURL) {
			s.renderCrossOriginForbidden(w)
			return
		}
		ip := s.cfg.TrustedProxies.Resolve(r.RemoteAddr, r.Header.Get("X-Forwarded-For"))
		if retry := s.checkRateLimit("login", "ip", ip); retry > 0 {
			writeHTML(w, http.StatusTooManyRequests, s.renderLogin("", "Too many sign-in attempts. Please try again shortly.", ""), secHeaders, map[string]string{"Retry-After": strconv.Itoa(retry)})
			return
		}
		form, ok := parseFormBody(r)
		if !ok {
			writeHTML(w, http.StatusBadRequest, s.renderLogin("", "Invalid form submission.", ""), secHeaders, nil)
			return
		}
		email := store.NormalizeEmail(form.Get("email"))
		password := form.Get("password")

		if retry := s.checkRateLimit("login", "email", email); retry > 0 {
			writeHTML(w, http.StatusTooManyRequests, s.renderLogin(email, "Too many sign-in attempts. Please try again shortly.", ""), secHeaders, map[string]string{"Retry-After": strconv.Itoa(retry)})
			return
		}

		verified := false
		if len(password) <= crypto.MaxPasswordLength {
			var storedHash string
			var found bool
			if email != "" {
				storedHash, found, err = s.store.GetPasswordHash(r.Context(), email)
				if err != nil {
					s.writeAPIError(w, http.StatusServiceUnavailable, "api_error", "SERVICE_UNAVAILABLE", "Service temporarily unavailable", reqID)
					return
				}
			}
			if found {
				verified = crypto.VerifyPassword(password, storedHash)
			} else {
				_ = crypto.VerifyPassword(password, s.getDummyPasswordHash())
			}
		}

		if !verified {
			writeHTML(w, http.StatusUnauthorized, s.renderLogin(email, "Invalid email or password.", ""), secHeaders, nil)
			return
		}
		s.completeAuthorization(w, r, sess, email, reqID)

	default:
		writeHTML(w, http.StatusMethodNotAllowed, "Method Not Allowed", ui.BuildHTMLSecurityHeaders(), map[string]string{"Allow": "GET, POST"})
	}
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request, reqID string) {
	if s.cfg.DisableSignup {
		s.renderSignupDisabled(w)
		return
	}
	sess, err := s.requireSession(r)
	if err != nil {
		s.writeAPIError(w, http.StatusServiceUnavailable, "api_error", "SERVICE_UNAVAILABLE", "Service temporarily unavailable", reqID)
		return
	}
	if sess == nil {
		s.renderSessionExpired(w)
		return
	}
	secHeaders := sessionFormActionHeaders(sess)

	switch r.Method {
	case http.MethodGet:
		writeHTML(w, http.StatusOK, s.renderRegister("", ""), secHeaders, nil)

	case http.MethodPost:
		if ui.IsCrossOriginPost(r, s.cfg.PublicIssuerURL) {
			s.renderCrossOriginForbidden(w)
			return
		}
		ip := s.cfg.TrustedProxies.Resolve(r.RemoteAddr, r.Header.Get("X-Forwarded-For"))
		if retry := s.checkRateLimit("register", "ip", ip); retry > 0 {
			writeHTML(w, http.StatusTooManyRequests, s.renderRegister("", "Too many registration attempts. Please try again shortly."), secHeaders, map[string]string{"Retry-After": strconv.Itoa(retry)})
			return
		}
		form, ok := parseFormBody(r)
		if !ok {
			writeHTML(w, http.StatusBadRequest, s.renderRegister("", "Invalid form submission."), secHeaders, nil)
			return
		}
		email := store.NormalizeEmail(form.Get("email"))
		password := form.Get("password")
		confirm := form.Get("confirm")

		if email == "" || !store.IsValidEmail(email) {
			writeHTML(w, http.StatusBadRequest, s.renderRegister(email, "Please enter a valid email address."), secHeaders, nil)
			return
		}
		if retry := s.checkRateLimit("register", "email", email); retry > 0 {
			writeHTML(w, http.StatusTooManyRequests, s.renderRegister(email, "Too many verification codes requested. Please try again shortly."), secHeaders, map[string]string{"Retry-After": strconv.Itoa(retry)})
			return
		}
		if len(password) < crypto.MinPasswordLength {
			writeHTML(w, http.StatusBadRequest, s.renderRegister(email, "Password must be at least 8 characters."), secHeaders, nil)
			return
		}
		if len(password) > crypto.MaxPasswordLength {
			writeHTML(w, http.StatusBadRequest, s.renderRegister(email, fmt.Sprintf("Password must be at most %d characters.", crypto.MaxPasswordLength)), secHeaders, nil)
			return
		}
		if password != confirm {
			writeHTML(w, http.StatusBadRequest, s.renderRegister(email, "Passwords do not match."), secHeaders, nil)
			return
		}
		if _, exists, err := s.store.GetPasswordHash(r.Context(), email); err != nil {
			s.writeAPIError(w, http.StatusServiceUnavailable, "api_error", "SERVICE_UNAVAILABLE", "Service temporarily unavailable", reqID)
			return
		} else if exists {
			writeHTML(w, http.StatusConflict, s.renderRegister(email, "An account with this email already exists. Try signing in."), secHeaders, nil)
			return
		}

		code, err := crypto.GenerateSixDigitCode()
		if err != nil {
			s.writeAPIError(w, http.StatusInternalServerError, "api_error", "INTERNAL_ERROR", "An unexpected error occurred", reqID)
			return
		}
		pwHash, err := crypto.HashPassword(password)
		if err != nil {
			s.writeAPIError(w, http.StatusInternalServerError, "api_error", "INTERNAL_ERROR", "An unexpected error occurred", reqID)
			return
		}
		codeID, err := s.store.CreateVerificationCode(r.Context(), store.VerificationCode{
			Purpose:      store.PurposeRegister,
			Email:        email,
			SessionID:    sess.ID,
			CodeHash:     crypto.SHA256Hex(code),
			PasswordHash: pwHash,
			ExpiresAt:    time.Now().Add(verificationCodeTTL),
		})
		if err != nil {
			s.writeAPIError(w, http.StatusServiceUnavailable, "api_error", "SERVICE_UNAVAILABLE", "Service temporarily unavailable", reqID)
			return
		}
		if err := s.sendCode(r.Context(), email, code); err != nil {
			_, _ = s.store.ConsumeVerificationCode(r.Context(), codeID)
			var deliveryErr *ui.ErrEmailDelivery
			if errors.As(err, &deliveryErr) {
				writeHTML(w, http.StatusServiceUnavailable, s.renderRegister(email, deliveryErr.ClientMessage), secHeaders, nil)
				return
			}
			s.writeAPIError(w, http.StatusInternalServerError, "api_error", "INTERNAL_ERROR", "An unexpected error occurred", reqID)
			return
		}
		writeHTML(w, http.StatusOK, s.renderRegisterVerify(email, ""), secHeaders, nil)

	default:
		writeHTML(w, http.StatusMethodNotAllowed, "Method Not Allowed", ui.BuildHTMLSecurityHeaders(), map[string]string{"Allow": "GET, POST"})
	}
}

func (s *Server) handleRegisterVerify(w http.ResponseWriter, r *http.Request, reqID string) {
	if s.cfg.DisableSignup {
		s.renderSignupDisabled(w)
		return
	}
	sess, err := s.requireSession(r)
	if err != nil {
		s.writeAPIError(w, http.StatusServiceUnavailable, "api_error", "SERVICE_UNAVAILABLE", "Service temporarily unavailable", reqID)
		return
	}
	if sess == nil {
		s.renderSessionExpired(w)
		return
	}
	secHeaders := sessionFormActionHeaders(sess)

	if r.Method != http.MethodPost {
		writeHTML(w, http.StatusMethodNotAllowed, "Method Not Allowed", ui.BuildHTMLSecurityHeaders(), map[string]string{"Allow": "POST"})
		return
	}
	if ui.IsCrossOriginPost(r, s.cfg.PublicIssuerURL) {
		s.renderCrossOriginForbidden(w)
		return
	}
	ip := s.cfg.TrustedProxies.Resolve(r.RemoteAddr, r.Header.Get("X-Forwarded-For"))
	if retry := s.checkRateLimit("registerVerify", "ip", ip); retry > 0 {
		writeHTML(w, http.StatusTooManyRequests, s.renderRegister("", "Too many verification attempts. Please try again shortly."), secHeaders, map[string]string{"Retry-After": strconv.Itoa(retry)})
		return
	}
	form, ok := parseFormBody(r)
	if !ok {
		writeHTML(w, http.StatusBadRequest, s.renderRegister("", "Invalid form submission."), secHeaders, nil)
		return
	}
	email := store.NormalizeEmail(form.Get("email"))
	code := strings.TrimSpace(form.Get("code"))
	if retry := s.checkRateLimit("registerVerify", "email", email); retry > 0 {
		writeHTML(w, http.StatusTooManyRequests, s.renderRegisterVerify(email, "Too many verification attempts. Please try again shortly."), secHeaders, map[string]string{"Retry-After": strconv.Itoa(retry)})
		return
	}

	claimed, err := s.store.ClaimVerificationAttempt(r.Context(), store.PurposeRegister, email, sess.ID, maxVerificationAttempts)
	if err != nil {
		s.writeAPIError(w, http.StatusServiceUnavailable, "api_error", "SERVICE_UNAVAILABLE", "Service temporarily unavailable", reqID)
		return
	}
	if claimed == nil {
		writeHTML(w, http.StatusBadRequest, s.renderRegisterVerify(email, "Verification code expired or too many attempts. Start again."), secHeaders, nil)
		return
	}
	if !crypto.ConstantTimeEqual(crypto.SHA256Hex(code), claimed.CodeHash) {
		writeHTML(w, http.StatusBadRequest, s.renderRegisterVerify(email, "Invalid verification code."), secHeaders, nil)
		return
	}
	consumed, err := s.store.ConsumeVerificationCode(r.Context(), claimed.ID)
	if err != nil || !consumed || claimed.PasswordHash == "" {
		writeHTML(w, http.StatusBadRequest, s.renderRegisterVerify(email, "Verification code is no longer valid."), secHeaders, nil)
		return
	}
	created, err := s.store.CreatePasswordIfAbsent(r.Context(), email, claimed.PasswordHash)
	if err != nil {
		s.writeAPIError(w, http.StatusServiceUnavailable, "api_error", "SERVICE_UNAVAILABLE", "Service temporarily unavailable", reqID)
		return
	}
	if !created {
		writeHTML(w, http.StatusConflict, s.renderRegister(email, "An account with this email already exists. Try signing in."), secHeaders, nil)
		return
	}
	s.completeAuthorization(w, r, sess, email, reqID)
}

func (s *Server) handleReset(w http.ResponseWriter, r *http.Request, reqID string) {
	if s.cfg.HidePasswordReset {
		s.renderResetUnavailable(w)
		return
	}
	sess, err := s.requireSession(r)
	if err != nil {
		s.writeAPIError(w, http.StatusServiceUnavailable, "api_error", "SERVICE_UNAVAILABLE", "Service temporarily unavailable", reqID)
		return
	}
	if sess == nil {
		s.renderSessionExpired(w)
		return
	}

	switch r.Method {
	case http.MethodGet:
		writeHTML(w, http.StatusOK, s.renderReset("", ""), ui.BuildHTMLSecurityHeaders(), nil)

	case http.MethodPost:
		if ui.IsCrossOriginPost(r, s.cfg.PublicIssuerURL) {
			s.renderCrossOriginForbidden(w)
			return
		}
		ip := s.cfg.TrustedProxies.Resolve(r.RemoteAddr, r.Header.Get("X-Forwarded-For"))
		if retry := s.checkRateLimit("reset", "ip", ip); retry > 0 {
			writeHTML(w, http.StatusTooManyRequests, s.renderReset("", "Too many reset requests. Please try again shortly."), ui.BuildHTMLSecurityHeaders(), map[string]string{"Retry-After": strconv.Itoa(retry)})
			return
		}
		form, ok := parseFormBody(r)
		if !ok {
			writeHTML(w, http.StatusBadRequest, s.renderReset("", "Invalid form submission."), ui.BuildHTMLSecurityHeaders(), nil)
			return
		}
		email := store.NormalizeEmail(form.Get("email"))
		if email == "" || !store.IsValidEmail(email) {
			writeHTML(w, http.StatusBadRequest, s.renderReset(email, "Please enter a valid email address."), ui.BuildHTMLSecurityHeaders(), nil)
			return
		}
		if retry := s.checkRateLimit("reset", "email", email); retry > 0 {
			writeHTML(w, http.StatusTooManyRequests, s.renderReset(email, "Too many reset requests. Please try again shortly."), ui.BuildHTMLSecurityHeaders(), map[string]string{"Retry-After": strconv.Itoa(retry)})
			return
		}
		_, exists, err := s.store.GetPasswordHash(r.Context(), email)
		if err != nil {
			s.writeAPIError(w, http.StatusServiceUnavailable, "api_error", "SERVICE_UNAVAILABLE", "Service temporarily unavailable", reqID)
			return
		}
		if exists {
			code, err := crypto.GenerateSixDigitCode()
			if err != nil {
				s.writeAPIError(w, http.StatusInternalServerError, "api_error", "INTERNAL_ERROR", "An unexpected error occurred", reqID)
				return
			}
			codeID, err := s.store.CreateVerificationCode(r.Context(), store.VerificationCode{
				Purpose:   store.PurposeReset,
				Email:     email,
				SessionID: sess.ID,
				CodeHash:  crypto.SHA256Hex(code),
				ExpiresAt: time.Now().Add(verificationCodeTTL),
			})
			if err != nil {
				s.writeAPIError(w, http.StatusServiceUnavailable, "api_error", "SERVICE_UNAVAILABLE", "Service temporarily unavailable", reqID)
				return
			}
			if err := s.sendCode(r.Context(), email, code); err != nil {
				_, _ = s.store.ConsumeVerificationCode(r.Context(), codeID)
				var deliveryErr *ui.ErrEmailDelivery
				if errors.As(err, &deliveryErr) {
					writeHTML(w, http.StatusServiceUnavailable, s.renderReset(email, deliveryErr.ClientMessage), ui.BuildHTMLSecurityHeaders(), nil)
					return
				}
				s.writeAPIError(w, http.StatusInternalServerError, "api_error", "INTERNAL_ERROR", "An unexpected error occurred", reqID)
				return
			}
		}
		writeHTML(w, http.StatusOK, s.renderResetVerify(email, ""), ui.BuildHTMLSecurityHeaders(), nil)

	default:
		writeHTML(w, http.StatusMethodNotAllowed, "Method Not Allowed", ui.BuildHTMLSecurityHeaders(), map[string]string{"Allow": "GET, POST"})
	}
}

func (s *Server) handleResetVerify(w http.ResponseWriter, r *http.Request, reqID string) {
	if s.cfg.HidePasswordReset {
		s.renderResetUnavailable(w)
		return
	}
	sess, err := s.requireSession(r)
	if err != nil {
		s.writeAPIError(w, http.StatusServiceUnavailable, "api_error", "SERVICE_UNAVAILABLE", "Service temporarily unavailable", reqID)
		return
	}
	if sess == nil {
		s.renderSessionExpired(w)
		return
	}
	if r.Method != http.MethodPost {
		writeHTML(w, http.StatusMethodNotAllowed, "Method Not Allowed", ui.BuildHTMLSecurityHeaders(), map[string]string{"Allow": "POST"})
		return
	}
	if ui.IsCrossOriginPost(r, s.cfg.PublicIssuerURL) {
		s.renderCrossOriginForbidden(w)
		return
	}
	ip := s.cfg.TrustedProxies.Resolve(r.RemoteAddr, r.Header.Get("X-Forwarded-For"))
	if retry := s.checkRateLimit("resetVerify", "ip", ip); retry > 0 {
		writeHTML(w, http.StatusTooManyRequests, s.renderReset("", "Too many verification attempts. Please try again shortly."), ui.BuildHTMLSecurityHeaders(), map[string]string{"Retry-After": strconv.Itoa(retry)})
		return
	}
	form, ok := parseFormBody(r)
	if !ok {
		writeHTML(w, http.StatusBadRequest, s.renderReset("", "Invalid form submission."), ui.BuildHTMLSecurityHeaders(), nil)
		return
	}
	email := store.NormalizeEmail(form.Get("email"))
	code := strings.TrimSpace(form.Get("code"))
	password := form.Get("password")
	confirm := form.Get("confirm")

	if retry := s.checkRateLimit("resetVerify", "email", email); retry > 0 {
		writeHTML(w, http.StatusTooManyRequests, s.renderResetVerify(email, "Too many verification attempts. Please try again shortly."), ui.BuildHTMLSecurityHeaders(), map[string]string{"Retry-After": strconv.Itoa(retry)})
		return
	}
	if len(password) < crypto.MinPasswordLength {
		writeHTML(w, http.StatusBadRequest, s.renderResetVerify(email, "Password must be at least 8 characters."), ui.BuildHTMLSecurityHeaders(), nil)
		return
	}
	if len(password) > crypto.MaxPasswordLength {
		writeHTML(w, http.StatusBadRequest, s.renderResetVerify(email, fmt.Sprintf("Password must be at most %d characters.", crypto.MaxPasswordLength)), ui.BuildHTMLSecurityHeaders(), nil)
		return
	}
	if password != confirm {
		writeHTML(w, http.StatusBadRequest, s.renderResetVerify(email, "Passwords do not match."), ui.BuildHTMLSecurityHeaders(), nil)
		return
	}
	claimed, err := s.store.ClaimVerificationAttempt(r.Context(), store.PurposeReset, email, sess.ID, maxVerificationAttempts)
	if err != nil {
		s.writeAPIError(w, http.StatusServiceUnavailable, "api_error", "SERVICE_UNAVAILABLE", "Service temporarily unavailable", reqID)
		return
	}
	if claimed == nil {
		writeHTML(w, http.StatusBadRequest, s.renderResetVerify(email, "Reset code expired or too many attempts."), ui.BuildHTMLSecurityHeaders(), nil)
		return
	}
	if !crypto.ConstantTimeEqual(crypto.SHA256Hex(code), claimed.CodeHash) {
		writeHTML(w, http.StatusBadRequest, s.renderResetVerify(email, "Invalid reset code."), ui.BuildHTMLSecurityHeaders(), nil)
		return
	}
	consumed, err := s.store.ConsumeVerificationCode(r.Context(), claimed.ID)
	if err != nil || !consumed {
		writeHTML(w, http.StatusBadRequest, s.renderResetVerify(email, "Reset code is no longer valid."), ui.BuildHTMLSecurityHeaders(), nil)
		return
	}
	pwHash, err := crypto.HashPassword(password)
	if err != nil {
		s.writeAPIError(w, http.StatusInternalServerError, "api_error", "INTERNAL_ERROR", "An unexpected error occurred", reqID)
		return
	}
	updated, err := s.store.UpdatePassword(r.Context(), email, pwHash)
	if err != nil || !updated {
		writeHTML(w, http.StatusBadRequest, s.renderResetVerify(email, "Reset code is no longer valid."), ui.BuildHTMLSecurityHeaders(), nil)
		return
	}
	_ = s.store.RevokeRefreshTokensByEmail(r.Context(), email)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Location", "/login?reset=1")
	w.WriteHeader(http.StatusFound)
}

func (s *Server) handleInvite(w http.ResponseWriter, r *http.Request, token, reqID string) {
	secHeaders := ui.BuildHTMLSecurityHeaders()
	renderInvalid := func() {
		writeHTML(w, http.StatusGone, ui.RenderAuthPage(ui.PageOptions{
			Title:       "Invalid Invite",
			DisplayName: s.cfg.DisplayName,
			Theme:       s.cfg.Theme,
			Body: `<h1>Invite link unavailable</h1>
				   <p>This invite link is invalid, has already been used, or has expired. Ask an administrator for a new one.</p>`,
		}), secHeaders, nil)
	}

	switch r.Method {
	case http.MethodGet:
		inv, err := s.store.FindValidInvite(r.Context(), token)
		if err != nil {
			s.writeAPIError(w, http.StatusServiceUnavailable, "api_error", "SERVICE_UNAVAILABLE", "Service temporarily unavailable", reqID)
			return
		}
		if inv == nil {
			renderInvalid()
			return
		}
		writeHTML(w, http.StatusOK, s.renderInviteForm(inv.Email, inv.Email, ""), secHeaders, nil)

	case http.MethodPost:
		if ui.IsCrossOriginPost(r, s.cfg.PublicIssuerURL) {
			s.renderCrossOriginForbidden(w)
			return
		}
		inv, err := s.store.FindValidInvite(r.Context(), token)
		if err != nil {
			s.writeAPIError(w, http.StatusServiceUnavailable, "api_error", "SERVICE_UNAVAILABLE", "Service temporarily unavailable", reqID)
			return
		}
		if inv == nil {
			renderInvalid()
			return
		}
		form, ok := parseFormBody(r)
		if !ok {
			writeHTML(w, http.StatusBadRequest, s.renderInviteForm(inv.Email, inv.Email, "Invalid form submission."), secHeaders, nil)
			return
		}
		submittedEmail := store.NormalizeEmail(form.Get("email"))
		email := submittedEmail
		if inv.Email != "" {
			email = store.NormalizeEmail(inv.Email)
		}
		password := form.Get("password")
		confirm := form.Get("confirm")

		if email == "" || !store.IsValidEmail(email) {
			writeHTML(w, http.StatusBadRequest, s.renderInviteForm(inv.Email, submittedEmail, "Please enter a valid email address."), secHeaders, nil)
			return
		}
		if len(password) < crypto.MinPasswordLength {
			writeHTML(w, http.StatusBadRequest, s.renderInviteForm(inv.Email, email, "Password must be at least 8 characters."), secHeaders, nil)
			return
		}
		if len(password) > crypto.MaxPasswordLength {
			writeHTML(w, http.StatusBadRequest, s.renderInviteForm(inv.Email, email, fmt.Sprintf("Password must be at most %d characters.", crypto.MaxPasswordLength)), secHeaders, nil)
			return
		}
		if password != confirm {
			writeHTML(w, http.StatusBadRequest, s.renderInviteForm(inv.Email, email, "Passwords do not match."), secHeaders, nil)
			return
		}
		if _, exists, err := s.store.GetPasswordHash(r.Context(), email); err != nil {
			s.writeAPIError(w, http.StatusServiceUnavailable, "api_error", "SERVICE_UNAVAILABLE", "Service temporarily unavailable", reqID)
			return
		} else if exists {
			writeHTML(w, http.StatusConflict, s.renderInviteForm(inv.Email, email, "An account with this email already exists. Try signing in."), secHeaders, nil)
			return
		}

		pwHash, err := crypto.HashPassword(password)
		if err != nil {
			s.writeAPIError(w, http.StatusInternalServerError, "api_error", "INTERNAL_ERROR", "An unexpected error occurred", reqID)
			return
		}
		status, _, err := s.store.RedeemInvite(r.Context(), token, email, pwHash)
		if err != nil {
			s.writeAPIError(w, http.StatusServiceUnavailable, "api_error", "SERVICE_UNAVAILABLE", "Service temporarily unavailable", reqID)
			return
		}
		switch status {
		case store.RedeemInvalid:
			renderInvalid()
			return
		case store.RedeemConflict:
			writeHTML(w, http.StatusConflict, s.renderInviteForm(inv.Email, email, "An account with this email already exists. Try signing in."), secHeaders, nil)
			return
		}
		if _, err := s.store.GetOrCreateUser(r.Context(), "password", email); err != nil {
			s.writeAPIError(w, http.StatusServiceUnavailable, "api_error", "SERVICE_UNAVAILABLE", "Service temporarily unavailable", reqID)
			return
		}
		continueLink := ""
		if len(s.cfg.AllowedOrigins) > 0 {
			continueLink = fmt.Sprintf(`<a class="btn" href="%s">Continue to %s</a>`, ui.EscapeHTML(s.cfg.AllowedOrigins[0]), ui.EscapeHTML(s.cfg.DisplayName))
		}
		writeHTML(w, http.StatusOK, ui.RenderAuthPage(ui.PageOptions{
			Title:       "Account Created",
			DisplayName: s.cfg.DisplayName,
			Theme:       s.cfg.Theme,
			Body: fmt.Sprintf(`<h1>Account ready</h1>
				<div class="ok">Your account for <strong>%s</strong> is active. You can now sign in with your password.</div>
				%s`, ui.EscapeHTML(email), continueLink),
		}), secHeaders, nil)

	default:
		writeHTML(w, http.StatusMethodNotAllowed, "Method Not Allowed", secHeaders, map[string]string{"Allow": "GET, POST"})
	}
}

func (s *Server) handleDevToken(w http.ResponseWriter, r *http.Request, reqID string) {
	if r.Method != http.MethodPost {
		s.writeAPIError(w, http.StatusMethodNotAllowed, "invalid_request_error", "METHOD_NOT_ALLOWED", "POST only", reqID)
		return
	}
	var body struct {
		Email    string `json:"email"`
		ClientID string `json:"client_id"`
		Audience string `json:"audience"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		s.writeAPIError(w, http.StatusBadRequest, "invalid_request_error", "INVALID_REQUEST", "Invalid JSON body", reqID)
		return
	}
	email := store.NormalizeEmail(body.Email)
	if email == "" || !strings.Contains(email, "@") {
		s.writeAPIError(w, http.StatusUnprocessableEntity, "invalid_request_error", "VALIDATION_ERROR", "email is required", reqID)
		return
	}
	clientID := strings.TrimSpace(body.ClientID)
	if clientID == "" {
		clientID = s.cfg.Clients.FirstID()
		if clientID == "" {
			clientID = "plat5"
		}
	}
	audience := strings.TrimSpace(body.Audience)
	if audience == "" {
		audience = clientID
	}
	client, ok := s.cfg.Clients.Get(clientID)
	if !ok {
		s.writeAPIError(w, http.StatusUnprocessableEntity, "invalid_request_error", "VALIDATION_ERROR", fmt.Sprintf("client_id not allowed: %s", clientID), reqID)
		return
	}
	if len(client.Audiences) == 0 {
		if audience != client.ID {
			s.writeAPIError(w, http.StatusUnprocessableEntity, "invalid_request_error", "VALIDATION_ERROR", fmt.Sprintf("audience not allowed: %s (must match client_id %s when client audiences is empty)", audience, client.ID), reqID)
			return
		}
	} else if !s.cfg.Clients.IsAudienceAllowed(client.ID, audience) {
		s.writeAPIError(w, http.StatusUnprocessableEntity, "invalid_request_error", "VALIDATION_ERROR", fmt.Sprintf("audience not allowed: %s (allowed: %s)", audience, strings.Join(client.Audiences, ", ")), reqID)
		return
	}

	userID, err := s.store.GetOrCreateUser(r.Context(), "password", email)
	if err != nil {
		s.writeAPIError(w, http.StatusServiceUnavailable, "api_error", "SERVICE_UNAVAILABLE", "Service temporarily unavailable", reqID)
		return
	}
	activeKey, err := s.keys.ActiveKey(r.Context())
	if err != nil {
		s.writeAPIError(w, http.StatusServiceUnavailable, "api_error", "SERVICE_UNAVAILABLE", "Service temporarily unavailable", reqID)
		return
	}
	emailClaim := ""
	if s.cfg.TokenEmail {
		emailClaim = email
	}
	accessToken, err := keys.SignAccessToken(keys.AccessTokenInput{
		Key:        activeKey,
		Issuer:     s.resolveIssuerURL(r),
		Subject:    userID,
		Audience:   audience,
		Email:      emailClaim,
		TTLSeconds: keys.AccessTokenTTLSecs,
	})
	if err != nil {
		s.writeAPIError(w, http.StatusInternalServerError, "api_error", "INTERNAL_ERROR", "An unexpected error occurred", reqID)
		return
	}
	writeJSONNoStore(w, http.StatusOK, map[string]any{
		"access_token": accessToken,
		"token_type":   "Bearer",
		"expires_in":   keys.AccessTokenTTLSecs,
		"user_id":      userID,
	})
}

func (s *Server) completeAuthorization(w http.ResponseWriter, r *http.Request, sess *store.AuthSession, email, reqID string) {
	consumed, err := s.store.ConsumeSession(r.Context(), sess.ID)
	if err != nil {
		s.writeAPIError(w, http.StatusServiceUnavailable, "api_error", "SERVICE_UNAVAILABLE", "Service temporarily unavailable", reqID)
		return
	}
	if !consumed {
		s.renderSessionExpired(w)
		return
	}
	userID, err := s.store.GetOrCreateUser(r.Context(), "password", email)
	if err != nil {
		s.writeAPIError(w, http.StatusServiceUnavailable, "api_error", "SERVICE_UNAVAILABLE", "Service temporarily unavailable", reqID)
		return
	}
	rawCode, err := crypto.RandomToken(32)
	if err != nil {
		s.writeAPIError(w, http.StatusInternalServerError, "api_error", "INTERNAL_ERROR", "An unexpected error occurred", reqID)
		return
	}
	if err := s.store.CreateAuthCode(r.Context(), store.AuthCode{
		CodeHash:            crypto.SHA256Hex(rawCode),
		UserID:              userID,
		Email:               email,
		ClientID:            sess.ClientID,
		RedirectURI:         sess.RedirectURI,
		Audience:            sess.Audience,
		Scope:               sess.Scope,
		Nonce:               sess.Nonce,
		CodeChallenge:       sess.CodeChallenge,
		CodeChallengeMethod: sess.CodeChallengeMethod,
		ExpiresAt:           time.Now().Add(authCodeTTL),
	}); err != nil {
		s.writeAPIError(w, http.StatusServiceUnavailable, "api_error", "SERVICE_UNAVAILABLE", "Service temporarily unavailable", reqID)
		return
	}

	s.logger.Info("authentication successful", "provider", "password", "user_id", userID, "request_id", reqID)

	target, err := url.Parse(sess.RedirectURI)
	if err != nil {
		s.writeAPIError(w, http.StatusInternalServerError, "api_error", "INTERNAL_ERROR", "Invalid redirect URI", reqID)
		return
	}
	q := target.Query()
	q.Set("code", rawCode)
	if sess.State != "" {
		q.Set("state", sess.State)
	}
	target.RawQuery = q.Encode()

	http.SetCookie(w, clearSessionCookie(s.isSecure(r)))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Location", target.String())
	w.WriteHeader(http.StatusFound)
}

func (s *Server) requireSession(r *http.Request) (*store.AuthSession, error) {
	cookie, err := r.Cookie(sessionCookieName(s.isSecure(r)))
	if err != nil || cookie.Value == "" {
		return nil, nil
	}
	return s.store.GetSession(r.Context(), cookie.Value)
}

func (s *Server) checkRateLimit(scope, dim, id string) int {
	if s.disableLimits || id == "" {
		return 0
	}
	cfg, ok := rateLimits[scope]
	if !ok {
		return 0
	}
	var lim ui.RateLimiter
	var spec rateLimitSpec
	if dim == "ip" {
		lim = s.ipLimiter
		spec = cfg.ip
	} else {
		lim = s.emailLimiter
		spec = cfg.email
	}
	if lim == nil {
		return 0
	}
	res := lim.Consume(scope+":"+dim+":"+id, spec.limit, spec.window)
	if res.Allowed {
		return 0
	}
	return res.RetryAfterSeconds
}

func (s *Server) renderSessionExpired(w http.ResponseWriter) {
	writeHTML(w, http.StatusBadRequest, ui.RenderAuthPage(ui.PageOptions{
		Title:       "Session expired",
		DisplayName: s.cfg.DisplayName,
		Theme:       s.cfg.Theme,
		Body: `<h1>Sign-in session expired</h1>
			   <p>Your sign-in link or session is missing or has expired. Return to the application and start signing in again.</p>`,
	}), ui.BuildHTMLSecurityHeaders(), nil)
}

func (s *Server) renderCrossOriginForbidden(w http.ResponseWriter) {
	writeHTML(w, http.StatusForbidden, ui.RenderAuthPage(ui.PageOptions{
		Title:       "Forbidden",
		DisplayName: s.cfg.DisplayName,
		Theme:       s.cfg.Theme,
		Body: `<h1>Request rejected</h1>
			   <p>Cross-origin form submissions are not allowed.</p>`,
	}), ui.BuildHTMLSecurityHeaders(), nil)
}

func (s *Server) renderSignupDisabled(w http.ResponseWriter) {
	writeHTML(w, http.StatusForbidden, ui.RenderAuthPage(ui.PageOptions{
		Title:       "Registration Disabled",
		DisplayName: s.cfg.DisplayName,
		Theme:       s.cfg.Theme,
		Body: fmt.Sprintf(`<h1>Registration is invite-only</h1>
			<p>Self-service sign-up is disabled for %s. Contact your administrator for an invite link, or sign in with an existing account.</p>`,
			ui.EscapeHTML(s.cfg.DisplayName)),
	}), ui.BuildHTMLSecurityHeaders(), nil)
}

func (s *Server) renderResetUnavailable(w http.ResponseWriter) {
	writeHTML(w, http.StatusForbidden, ui.RenderAuthPage(ui.PageOptions{
		Title:       "Password Reset Unavailable",
		DisplayName: s.cfg.DisplayName,
		Theme:       s.cfg.Theme,
		Body: fmt.Sprintf(`<h1>Password reset unavailable</h1>
			<p>Email delivery is not configured for %s. Contact an administrator to reset your password.</p>`,
			ui.EscapeHTML(s.cfg.DisplayName)),
	}), ui.BuildHTMLSecurityHeaders(), nil)
}

func (s *Server) renderLogin(email, errMsg, notice string) string {
	errHTML := ""
	if errMsg != "" {
		errHTML = fmt.Sprintf(`<div class="err">%s</div>`, ui.EscapeHTML(errMsg))
	}
	okHTML := ""
	if notice != "" {
		okHTML = fmt.Sprintf(`<div class="ok">%s</div>`, ui.EscapeHTML(notice))
	}
	var links []string
	if !s.cfg.DisableSignup {
		links = append(links, `<a href="/register">Create account</a>`)
	}
	if !s.cfg.HidePasswordReset {
		links = append(links, `<a href="/reset">Forgot password?</a>`)
	}
	linksHTML := ""
	if len(links) > 0 {
		linksHTML = `<div class="links">` + strings.Join(links, "") + `</div>`
	}
	return ui.RenderAuthPage(ui.PageOptions{
		Title:       "Sign in",
		DisplayName: s.cfg.DisplayName,
		Theme:       s.cfg.Theme,
		Body: fmt.Sprintf(`
			<h1>Sign in to %s</h1>
			<p>Enter your email and password to continue.</p>
			%s%s
			<form method="POST" action="/login">
				<label>Email<input type="email" name="email" required autocomplete="email" value="%s" /></label>
				<label>Password<input type="password" name="password" required maxlength="%d" autocomplete="current-password" /></label>
				<button type="submit">Sign in</button>
			</form>
			%s`,
			ui.EscapeHTML(s.cfg.DisplayName), okHTML, errHTML, ui.EscapeHTML(email), crypto.MaxPasswordLength, linksHTML),
	})
}

func (s *Server) renderRegister(email, errMsg string) string {
	errHTML := ""
	if errMsg != "" {
		errHTML = fmt.Sprintf(`<div class="err">%s</div>`, ui.EscapeHTML(errMsg))
	}
	return ui.RenderAuthPage(ui.PageOptions{
		Title:       "Create account",
		DisplayName: s.cfg.DisplayName,
		Theme:       s.cfg.Theme,
		Body: fmt.Sprintf(`
			<h1>Create your %s account</h1>
			<p>We&apos;ll send a 6-digit verification code to confirm your email.</p>
			%s
			<form method="POST" action="/register">
				<label>Email<input type="email" name="email" required autocomplete="email" value="%s" /></label>
				<label>Password (min 8 characters)<input type="password" name="password" required minlength="%d" maxlength="%d" autocomplete="new-password" /></label>
				<label>Confirm password<input type="password" name="confirm" required minlength="%d" maxlength="%d" autocomplete="new-password" /></label>
				<button type="submit">Continue</button>
			</form>
			<div class="links"><a href="/login">Already have an account? Sign in</a></div>`,
			ui.EscapeHTML(s.cfg.DisplayName), errHTML, ui.EscapeHTML(email),
			crypto.MinPasswordLength, crypto.MaxPasswordLength, crypto.MinPasswordLength, crypto.MaxPasswordLength),
	})
}

func (s *Server) renderRegisterVerify(email, errMsg string) string {
	errHTML := ""
	if errMsg != "" {
		errHTML = fmt.Sprintf(`<div class="err">%s</div>`, ui.EscapeHTML(errMsg))
	}
	return ui.RenderAuthPage(ui.PageOptions{
		Title:       "Verify email",
		DisplayName: s.cfg.DisplayName,
		Theme:       s.cfg.Theme,
		Body: fmt.Sprintf(`
			<h1>Check your email</h1>
			<p>Enter the 6-digit verification code sent to <strong>%s</strong>.</p>
			%s
			<form method="POST" action="/register/verify">
				<input type="hidden" name="email" value="%s" />
				<label>Verification code<input type="text" name="code" required inputmode="numeric" pattern="[0-9]{6}" autocomplete="one-time-code" autofocus /></label>
				<button type="submit">Verify and continue</button>
			</form>
			<div class="links"><a href="/register">Use a different email</a></div>`,
			ui.EscapeHTML(email), errHTML, ui.EscapeHTML(email)),
	})
}

func (s *Server) renderReset(email, errMsg string) string {
	errHTML := ""
	if errMsg != "" {
		errHTML = fmt.Sprintf(`<div class="err">%s</div>`, ui.EscapeHTML(errMsg))
	}
	return ui.RenderAuthPage(ui.PageOptions{
		Title:       "Reset password",
		DisplayName: s.cfg.DisplayName,
		Theme:       s.cfg.Theme,
		Body: fmt.Sprintf(`
			<h1>Reset your password</h1>
			<p>Enter your email address and we&apos;ll send a 6-digit reset code.</p>
			%s
			<form method="POST" action="/reset">
				<label>Email<input type="email" name="email" required autocomplete="email" value="%s" /></label>
				<button type="submit">Send reset code</button>
			</form>
			<div class="links"><a href="/login">Back to sign in</a></div>`,
			errHTML, ui.EscapeHTML(email)),
	})
}

func (s *Server) renderResetVerify(email, errMsg string) string {
	errHTML := ""
	if errMsg != "" {
		errHTML = fmt.Sprintf(`<div class="err">%s</div>`, ui.EscapeHTML(errMsg))
	}
	return ui.RenderAuthPage(ui.PageOptions{
		Title:       "Choose a new password",
		DisplayName: s.cfg.DisplayName,
		Theme:       s.cfg.Theme,
		Body: fmt.Sprintf(`
			<h1>Choose a new password</h1>
			<p>If an account exists for <strong>%s</strong>, we sent a 6-digit code.</p>
			%s
			<form method="POST" action="/reset/verify">
				<input type="hidden" name="email" value="%s" />
				<label>Reset code<input type="text" name="code" required inputmode="numeric" pattern="[0-9]{6}" autocomplete="one-time-code" autofocus /></label>
				<label>New password (min 8 characters)<input type="password" name="password" required minlength="%d" maxlength="%d" autocomplete="new-password" /></label>
				<label>Confirm new password<input type="password" name="confirm" required minlength="%d" maxlength="%d" autocomplete="new-password" /></label>
				<button type="submit">Update password</button>
			</form>
			<div class="links"><a href="/login">Back to sign in</a></div>`,
			ui.EscapeHTML(email), errHTML, ui.EscapeHTML(email),
			crypto.MinPasswordLength, crypto.MaxPasswordLength, crypto.MinPasswordLength, crypto.MaxPasswordLength),
	})
}

func (s *Server) renderInviteForm(lockedEmail, emailVal, errMsg string) string {
	errHTML := ""
	if errMsg != "" {
		errHTML = fmt.Sprintf(`<div class="err">%s</div>`, ui.EscapeHTML(errMsg))
	}
	readonlyAttr := ""
	if lockedEmail != "" {
		readonlyAttr = "readonly"
	}
	return ui.RenderAuthPage(ui.PageOptions{
		Title:       "Accept Invite",
		DisplayName: s.cfg.DisplayName,
		Theme:       s.cfg.Theme,
		Body: fmt.Sprintf(`
			<h1>You&apos;re invited to %s</h1>
			<p>Choose a password to activate your account. This invite link can only be used once.</p>
			%s
			<form method="POST">
				<label>Email<input type="email" name="email" required autocomplete="email" value="%s" %s /></label>
				<label>Password (min 8 characters)<input type="password" name="password" required minlength="%d" maxlength="%d" autocomplete="new-password" /></label>
				<label>Confirm password<input type="password" name="confirm" required minlength="%d" maxlength="%d" autocomplete="new-password" /></label>
				<button type="submit">Create account</button>
			</form>`,
			ui.EscapeHTML(s.cfg.DisplayName), errHTML, ui.EscapeHTML(emailVal), readonlyAttr,
			crypto.MinPasswordLength, crypto.MaxPasswordLength, crypto.MinPasswordLength, crypto.MaxPasswordLength),
	})
}

func sessionCookieName(isHTTPS bool) string {
	if isHTTPS {
		return sessionCookieHTTPS
	}
	return sessionCookieHTTP
}

func buildSessionCookie(id string, isHTTPS bool) *http.Cookie {
	return &http.Cookie{
		Name:     sessionCookieName(isHTTPS),
		Value:    id,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(sessionTTL.Seconds()),
		Secure:   isHTTPS,
	}
}

func clearSessionCookie(isHTTPS bool) *http.Cookie {
	return &http.Cookie{
		Name:     sessionCookieName(isHTTPS),
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
		Secure:   isHTTPS,
	}
}

func sessionFormActionHeaders(sess *store.AuthSession) map[string]string {
	u, err := url.Parse(sess.RedirectURI)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ui.BuildHTMLSecurityHeaders()
	}
	return ui.BuildHTMLSecurityHeaders(u.Scheme + "://" + u.Host)
}

func normalizeScope(raw string) string {
	fields := strings.Fields(raw)
	if len(fields) == 0 {
		return ""
	}
	seen := make(map[string]bool, len(fields))
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		if !seen[f] {
			seen[f] = true
			out = append(out, f)
		}
	}
	return strings.Join(out, " ")
}

func hasScope(scopeStr, target string) bool {
	for _, f := range strings.Fields(scopeStr) {
		if f == target {
			return true
		}
	}
	return false
}

func parseTokenParams(r *http.Request) (url.Values, bool) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, false
	}
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	if strings.Contains(ct, "application/json") {
		var obj map[string]any
		if err := json.Unmarshal(body, &obj); err != nil || obj == nil {
			return nil, false
		}
		vals := make(url.Values, len(obj))
		for k, v := range obj {
			if str, ok := v.(string); ok {
				vals.Set(k, str)
			}
		}
		return vals, true
	}
	vals, err := url.ParseQuery(string(body))
	if err != nil {
		return nil, false
	}
	return vals, true
}

func parseFormBody(r *http.Request) (url.Values, bool) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, false
	}
	vals, err := url.ParseQuery(string(body))
	if err != nil {
		return nil, false
	}
	return vals, true
}

func writeHTML(w http.ResponseWriter, status int, htmlBody string, secHeaders, extra map[string]string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	for k, v := range secHeaders {
		w.Header().Set(k, v)
	}
	for k, v := range extra {
		w.Header().Set(k, v)
	}
	w.WriteHeader(status)
	_, _ = io.WriteString(w, htmlBody)
}

func writeJSONNoStore(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) writeOAuthError(w http.ResponseWriter, status int, errCode, desc string) {
	writeJSONNoStore(w, status, map[string]string{
		"error":             errCode,
		"error_description": desc,
	})
}

func (s *Server) writeAPIError(w http.ResponseWriter, status int, errType, code, msg, reqID string) {
	writeJSONNoStore(w, status, map[string]any{
		"error": map[string]any{
			"type":       errType,
			"code":       code,
			"message":    msg,
			"request_id": reqID,
			"details":    nil,
		},
	})
}
