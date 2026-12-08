package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/oklog/ulid/v2"

	"github.com/plat5dev/auth/crypto"
	"github.com/plat5dev/auth/keys"
	"github.com/plat5dev/auth/store"
)

func (s *Server) handleJWKS(w http.ResponseWriter, r *http.Request, reqID string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		s.writeOAuthError(w, http.StatusMethodNotAllowed, "invalid_request", "GET required")
		return
	}
	jwks, err := s.keys.PublicJWKS(r.Context())
	if err != nil {
		s.logger.ErrorContext(r.Context(), "load JWKS failed", "request_id", reqID, "err", err)
		s.writeAPIError(w, http.StatusServiceUnavailable, "api_error", "SERVICE_UNAVAILABLE", "Service temporarily unavailable", reqID, nil)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Security-Policy", jsonCSP)
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_ = json.NewEncoder(w).Encode(jwks)
	}
}

func (s *Server) discoveryCacheControl() string {
	// A4-2: In dev mode when PUBLIC_ISSUER_URL is unset, issuer depends on Host header,
	// so forbid shared caching.
	if s.cfg.PublicIssuerURL == nil {
		return "no-store"
	}
	return "public, max-age=300"
}

func (s *Server) handleOIDCDiscovery(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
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
		"scopes_supported":                      []string{"openid", "email", "offline_access"},
		"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
		"code_challenge_methods_supported":      []string{"S256"},
		"token_endpoint_auth_methods_supported": []string{"none"},
		"claims_supported":                      []string{"sub", "iss", "aud", "exp", "iat", "nonce", "email", "email_verified"},
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Security-Policy", jsonCSP)
	w.Header().Set("Cache-Control", s.discoveryCacheControl())
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_ = json.NewEncoder(w).Encode(doc)
	}
}

func (s *Server) handleOAuthDiscovery(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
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
		"scopes_supported":                      []string{"openid", "email", "offline_access"},
		"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
		"code_challenge_methods_supported":      []string{"S256"},
		"token_endpoint_auth_methods_supported": []string{"none"},
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Security-Policy", jsonCSP)
	w.Header().Set("Cache-Control", s.discoveryCacheControl())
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
		s.metrics.RecordDecision("deny")
		s.metrics.RecordFailure("bearer", "missing_token")
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token", error_description="Missing bearer token"`)
		s.writeOAuthError(w, http.StatusUnauthorized, "invalid_token", "Missing bearer token")
		return
	}
	rawToken := strings.TrimSpace(authz[7:])
	issuer := s.resolveIssuerURL(r)
	claims, err := s.keys.VerifyAccessToken(r.Context(), rawToken, issuer)
	if err != nil || claims.JTI == "" {
		s.metrics.RecordDecision("deny")
		s.metrics.RecordFailure("bearer", "invalid_token")
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token", error_description="Invalid or expired access token"`)
		s.writeOAuthError(w, http.StatusUnauthorized, "invalid_token", "Invalid or expired access token")
		return
	}
	s.metrics.RecordDecision("allow")
	resp := map[string]any{
		"sub": claims.Subject,
	}
	if s.cfg.TokenEmail && claims.Email != "" {
		resp["email"] = claims.Email
		resp["email_verified"] = claims.EmailVerified
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Security-Policy", jsonCSP)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_ = json.NewEncoder(w).Encode(resp)
	}
}

func (s *Server) handleAuthorize(w http.ResponseWriter, r *http.Request, reqID string) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		s.writeOAuthError(w, http.StatusMethodNotAllowed, "invalid_request", "Method not allowed")
		return
	}
	q := r.URL.Query()
	clientID := strings.TrimSpace(q.Get("client_id"))
	redirectURI := strings.TrimSpace(q.Get("redirect_uri"))
	responseType := strings.TrimSpace(q.Get("response_type"))
	audience := strings.TrimSpace(q.Get("audience"))
	state := q.Get("state")
	rawScope := q.Get("scope")
	nonce := strings.TrimSpace(q.Get("nonce"))
	codeChallenge := strings.TrimSpace(q.Get("code_challenge"))
	codeChallengeMethod := strings.TrimSpace(q.Get("code_challenge_method"))
	prompt := strings.TrimSpace(q.Get("prompt"))

	decision := s.cfg.Clients.CheckAuthorize(clientID, redirectURI, audience)
	// RFC 6749 §4.1.2.1: MUST NOT redirect if client_id or redirect_uri is invalid/unregistered.
	if !decision.ClientAllowed || !decision.RedirectAllowed {
		s.metrics.RecordDecision("deny")
		s.metrics.RecordFailure("oauth", "invalid_client_or_redirect")
		s.logger.WarnContext(r.Context(), "authorization request denied",
			"request_id", reqID,
			"client_id", clientID,
			"redirect_uri", redirectURI,
			"audience", audience,
			"client_allowed", decision.ClientAllowed,
			"redirect_allowed", decision.RedirectAllowed,
			"audience_allowed", decision.AudienceAllowed,
		)
		s.writeOAuthError(w, http.StatusBadRequest, "invalid_request", "Client or redirect_uri is not allowed")
		return
	}
	if len(state) > maxStateLength {
		s.metrics.RecordDecision("deny")
		s.metrics.RecordFailure("oauth", "invalid_state")
		s.writeOAuthError(w, http.StatusBadRequest, "invalid_request", "state is too long")
		return
	}

	// Post-client/redirect validation errors redirect to redirect_uri per RFC 6749 §4.1.2.1 (A4-1).
	if !decision.AudienceAllowed {
		s.metrics.RecordDecision("deny")
		s.metrics.RecordFailure("oauth", "invalid_audience")
		s.logger.WarnContext(r.Context(), "authorization request denied: audience not allowed",
			"request_id", reqID,
			"client_id", clientID,
			"audience", audience,
		)
		redirectOAuthError(w, redirectURI, state, "invalid_request", "Audience is not allowed for this client")
		return
	}
	if responseType != "code" {
		s.metrics.RecordDecision("deny")
		s.metrics.RecordFailure("oauth", "unsupported_response_type")
		redirectOAuthError(w, redirectURI, state, "unsupported_response_type", `Only response_type="code" is supported`)
		return
	}
	if codeChallenge == "" {
		s.metrics.RecordDecision("deny")
		s.metrics.RecordFailure("oauth", "missing_pkce")
		redirectOAuthError(w, redirectURI, state, "invalid_request", "code_challenge is required")
		return
	}
	if codeChallengeMethod != "S256" {
		s.metrics.RecordDecision("deny")
		s.metrics.RecordFailure("oauth", "invalid_pkce_method")
		redirectOAuthError(w, redirectURI, state, "invalid_request", `code_challenge_method must be "S256"`)
		return
	}
	if !crypto.IsValidPKCEChallenge(codeChallenge) {
		s.metrics.RecordDecision("deny")
		s.metrics.RecordFailure("oauth", "invalid_pkce_challenge")
		redirectOAuthError(w, redirectURI, state, "invalid_request", "code_challenge must be a 43-character base64url SHA-256 digest")
		return
	}
	if len(nonce) > maxNonceLength {
		s.metrics.RecordDecision("deny")
		s.metrics.RecordFailure("oauth", "invalid_nonce")
		redirectOAuthError(w, redirectURI, state, "invalid_request", "nonce is too long")
		return
	}
	if len(rawScope) > maxScopeLength {
		s.metrics.RecordDecision("deny")
		s.metrics.RecordFailure("oauth", "invalid_scope")
		redirectOAuthError(w, redirectURI, state, "invalid_scope", "scope is too long")
		return
	}
	scope, ok := validateAuthorizeScope(rawScope)
	if !ok {
		s.metrics.RecordDecision("deny")
		s.metrics.RecordFailure("oauth", "invalid_scope")
		redirectOAuthError(w, redirectURI, state, "invalid_scope", "Supported scopes are openid, email, and offline_access")
		return
	}

	sessionID, err := crypto.RandomToken(32)
	if err != nil {
		s.writeOAuthError(w, http.StatusInternalServerError, "server_error", "An unexpected error occurred")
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
		s.logger.ErrorContext(r.Context(), "create auth session failed", "request_id", reqID, "err", err)
		s.writeOAuthError(w, http.StatusServiceUnavailable, "server_error", "Service temporarily unavailable")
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
		w.Header().Set("Allow", "POST")
		s.writeOAuthError(w, http.StatusMethodNotAllowed, "invalid_request", "POST required")
		return
	}
	params, ok := parseTokenParams(r)
	if !ok {
		s.metrics.RecordDecision("deny")
		s.metrics.RecordFailure("oauth", "malformed_body")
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
			s.metrics.RecordDecision("deny")
			s.metrics.RecordFailure("oauth", "missing_params")
			s.writeOAuthError(w, http.StatusBadRequest, "invalid_request", "code, redirect_uri, and client_id are required")
			return
		}
		// Load the active signing key BEFORE consuming the single-use auth code so a
		// key-store error returns 503 cleanly without burning the authorization code.
		activeKey, err := s.keys.ActiveKey(r.Context())
		if err != nil {
			s.logger.ErrorContext(r.Context(), "load active key failed", "request_id", reqID, "err", err)
			s.writeOAuthError(w, http.StatusServiceUnavailable, "server_error", "Service temporarily unavailable")
			return
		}
		rec, err := s.store.ConsumeAuthCode(r.Context(), crypto.SHA256Hex(code))
		if err != nil {
			s.logger.ErrorContext(r.Context(), "consume auth code failed", "request_id", reqID, "err", err)
			s.writeOAuthError(w, http.StatusServiceUnavailable, "server_error", "Service temporarily unavailable")
			return
		}
		if rec == nil {
			s.metrics.RecordDecision("deny")
			s.metrics.RecordFailure("oauth", "invalid_grant")
			s.writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "Authorization code is invalid or expired")
			return
		}
		if rec.ClientID != clientID || rec.RedirectURI != redirectURI {
			s.metrics.RecordDecision("deny")
			s.metrics.RecordFailure("oauth", "client_mismatch")
			s.writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "Client or redirect_uri mismatch")
			return
		}
		if !s.cfg.Clients.CheckAuthorize(rec.ClientID, rec.RedirectURI, rec.Audience).Allowed {
			s.metrics.RecordDecision("deny")
			s.metrics.RecordFailure("oauth", "client_not_allowed")
			s.writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "Client, redirect_uri, or audience is no longer allowed")
			return
		}
		if codeVerifier == "" || !crypto.VerifyPKCES256(codeVerifier, rec.CodeChallenge) {
			s.metrics.RecordDecision("deny")
			s.metrics.RecordFailure("oauth", "pkce_failed")
			s.writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "PKCE verification failed")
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
			Key:           activeKey,
			Issuer:        issuer,
			Subject:       rec.UserID,
			Audience:      aud,
			ClientID:      rec.ClientID,
			Email:         emailClaim,
			EmailVerified: rec.EmailVerified,
		})
		if err != nil {
			s.writeOAuthError(w, http.StatusInternalServerError, "server_error", "An unexpected error occurred")
			return
		}

		var idToken string
		if hasScope(rec.Scope, "openid") {
			idToken, err = keys.SignIDToken(keys.IDTokenInput{
				Key:           activeKey,
				Issuer:        issuer,
				Subject:       rec.UserID,
				ClientID:      rec.ClientID,
				Nonce:         rec.Nonce,
				Email:         emailClaim,
				EmailVerified: rec.EmailVerified,
			})
			if err != nil {
				s.writeOAuthError(w, http.StatusInternalServerError, "server_error", "An unexpected error occurred")
				return
			}
		}

		refreshRaw, err := crypto.RandomToken(32)
		if err != nil {
			s.writeOAuthError(w, http.StatusInternalServerError, "server_error", "An unexpected error occurred")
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
			s.logger.ErrorContext(r.Context(), "create refresh token failed", "request_id", reqID, "err", err)
			s.writeOAuthError(w, http.StatusServiceUnavailable, "server_error", "Service temporarily unavailable")
			return
		}

		s.metrics.RecordDecision("allow")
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
			s.metrics.RecordDecision("deny")
			s.metrics.RecordFailure("refresh_token", "missing_token")
			s.writeOAuthError(w, http.StatusBadRequest, "invalid_request", "refresh_token is required")
			return
		}
		// Load the active signing key BEFORE rotating the refresh token so a key-load
		// error returns 503 without consuming the old token (which would trigger
		// replay-detection family revocation on client retry).
		activeKey, err := s.keys.ActiveKey(r.Context())
		if err != nil {
			s.logger.ErrorContext(r.Context(), "load active key failed", "request_id", reqID, "err", err)
			s.writeOAuthError(w, http.StatusServiceUnavailable, "server_error", "Service temporarily unavailable")
			return
		}
		nextRefresh, err := crypto.RandomToken(32)
		if err != nil {
			s.writeOAuthError(w, http.StatusInternalServerError, "server_error", "An unexpected error occurred")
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
			s.logger.ErrorContext(r.Context(), "rotate refresh token failed", "request_id", reqID, "err", err)
			s.writeOAuthError(w, http.StatusServiceUnavailable, "server_error", "Service temporarily unavailable")
			return
		}
		switch res.Status {
		case store.RotateReused:
			s.metrics.RecordDecision("deny")
			s.metrics.RecordFailure("refresh_token", "token_reuse")
			s.writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "Refresh token reuse detected")
			return
		case store.RotateClientMismatch:
			s.metrics.RecordDecision("deny")
			s.metrics.RecordFailure("refresh_token", "client_mismatch")
			s.writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "Client mismatch")
			return
		case store.RotateClientNotAllowed:
			s.metrics.RecordDecision("deny")
			s.metrics.RecordFailure("refresh_token", "client_not_allowed")
			s.writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "Client or audience is no longer allowed")
			return
		case store.RotateInactiveUser:
			s.metrics.RecordDecision("deny")
			s.metrics.RecordFailure("refresh_token", "inactive_user")
			s.writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "Account is no longer active")
			return
		case store.RotateOK:
		default:
			s.metrics.RecordDecision("deny")
			s.metrics.RecordFailure("refresh_token", "invalid_grant")
			s.writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "Refresh token is invalid or expired")
			return
		}

		rec := res.Record
		aud := rec.Audience
		if aud == "" {
			aud = rec.ClientID
		}
		emailClaim := ""
		if s.cfg.TokenEmail {
			emailClaim = rec.Email
		}
		accessToken, err := keys.SignAccessToken(keys.AccessTokenInput{
			Key:           activeKey,
			Issuer:        issuer,
			Subject:       rec.UserID,
			Audience:      aud,
			ClientID:      rec.ClientID,
			Email:         emailClaim,
			EmailVerified: rec.EmailVerified,
		})
		if err != nil {
			s.writeOAuthError(w, http.StatusInternalServerError, "server_error", "An unexpected error occurred")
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
				Key:           activeKey,
				Issuer:        issuer,
				Subject:       rec.UserID,
				ClientID:      rec.ClientID,
				Email:         emailClaim,
				EmailVerified: rec.EmailVerified,
			})
			if err != nil {
				s.writeOAuthError(w, http.StatusInternalServerError, "server_error", "An unexpected error occurred")
				return
			}
			resp["id_token"] = idToken
		}
		if rec.Scope != "" {
			resp["scope"] = rec.Scope
		}
		s.metrics.RecordDecision("allow")
		writeJSONNoStore(w, http.StatusOK, resp)

	default:
		s.metrics.RecordDecision("deny")
		s.metrics.RecordFailure("oauth", "unsupported_grant_type")
		s.writeOAuthError(w, http.StatusBadRequest, "unsupported_grant_type", `Supported grant_types are "authorization_code" and "refresh_token"`)
	}
}
