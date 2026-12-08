package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/oklog/ulid/v2"

	"github.com/plat5dev/auth/config"
	"github.com/plat5dev/auth/store"
	"github.com/plat5dev/auth/ui"
)

const jsonCSP = "default-src 'none'; frame-ancestors 'none'"

var supportedScopes = map[string]bool{
	"openid":         true,
	"email":          true,
	"offline_access": true,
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

func (s *Server) resolveClientIP(r *http.Request) string {
	return s.cfg.TrustedProxies.Resolve(r.RemoteAddr, strings.Join(r.Header.Values("X-Forwarded-For"), ", "))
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

func inviteVerifyCookieName(isHTTPS bool) string {
	if isHTTPS {
		return inviteVerifyCookieHTTPS
	}
	return inviteVerifyCookieHTTP
}

func buildInviteVerifyCookie(challenge string, isHTTPS bool) *http.Cookie {
	return &http.Cookie{
		Name:     inviteVerifyCookieName(isHTTPS),
		Value:    challenge,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(verificationCodeTTL.Seconds()),
		Secure:   isHTTPS,
	}
}

func clearInviteVerifyCookie(isHTTPS bool) *http.Cookie {
	return &http.Cookie{
		Name:     inviteVerifyCookieName(isHTTPS),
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

// validateAuthorizeScope deduplicates space-delimited scope tokens and enforces
// the supported allowlist ("openid", "email", "offline_access") per A4-1.
func validateAuthorizeScope(raw string) (string, bool) {
	fields := strings.Fields(raw)
	if len(fields) == 0 {
		return "", true
	}
	seen := make(map[string]bool, len(fields))
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		if !supportedScopes[f] {
			return "", false
		}
		if !seen[f] {
			seen[f] = true
			out = append(out, f)
		}
	}
	return strings.Join(out, " "), true
}

func hasScope(scopeStr, target string) bool {
	for _, f := range strings.Fields(scopeStr) {
		if f == target {
			return true
		}
	}
	return false
}

// redirectOAuthError redirects post-client/redirect /authorize errors to
// redirect_uri per RFC 6749 §4.1.2.1 (A4-1).
func redirectOAuthError(w http.ResponseWriter, redirectURI, state, errCode, desc string) {
	target, err := url.Parse(redirectURI)
	if err != nil {
		writeJSONNoStore(w, http.StatusBadRequest, map[string]string{
			"error":             errCode,
			"error_description": desc,
		})
		return
	}
	q := target.Query()
	q.Set("error", errCode)
	if desc != "" {
		q.Set("error_description", desc)
	}
	if state != "" {
		q.Set("state", state)
	}
	target.RawQuery = q.Encode()
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Location", target.String())
	w.WriteHeader(http.StatusFound)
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
	w.Header().Set("Content-Security-Policy", jsonCSP)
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

func (s *Server) writeAPIError(w http.ResponseWriter, status int, errType, code, msg, reqID string, details any) {
	writeJSONNoStore(w, status, map[string]any{
		"error": map[string]any{
			"type":       errType,
			"code":       code,
			"message":    msg,
			"request_id": reqID,
			"details":    details,
		},
	})
}
