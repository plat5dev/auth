package server

import (
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"regexp"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"

	"github.com/plat5dev/auth/config"
	"github.com/plat5dev/auth/crypto"
	"github.com/plat5dev/auth/keys"
	"github.com/plat5dev/auth/store"
	"github.com/plat5dev/auth/telemetry"
	"github.com/plat5dev/auth/ui"
)

const (
	sessionCookieHTTP       = "plat5_auth_session"
	sessionCookieHTTPS      = "__Host-plat5_auth_session"
	inviteVerifyCookieHTTP  = "plat5_invite_verify"
	inviteVerifyCookieHTTPS = "__Host-plat5_invite_verify"
	sessionTTL              = 20 * time.Minute
	authCodeTTL             = 60 * time.Second
	verificationCodeTTL     = 10 * time.Minute
	maxVerificationAttempts = 5
	refreshTokenTTL         = 30 * 24 * time.Hour
	maxRequestBodyBytes     = 64 * 1024
	maxNonceLength          = 512
	maxScopeLength          = 512
	maxStateLength          = 1024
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
	"invite":         {ip: rateLimitSpec{20, time.Minute}, email: rateLimitSpec{10, 10 * time.Minute}},
	"inviteVerify":   {ip: rateLimitSpec{20, time.Minute}, email: rateLimitSpec{10, time.Minute}},
}

var staticAssets = map[string]struct {
	file        string
	contentType string
	isSVG       bool
}{
	"/static/wordmark.svg":      {file: "wordmark.svg", contentType: "image/svg+xml", isSVG: true},
	"/static/wordmark-dark.svg": {file: "wordmark-dark.svg", contentType: "image/svg+xml", isSVG: true},
	"/static/favicon.svg":       {file: "favicon.svg", contentType: "image/svg+xml", isSVG: true},
	"/static/inter-latin.woff2": {file: "inter-latin.woff2", contentType: "font/woff2", isSVG: false},
}

// Deps supplies all dependencies for the auth HTTP server.
type Deps struct {
	Config        *config.Config
	Store         store.Store
	Keys          keys.SigningKeyStore
	SendCode      ui.CodeSender
	StaticFS      fs.FS
	Logger        *slog.Logger
	Metrics       *telemetry.Metrics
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
	metrics       *telemetry.Metrics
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
		metrics:       d.Metrics,
		ipLimiter:     ipLim,
		emailLimiter:  emLim,
		disableLimits: d.DisableLimits,
	}
}

func (s *Server) renderCtx() ui.RenderContext {
	return ui.RenderContext{
		DisplayName:       s.cfg.DisplayName,
		Theme:             s.cfg.Theme,
		DisableSignup:     s.cfg.DisableSignup,
		HidePasswordReset: s.cfg.HidePasswordReset,
	}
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

type statusRecorder struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (sr *statusRecorder) WriteHeader(code int) {
	if !sr.wroteHeader {
		sr.status = code
		sr.wroteHeader = true
		sr.ResponseWriter.WriteHeader(code)
	}
}

func (sr *statusRecorder) Write(p []byte) (int, error) {
	if !sr.wroteHeader {
		sr.WriteHeader(http.StatusOK)
	}
	return sr.ResponseWriter.Write(p)
}

func classifyRoute(path string, devMode bool) (routeLabel string, isCORS bool, isBrowser bool) {
	if _, ok := staticAssets[path]; ok {
		return "/static/:asset", false, false
	}
	if invitePathRe.MatchString(path) {
		return "/invite/:token", false, true
	}
	switch path {
	case "/.well-known/jwks.json",
		"/.well-known/openid-configuration",
		"/.well-known/oauth-authorization-server",
		"/userinfo",
		"/token":
		return path, true, false
	case "/dev/token":
		if devMode {
			return "/dev/token", true, false
		}
		return "unmatched", false, false
	case "/authorize":
		return "/authorize", false, false
	case "/login", "/register", "/register/verify", "/reset", "/reset/verify":
		return path, false, true
	default:
		return "unmatched", false, false
	}
}

func (s *Server) applyGlobalSecurityHeaders(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if s.isSecure(r) {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
	}
}

func (s *Server) applyCORS(w http.ResponseWriter, r *http.Request) {
	if len(s.cfg.AllowedOrigins) == 0 {
		return
	}
	// Always vary by Origin when CORS origins are configured so caches never mix responses.
	w.Header().Add("Vary", "Origin")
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
			return
		}
	}
}

// ServeHTTP dispatches all public auth routes with tracing, metrics, panic recovery,
// security headers, and scoped CORS.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	reqID := resolveRequestID(r)
	routeLabel, isCORS, isBrowser := classifyRoute(r.URL.Path, s.cfg.DevMode)
	methodLabel := telemetry.NormalizeHTTPMethod(r.Method)
	spanPath := r.URL.Path
	if routeLabel == "/invite/:token" || strings.HasPrefix(r.URL.Path, "/invite/") {
		spanPath = "/invite/:token"
	}

	// Extract inbound W3C traceparent ONLY from TRUSTED_PROXIES (B-3).
	ctx := r.Context()
	if s.cfg.TrustedProxies != nil && s.cfg.TrustedProxies.TrustsAddr(r.RemoteAddr) {
		ctx = otel.GetTextMapPropagator().Extract(ctx, propagation.HeaderCarrier(r.Header))
	}
	tracer := otel.Tracer("auth")
	ctx, span := tracer.Start(ctx, fmt.Sprintf("%s %s", methodLabel, routeLabel),
		trace.WithSpanKind(trace.SpanKindServer),
		trace.WithAttributes(
			attribute.String("http.request.method", methodLabel),
			attribute.String("http.route", routeLabel),
			attribute.String("url.path", spanPath),
			attribute.String("request_id", reqID),
		),
	)
	defer span.End()

	r = r.WithContext(ctx)
	sr := &statusRecorder{ResponseWriter: w, status: http.StatusOK}

	sr.Header().Set("X-Request-ID", reqID)
	s.applyGlobalSecurityHeaders(sr, r)
	r.Body = http.MaxBytesReader(sr, r.Body, maxRequestBodyBytes)

	defer func() {
		if rec := recover(); rec != nil {
			s.logger.ErrorContext(ctx, "panic recovered in auth handler",
				"request_id", reqID,
				"method", r.Method,
				"route", routeLabel,
				"panic", fmt.Sprint(rec),
				"stack", string(debug.Stack()),
			)
			span.SetStatus(codes.Error, "panic")
			if !sr.wroteHeader {
				switch {
				case isBrowser:
					s.renderBrowserError(sr, http.StatusInternalServerError, "Unexpected Error", "Something went wrong", "An unexpected error occurred. Please try again shortly.", "", "")
				case routeLabel == "/authorize" || routeLabel == "/token" || routeLabel == "/userinfo":
					s.writeOAuthError(sr, http.StatusInternalServerError, "server_error", "An unexpected error occurred")
				default:
					s.writeAPIError(sr, http.StatusInternalServerError, "api_error", "INTERNAL_ERROR", "An unexpected error occurred", reqID, nil)
				}
			}
		}
		dur := time.Since(start)
		span.SetAttributes(attribute.Int("http.response.status_code", sr.status))
		if sr.status >= 500 {
			span.SetStatus(codes.Error, http.StatusText(sr.status))
		}
		s.metrics.ObserveHTTP(methodLabel, routeLabel, sr.status, dur)
		s.logger.InfoContext(ctx, "http request",
			"request_id", reqID,
			"method", r.Method,
			"route", routeLabel,
			"status", sr.status,
			"duration_ms", dur.Milliseconds(),
		)
	}()

	if isCORS {
		s.applyCORS(sr, r)
		if r.Method == http.MethodOptions {
			sr.WriteHeader(http.StatusNoContent)
			return
		}
	}

	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		if asset, ok := staticAssets[r.URL.Path]; ok && s.staticFS != nil {
			data, err := fs.ReadFile(s.staticFS, asset.file)
			if err != nil {
				s.writeAPIError(sr, http.StatusNotFound, "invalid_request_error", "NOT_FOUND", "Asset not found", reqID, nil)
				return
			}
			sr.Header().Set("Content-Type", asset.contentType)
			sr.Header().Set("Cache-Control", "public, max-age=86400")
			if asset.isSVG {
				sr.Header().Set("Content-Security-Policy", "sandbox")
			}
			sr.WriteHeader(http.StatusOK)
			if r.Method != http.MethodHead {
				_, _ = sr.Write(data)
			}
			return
		}
	}

	if m := invitePathRe.FindStringSubmatch(r.URL.Path); m != nil {
		s.handleInvite(sr, r, m[1], reqID)
		return
	}

	if s.cfg.DevMode && r.URL.Path == "/dev/token" {
		s.handleDevToken(sr, r, reqID)
		return
	}

	switch r.URL.Path {
	case "/.well-known/jwks.json":
		s.handleJWKS(sr, r, reqID)
	case "/.well-known/openid-configuration":
		s.handleOIDCDiscovery(sr, r)
	case "/.well-known/oauth-authorization-server":
		s.handleOAuthDiscovery(sr, r)
	case "/userinfo":
		s.handleUserInfo(sr, r, reqID)
	case "/authorize":
		s.handleAuthorize(sr, r, reqID)
	case "/token":
		s.handleToken(sr, r, reqID)
	case "/login":
		s.handleLogin(sr, r, reqID)
	case "/register":
		s.handleRegister(sr, r, reqID)
	case "/register/verify":
		s.handleRegisterVerify(sr, r, reqID)
	case "/reset":
		s.handleReset(sr, r, reqID)
	case "/reset/verify":
		s.handleResetVerify(sr, r, reqID)
	default:
		s.writeAPIError(sr, http.StatusNotFound, "invalid_request_error", "NOT_FOUND", "Route not found", reqID, nil)
	}
}
