package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/oklog/ulid/v2"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/plat5dev/auth/config"
	"github.com/plat5dev/auth/crypto"
	"github.com/plat5dev/auth/keys"
	"github.com/plat5dev/auth/store"
	"github.com/plat5dev/auth/telemetry"
)

type stubKeyStore struct {
	key *keys.ActiveSigningKey
	err error
}

func (k *stubKeyStore) ActiveKey(context.Context) (*keys.ActiveSigningKey, error) {
	if k.err != nil {
		return nil, k.err
	}
	return k.key, nil
}

func (k *stubKeyStore) PublicJWKS(context.Context) (jose.JSONWebKeySet, error) {
	if k.err != nil {
		return jose.JSONWebKeySet{}, k.err
	}
	return jose.JSONWebKeySet{Keys: []jose.JSONWebKey{k.key.PublicJWK}}, nil
}

func (k *stubKeyStore) VerifyAccessToken(context.Context, string, string) (*keys.VerifiedTokenClaims, error) {
	return nil, errors.New("not implemented")
}

type tokenOrderSpyStore struct {
	store.Store
	consumeAuthCodeCalls    atomic.Int32
	rotateRefreshTokenCalls atomic.Int32
	createRefreshCalls      atomic.Int32

	authCodeRec *store.AuthCode
	rotateRes   store.RotateResult
}

func (s *tokenOrderSpyStore) ConsumeAuthCode(_ context.Context, _ string) (*store.AuthCode, error) {
	s.consumeAuthCodeCalls.Add(1)
	return s.authCodeRec, nil
}

func (s *tokenOrderSpyStore) CreateRefreshToken(_ context.Context, _ store.RefreshToken) error {
	s.createRefreshCalls.Add(1)
	return nil
}

func (s *tokenOrderSpyStore) RotateRefreshToken(_ context.Context, _ store.RotateInput) (store.RotateResult, error) {
	s.rotateRefreshTokenCalls.Add(1)
	return s.rotateRes, nil
}

func (s *tokenOrderSpyStore) FindValidInvite(_ context.Context, _ string) (*store.Invite, error) {
	return nil, nil
}

func newTestES256Key(t *testing.T) *keys.ActiveSigningKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	kid := ulid.Make().String()
	return &keys.ActiveSigningKey{
		Kid:        kid,
		Alg:        keys.SigningAlg,
		PrivateKey: priv,
		PublicJWK: jose.JSONWebKey{
			Key:       &priv.PublicKey,
			KeyID:     kid,
			Algorithm: keys.SigningAlg,
			Use:       "sig",
		},
	}
}

func newUnitOIDCServer(st store.Store, ks keys.SigningKeyStore, metrics *telemetry.Metrics) *Server {
	pubURL, _ := config.ParsePublicIssuerURL("https://auth.example.com")
	tp, _ := config.ParseTrustedProxies("")
	cfg := &config.Config{
		DisplayName:     "Plat5",
		Theme:           config.DefaultTheme("Plat5"),
		PublicIssuerURL: pubURL,
		TrustedProxies:  tp,
		Clients: config.NewClientRegistry([]config.OAuthClientConfig{{
			ID:           "web-client",
			RedirectURIs: []string{"https://app.example.com/callback"},
			Audiences:    []string{"https://api.example.com"},
		}}),
		TokenEmail: true,
		DevMode:    false,
	}
	return New(Deps{
		Config:        cfg,
		Store:         st,
		Keys:          ks,
		Metrics:       metrics,
		Logger:        slog.New(slog.NewTextHandler(io.Discard, nil)),
		DisableLimits: true,
	})
}

func TestTokenLoadsActiveKeyBeforeConsumingCodeOrRotatingRefreshToken(t *testing.T) {
	verifier, challenge := pkcePair()
	validKey := newTestES256Key(t)

	t.Run("authorization_code", func(t *testing.T) {
		spy := &tokenOrderSpyStore{
			authCodeRec: &store.AuthCode{
				CodeHash:            crypto.SHA256Hex("auth-code-123"),
				UserID:              ulid.Make().String(),
				Email:               "alice@example.com",
				EmailVerified:       true,
				ClientID:            "web-client",
				RedirectURI:         "https://app.example.com/callback",
				Audience:            "https://api.example.com",
				Scope:               "openid email",
				CodeChallenge:       challenge,
				CodeChallengeMethod: "S256",
				ExpiresAt:           time.Now().Add(time.Minute),
			},
		}
		ks := &stubKeyStore{err: errors.New("key db unavailable")}
		srv := newUnitOIDCServer(spy, ks, nil)

		body := url.Values{
			"grant_type":    {"authorization_code"},
			"code":          {"auth-code-123"},
			"redirect_uri":  {"https://app.example.com/callback"},
			"client_id":     {"web-client"},
			"code_verifier": {verifier},
		}.Encode()

		req := httptest.NewRequest(http.MethodPost, "https://auth.example.com/token", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)

		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want 503 (body=%s)", rec.Code, rec.Body.String())
		}
		if got := spy.consumeAuthCodeCalls.Load(); got != 0 {
			t.Fatalf("ConsumeAuthCode called %d times when ActiveKey failed; must be 0 so single-use code is not burned", got)
		}

		// Once ActiveKey recovers, retrying with the same auth code succeeds.
		ks.err = nil
		ks.key = validKey
		req = httptest.NewRequest(http.MethodPost, "https://auth.example.com/token", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec = httptest.NewRecorder()
		srv.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("retry status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
		}
		if got := spy.consumeAuthCodeCalls.Load(); got != 1 {
			t.Fatalf("ConsumeAuthCode calls after recovery = %d, want 1", got)
		}
	})

	t.Run("refresh_token", func(t *testing.T) {
		spy := &tokenOrderSpyStore{
			rotateRes: store.RotateResult{
				Status: store.RotateOK,
				Record: &store.RefreshToken{
					FamilyID:      ulid.Make().String(),
					UserID:        ulid.Make().String(),
					Email:         "alice@example.com",
					EmailVerified: true,
					ClientID:      "web-client",
					Audience:      "https://api.example.com",
					Scope:         "openid email offline_access",
					ExpiresAt:     time.Now().Add(time.Hour),
				},
			},
		}
		ks := &stubKeyStore{err: errors.New("key db unavailable")}
		srv := newUnitOIDCServer(spy, ks, nil)

		body := url.Values{
			"grant_type":    {"refresh_token"},
			"refresh_token": {"refresh-tok-123"},
			"client_id":     {"web-client"},
		}.Encode()

		req := httptest.NewRequest(http.MethodPost, "https://auth.example.com/token", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)

		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want 503 (body=%s)", rec.Code, rec.Body.String())
		}
		if got := spy.rotateRefreshTokenCalls.Load(); got != 0 {
			t.Fatalf("RotateRefreshToken called %d times when ActiveKey failed; must be 0 to avoid replay-revocation forced logout", got)
		}

		// Once ActiveKey recovers, retrying with the same refresh token succeeds cleanly.
		ks.err = nil
		ks.key = validKey
		req = httptest.NewRequest(http.MethodPost, "https://auth.example.com/token", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec = httptest.NewRecorder()
		srv.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("retry status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
		}
		var resp map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || resp["access_token"] == "" || resp["refresh_token"] == "" {
			t.Fatalf("unexpected token response: %s (err=%v)", rec.Body.String(), err)
		}
		if got := spy.rotateRefreshTokenCalls.Load(); got != 1 {
			t.Fatalf("RotateRefreshToken calls after recovery = %d, want 1", got)
		}
	})
}

func TestCustomHTTPMethodsNormalizedInMetricsAndSpans(t *testing.T) {
	sr := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(sr))
	prevTP := otel.GetTracerProvider()
	otel.SetTracerProvider(tp)
	defer func() {
		otel.SetTracerProvider(prevTP)
		_ = tp.Shutdown(context.Background())
	}()

	reg := prometheus.NewRegistry()
	metrics := telemetry.NewMetrics(reg)
	srv := newUnitOIDCServer(&tokenOrderSpyStore{}, &stubKeyStore{key: newTestES256Key(t)}, metrics)

	for _, method := range []string{"PROPFIND", "CUSTOM_METHOD_99"} {
		req := httptest.NewRequest(method, "https://auth.example.com/.well-known/openid-configuration", nil)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("%s status = %d, want 405", method, rec.Code)
		}
	}

	// Verify Prometheus records both custom methods under method="OTHER" without leaking raw method names.
	mrec := httptest.NewRecorder()
	promhttp.HandlerFor(reg, promhttp.HandlerOpts{}).ServeHTTP(mrec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	mbody := mrec.Body.String()
	for _, want := range []string{
		`http_requests_total{method="OTHER",route="/.well-known/openid-configuration",status_code="405"} 2`,
		`http_request_duration_seconds_count{method="OTHER",route="/.well-known/openid-configuration",status_code="405"} 2`,
	} {
		if !strings.Contains(mbody, want) {
			t.Fatalf("expected metric %q in /metrics output:\n%s", want, mbody)
		}
	}
	for _, forbidden := range []string{"PROPFIND", "CUSTOM_METHOD_99"} {
		if strings.Contains(mbody, forbidden) {
			t.Fatalf("custom method %q leaked into Prometheus metrics:\n%s", forbidden, mbody)
		}
	}

	// Verify OTel spans use normalized method in span name and http.request.method attribute.
	spans := sr.Ended()
	if len(spans) != 2 {
		t.Fatalf("recorded spans = %d, want 2", len(spans))
	}
	for _, sp := range spans {
		if sp.Name() != "OTHER /.well-known/openid-configuration" {
			t.Fatalf("span name = %q, want %q", sp.Name(), "OTHER /.well-known/openid-configuration")
		}
		var gotMethod string
		for _, kv := range sp.Attributes() {
			if string(kv.Key) == "http.request.method" {
				gotMethod = kv.Value.AsString()
			}
		}
		if gotMethod != "OTHER" {
			t.Fatalf("http.request.method = %q, want OTHER", gotMethod)
		}
	}
}

func TestInvitePathRedactedInOTelSpanAttributes(t *testing.T) {
	sr := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(sr))
	prevTP := otel.GetTracerProvider()
	otel.SetTracerProvider(tp)
	defer func() {
		otel.SetTracerProvider(prevTP)
		_ = tp.Shutdown(context.Background())
	}()

	srv := newUnitOIDCServer(&tokenOrderSpyStore{}, &stubKeyStore{key: newTestES256Key(t)}, nil)

	const secretToken = "secret-bearer-token-123"
	req := httptest.NewRequest(http.MethodGet, "https://auth.example.com/invite/"+secretToken, nil)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)

	// Also test a short/malformed /invite/<token> path to ensure defense-in-depth prefix redaction.
	const shortSecret = "short-secret-9"
	req2 := httptest.NewRequest(http.MethodGet, "https://auth.example.com/invite/"+shortSecret, nil)
	rec2 := httptest.NewRecorder()
	srv.ServeHTTP(rec2, req2)

	// And verify a non-invite path still keeps its actual url.path.
	req3 := httptest.NewRequest(http.MethodGet, "https://auth.example.com/.well-known/openid-configuration", nil)
	rec3 := httptest.NewRecorder()
	srv.ServeHTTP(rec3, req3)

	spans := sr.Ended()
	if len(spans) != 3 {
		t.Fatalf("recorded spans = %d, want 3", len(spans))
	}

	assertSpanURLPath := func(sp sdktrace.ReadOnlySpan, wantPath string, forbidden ...string) {
		t.Helper()
		var gotURLPath string
		for _, kv := range sp.Attributes() {
			val := kv.Value.String()
			for _, f := range forbidden {
				if strings.Contains(val, f) {
					t.Fatalf("span attribute %s=%q leaked forbidden secret %q", kv.Key, val, f)
				}
			}
			if string(kv.Key) == "url.path" {
				gotURLPath = kv.Value.AsString()
			}
		}
		for _, f := range forbidden {
			if strings.Contains(sp.Name(), f) {
				t.Fatalf("span name %q leaked forbidden secret %q", sp.Name(), f)
			}
		}
		if gotURLPath != wantPath {
			t.Fatalf("span %q url.path = %q, want %q", sp.Name(), gotURLPath, wantPath)
		}
	}

	assertSpanURLPath(spans[0], "/invite/:token", secretToken)
	if spans[0].Name() != "GET /invite/:token" {
		t.Fatalf("invite span name = %q, want %q", spans[0].Name(), "GET /invite/:token")
	}
	assertSpanURLPath(spans[1], "/invite/:token", shortSecret)
	assertSpanURLPath(spans[2], "/.well-known/openid-configuration")
}
