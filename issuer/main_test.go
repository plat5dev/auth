package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/plat5dev/auth/server"
)

func TestUnlockedInviteEnvWarning(t *testing.T) {
	envMap := func(m map[string]string) func(string) string {
		return func(k string) string { return m[k] }
	}

	// Email-locked invite never warns regardless of SMTP or dev mode.
	warn, err := unlockedInviteEnvWarning("alice@example.com", envMap(map[string]string{}))
	if err != nil || warn != "" {
		t.Fatalf("locked invite: warn=%q err=%v", warn, err)
	}

	// Unlocked invite without DevMode or SMTP produces a clear warning.
	warn, err = unlockedInviteEnvWarning("", envMap(map[string]string{}))
	if err != nil || !strings.Contains(warn, "SMTP") || !strings.Contains(warn, "--email") {
		t.Fatalf("unlocked without SMTP/dev: warn=%q err=%v", warn, err)
	}

	// Unlocked invite with AUTH_DEV_MODE=true does not warn.
	warn, err = unlockedInviteEnvWarning("", envMap(map[string]string{"AUTH_DEV_MODE": "true"}))
	if err != nil || warn != "" {
		t.Fatalf("unlocked with dev mode: warn=%q err=%v", warn, err)
	}

	// Unlocked invite with full SMTP configured does not warn.
	warn, err = unlockedInviteEnvWarning("", envMap(map[string]string{
		"SMTP_HOST": "smtp.example.com",
		"SMTP_USER": "mailer",
		"SMTP_PASS": "secret",
		"SMTP_FROM": "auth@example.com",
	}))
	if err != nil || warn != "" {
		t.Fatalf("unlocked with SMTP: warn=%q err=%v", warn, err)
	}

	// Invalid AUTH_DEV_MODE returns error.
	if _, err := unlockedInviteEnvWarning("", envMap(map[string]string{"AUTH_DEV_MODE": "yes"})); err == nil {
		t.Fatal("expected error for invalid AUTH_DEV_MODE")
	}
}

type handlerRoundTripper struct {
	handler     http.Handler
	lastRequest *http.Request
}

func (rt *handlerRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	rt.lastRequest = req
	rec := httptest.NewRecorder()
	rt.handler.ServeHTTP(rec, req)
	return rec.Result(), nil
}

func TestRunHealthcheckReadinessAndLiveness(t *testing.T) {
	if got, err := parseHealthcheckPath(nil); err != nil || got != "/health/ready" {
		t.Fatalf("default path = (%q, %v), want (/health/ready, nil)", got, err)
	}
	if got, err := parseHealthcheckPath([]string{"--live"}); err != nil || got != "/health/live" {
		t.Fatalf("--live path = (%q, %v), want (/health/live, nil)", got, err)
	}
	if _, err := parseHealthcheckPath([]string{"--unknown"}); err == nil {
		t.Fatal("expected unknown flag to fail")
	}

	var dbHealthy atomic.Bool
	dbHealthy.Store(true)
	var draining atomic.Bool

	ih := server.NewInternalHandler(
		func(context.Context) error {
			if !dbHealthy.Load() {
				return errors.New("database down")
			}
			return nil
		},
		&draining,
		nil,
	)
	rt := &handlerRoundTripper{handler: ih}
	client := newHealthcheckClient()
	client.Transport = rt
	t.Setenv("INTERNAL_PORT", "5599")

	// Healthy DB, not draining: default probes /health/ready and --live probes /health/live.
	if err := runHealthcheckWithClient(nil, client); err != nil {
		t.Fatalf("default readiness healthcheck failed while healthy: %v", err)
	}
	if got := rt.lastRequest.URL.String(); got != "http://127.0.0.1:5599/health/ready" {
		t.Fatalf("default probe URL = %q, want http://127.0.0.1:5599/health/ready", got)
	}
	if err := runHealthcheckWithClient([]string{"--live"}, client); err != nil {
		t.Fatalf("--live healthcheck failed while healthy: %v", err)
	}
	if got := rt.lastRequest.URL.String(); got != "http://127.0.0.1:5599/health/live" {
		t.Fatalf("--live probe URL = %q, want http://127.0.0.1:5599/health/live", got)
	}

	// DB outage: default readiness fails (503), while --live liveness still passes (200).
	dbHealthy.Store(false)
	if err := runHealthcheckWithClient(nil, client); err == nil {
		t.Fatal("expected default readiness healthcheck to fail when DB is down")
	}
	if err := runHealthcheckWithClient([]string{"--live"}, client); err != nil {
		t.Fatalf("expected --live healthcheck to succeed during DB outage, got: %v", err)
	}

	// Draining: default readiness fails (503), while --live liveness still passes (200).
	dbHealthy.Store(true)
	draining.Store(true)
	if err := runHealthcheckWithClient(nil, client); err == nil {
		t.Fatal("expected default readiness healthcheck to fail while draining")
	}
	if err := runHealthcheckWithClient([]string{"--live"}, client); err != nil {
		t.Fatalf("expected --live healthcheck to succeed while draining, got: %v", err)
	}

	// Redirects are not followed and fail the probe.
	redirClient := newHealthcheckClient()
	redirClient.Transport = &handlerRoundTripper{
		handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/health/live", http.StatusFound)
		}),
	}
	if err := runHealthcheckWithClient(nil, redirClient); err == nil {
		t.Fatal("expected redirect response to fail healthcheck")
	}
}
