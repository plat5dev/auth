package config

import (
	"testing"
)

func mapEnv(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestTokenEmailDefaultTrueAndOptOut(t *testing.T) {
	base := map[string]string{
		"DATABASE_URL":  "postgres://u:p@localhost:5432/db",
		"AUTH_DEV_MODE": "true",
	}
	cfg, err := Load(mapEnv(base))
	if err != nil {
		t.Fatalf("Load default: %v", err)
	}
	if !cfg.TokenEmail {
		t.Fatal("expected TokenEmail to default to true when unset")
	}

	base["AUTH_TOKEN_EMAIL"] = ""
	cfg, err = Load(mapEnv(base))
	if err != nil || !cfg.TokenEmail {
		t.Fatalf("expected empty AUTH_TOKEN_EMAIL to default to true, got %v, %v", cfg, err)
	}

	base["AUTH_TOKEN_EMAIL"] = "false"
	cfg, err = Load(mapEnv(base))
	if err != nil {
		t.Fatalf("Load opt-out: %v", err)
	}
	if cfg.TokenEmail {
		t.Fatal("expected AUTH_TOKEN_EMAIL=false to disable token email")
	}

	base["AUTH_TOKEN_EMAIL"] = "yes"
	if _, err := Load(mapEnv(base)); err == nil {
		t.Fatal("expected invalid AUTH_TOKEN_EMAIL to fail")
	}
}

func TestClientsConfigMutualExclusionAndWildcardForbidden(t *testing.T) {
	_, err := LoadClientsConfig(mapEnv(map[string]string{
		"AUTH_CLIENTS_FILE":    "/tmp/clients.json",
		"AUTH_ALLOWED_CLIENTS": "plat5",
	}), nil)
	if err == nil {
		t.Fatal("expected conflict between AUTH_CLIENTS_FILE and flat env vars")
	}

	_, err = LoadClientsConfig(mapEnv(map[string]string{
		"AUTH_ALLOWED_AUDIENCES": "*",
	}), nil)
	if err == nil {
		t.Fatal("expected wildcard audience to be rejected")
	}

	reg, err := LoadClientsConfig(mapEnv(map[string]string{
		"AUTH_CLIENTS_FILE": "clients.json",
	}), func(string) ([]byte, error) {
		return []byte(`[
			{"id":"web","redirect_uris":["https://app.example.com/callback"],"audiences":["https://api.example.com"]},
			{"id":"cli","redirect_uris":["http://localhost:8999/cb"]}
		]`), nil
	})
	if err != nil {
		t.Fatalf("LoadClientsConfig file: %v", err)
	}
	if !reg.CheckAuthorize("web", "https://app.example.com/callback", "https://api.example.com").Allowed {
		t.Fatal("expected web authorize allowed")
	}
	if reg.CheckAuthorize("web", "https://app.example.com/callback", "").Allowed {
		t.Fatal("expected missing audience denied when audiences list is explicit")
	}
	if !reg.CheckAuthorize("cli", "http://localhost:8999/cb", "").Allowed {
		t.Fatal("expected empty audience allowed when client audiences is empty")
	}
}

func TestTrustedProxiesResolve(t *testing.T) {
	tp, err := ParseTrustedProxies("10.0.0.0/8, 127.0.0.1")
	if err != nil {
		t.Fatalf("ParseTrustedProxies: %v", err)
	}
	// Untrusted peer ignores XFF.
	if got := tp.Resolve("203.0.113.5:1234", "198.51.100.1"); got != "203.0.113.5" {
		t.Fatalf("untrusted peer: got %q, want 203.0.113.5", got)
	}
	// Trusted peer walks XFF right-to-left past trusted proxies.
	if got := tp.Resolve("10.0.0.2:443", "198.51.100.9, 10.0.0.1"); got != "198.51.100.9" {
		t.Fatalf("trusted peer walk: got %q, want 198.51.100.9", got)
	}
	// IPv4-mapped IPv6 peer canonicalizes.
	if got := tp.Resolve("[::ffff:127.0.0.1]:8080", "198.51.100.2"); got != "198.51.100.2" {
		t.Fatalf("v4-in-v6 peer: got %q, want 198.51.100.2", got)
	}
}

func TestSMTPRequiredUnlessDevOrDisableSignup(t *testing.T) {
	if _, err := Load(mapEnv(map[string]string{
		"DATABASE_URL": "postgres://u:p@localhost:5432/db",
	})); err == nil {
		t.Fatal("expected startup error when SMTP missing and neither dev mode nor disable signup")
	}
	if _, err := Load(mapEnv(map[string]string{
		"DATABASE_URL":        "postgres://u:p@localhost:5432/db",
		"AUTH_DISABLE_SIGNUP": "true",
	})); err != nil {
		t.Fatalf("expected AUTH_DISABLE_SIGNUP=true without SMTP to succeed: %v", err)
	}
}
