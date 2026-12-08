package config

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

func mapEnv(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func testKEK() string {
	return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x42}, 32))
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

func TestProductionMandatoryIssuerKeyAndSMTP(t *testing.T) {
	// Missing PUBLIC_ISSUER_URL fails when !devMode (A4-2).
	if _, err := Load(mapEnv(map[string]string{
		"DATABASE_URL":            "postgres://u:p@localhost:5432/db",
		"AUTH_DISABLE_SIGNUP":     "true",
		"AUTH_KEY_ENCRYPTION_KEY": testKEK(),
	})); err == nil || !strings.Contains(err.Error(), "PUBLIC_ISSUER_URL") {
		t.Fatalf("expected PUBLIC_ISSUER_URL error, got %v", err)
	}

	// Missing AUTH_KEY_ENCRYPTION_KEY fails when !devMode (S-4).
	if _, err := Load(mapEnv(map[string]string{
		"DATABASE_URL":        "postgres://u:p@localhost:5432/db",
		"AUTH_DISABLE_SIGNUP": "true",
		"PUBLIC_ISSUER_URL":   "https://auth.example.com",
	})); err == nil || !strings.Contains(err.Error(), "AUTH_KEY_ENCRYPTION_KEY") {
		t.Fatalf("expected AUTH_KEY_ENCRYPTION_KEY error, got %v", err)
	}

	// Missing SMTP fails unless devMode or disableSignup.
	if _, err := Load(mapEnv(map[string]string{
		"DATABASE_URL":            "postgres://u:p@localhost:5432/db",
		"PUBLIC_ISSUER_URL":       "https://auth.example.com",
		"AUTH_KEY_ENCRYPTION_KEY": testKEK(),
	})); err == nil || !strings.Contains(err.Error(), "SMTP_HOST") {
		t.Fatalf("expected SMTP error, got %v", err)
	}

	// All prod invariants satisfied with AUTH_DISABLE_SIGNUP=true.
	cfg, err := Load(mapEnv(map[string]string{
		"DATABASE_URL":            "postgres://u:p@localhost:5432/db",
		"AUTH_DISABLE_SIGNUP":     "true",
		"PUBLIC_ISSUER_URL":       "https://auth.example.com",
		"AUTH_KEY_ENCRYPTION_KEY": testKEK(),
	}))
	if err != nil {
		t.Fatalf("expected valid prod config to succeed: %v", err)
	}
	if cfg.KeyRing == nil || cfg.PublicIssuerURL == nil {
		t.Fatalf("expected KeyRing and PublicIssuerURL populated")
	}

	// Equal PORT and INTERNAL_PORT rejected.
	if _, err := Load(mapEnv(map[string]string{
		"DATABASE_URL":  "postgres://u:p@localhost:5432/db",
		"AUTH_DEV_MODE": "true",
		"PORT":          "5000",
		"INTERNAL_PORT": "5000",
	})); err == nil || !strings.Contains(err.Error(), "INTERNAL_PORT") {
		t.Fatalf("expected PORT == INTERNAL_PORT rejection, got %v", err)
	}
}

func TestClientsConfigStrictAndWildcardForbidden(t *testing.T) {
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

	// Unknown JSON fields rejected (DisallowUnknownFields).
	_, err = LoadClientsConfig(mapEnv(map[string]string{
		"AUTH_CLIENTS_FILE": "clients.json",
	}), func(string) ([]byte, error) {
		return []byte(`[{"id":"web","redirect_uris":["https://app.example.com/cb"],"extra":true}]`), nil
	})
	if err == nil {
		t.Fatal("expected unknown field in AUTH_CLIENTS_FILE to fail")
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

func TestLoadThemeRejectsUnknownFieldsAndStyleBreakout(t *testing.T) {
	if _, err := LoadTheme("Plat5", "theme.json", func(string) ([]byte, error) {
		return []byte(`{"title":"Acme","bogus":1}`), nil
	}); err == nil {
		t.Fatal("expected unknown theme field to fail")
	}
	if _, err := LoadTheme("Plat5", "theme.json", func(string) ([]byte, error) {
		return []byte(`{"css":"body{}</STYLE><script>alert(1)</script>"}`), nil
	}); err == nil {
		t.Fatal("expected </style> breakout in theme.css to fail")
	}
	if _, err := LoadTheme("Plat5", "theme.json", func(string) ([]byte, error) {
		return []byte(`{"primary":"#fff;}</style>"}`), nil
	}); err == nil {
		t.Fatal("expected unsafe color token to fail")
	}
}

func TestParseTTLBoundsAndOverflow(t *testing.T) {
	d, err := ParseTTL("24h")
	if err != nil || d != 24*time.Hour {
		t.Fatalf("ParseTTL(24h)=%v,%v", d, err)
	}
	if _, err := ParseTTL("999999999d"); err == nil {
		t.Fatal("expected int64 overflow TTL to be rejected")
	}
	if _, err := ParseTTL("3651d"); err == nil {
		t.Fatal("expected TTL > 3650d to be rejected")
	}
	if _, err := ParseTTL("0h"); err == nil {
		t.Fatal("expected 0h to be rejected")
	}
}

func TestTrustedProxiesResolve(t *testing.T) {
	tp, err := ParseTrustedProxies("10.0.0.0/8, 127.0.0.1")
	if err != nil {
		t.Fatalf("ParseTrustedProxies: %v", err)
	}
	if got := tp.Resolve("203.0.113.5:1234", "198.51.100.1"); got != "203.0.113.5" {
		t.Fatalf("untrusted peer: got %q, want 203.0.113.5", got)
	}
	if got := tp.Resolve("10.0.0.2:443", "198.51.100.9, 10.0.0.1"); got != "198.51.100.9" {
		t.Fatalf("trusted peer walk: got %q, want 198.51.100.9", got)
	}
	if got := tp.Resolve("[::ffff:127.0.0.1]:8080", "198.51.100.2"); got != "198.51.100.2" {
		t.Fatalf("v4-in-v6 peer: got %q, want 198.51.100.2", got)
	}
}

func TestArgon2ConcurrencyConfigValidation(t *testing.T) {
	base := map[string]string{
		"DATABASE_URL":  "postgres://u:p@localhost:5432/db",
		"AUTH_DEV_MODE": "true",
	}
	cfg, err := Load(mapEnv(base))
	if err != nil {
		t.Fatalf("Load default: %v", err)
	}
	if cfg.Argon2Concurrency < 2 || cfg.Argon2Concurrency > 4 {
		t.Fatalf("default Argon2Concurrency=%d, want in [2, 4]", cfg.Argon2Concurrency)
	}

	base["AUTH_ARGON2_CONCURRENCY"] = "12"
	cfg, err = Load(mapEnv(base))
	if err != nil || cfg.Argon2Concurrency != 12 {
		t.Fatalf("Load override: cfg=%+v err=%v", cfg, err)
	}

	for _, bad := range []string{"0", "65", "not-a-number"} {
		base["AUTH_ARGON2_CONCURRENCY"] = bad
		if _, err := Load(mapEnv(base)); err == nil || !strings.Contains(err.Error(), "AUTH_ARGON2_CONCURRENCY") {
			t.Fatalf("expected AUTH_ARGON2_CONCURRENCY error for %q, got %v", bad, err)
		}
	}
}
