package crypto

import (
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"
)

func TestHashAndVerifyPassword(t *testing.T) {
	hash, err := HashPassword("super-secret-pass")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if !strings.HasPrefix(hash, "$argon2id$v=19$") {
		t.Fatalf("unexpected hash format: %q", hash)
	}
	if !VerifyPassword("super-secret-pass", hash) {
		t.Fatal("expected matching password to verify")
	}
	if VerifyPassword("wrong-password", hash) {
		t.Fatal("expected wrong password to fail")
	}
	if VerifyPassword("super-secret-pass", "not-a-hash") {
		t.Fatal("expected malformed hash to fail")
	}
}

func TestPKCES256(t *testing.T) {
	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	if !IsValidPKCEChallenge(challenge) {
		t.Fatalf("expected valid challenge: %q", challenge)
	}
	if !VerifyPKCES256(verifier, challenge) {
		t.Fatal("expected PKCE S256 verification to pass")
	}
	if VerifyPKCES256(verifier+"x", challenge) {
		t.Fatal("expected altered verifier to fail")
	}
	if VerifyPKCES256("short", challenge) {
		t.Fatal("expected too-short verifier to fail")
	}
	if IsValidPKCEChallenge("short") {
		t.Fatal("expected short challenge to fail")
	}
}

func TestSixDigitCodeAndConstantTimeEqual(t *testing.T) {
	code, err := GenerateSixDigitCode()
	if err != nil {
		t.Fatalf("GenerateSixDigitCode: %v", err)
	}
	if len(code) != 6 {
		t.Fatalf("want 6 digits, got %q", code)
	}
	if !ConstantTimeEqual("abc", "abc") || ConstantTimeEqual("abc", "abd") || ConstantTimeEqual("abc", "abcd") {
		t.Fatal("ConstantTimeEqual failed")
	}
}
