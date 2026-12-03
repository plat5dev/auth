package crypto

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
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

	// Cancelled context returns immediately when waiting on semaphore.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	// Fill semaphore so acquireArgonSlot must block on ctx.Done().
	for range cap(argonSem) {
		argonSem <- struct{}{}
	}
	defer func() {
		for range cap(argonSem) {
			<-argonSem
		}
	}()
	if _, err := HashPasswordContext(ctx, "pw"); err == nil {
		t.Fatal("expected cancelled context error from HashPasswordContext")
	}
	if _, err := VerifyPasswordContext(ctx, "super-secret-pass", hash); err == nil {
		t.Fatal("expected cancelled context error from VerifyPasswordContext")
	}
}

func TestKeyRingEnvelopeEncryptionAndRotation(t *testing.T) {
	k1 := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x11}, 32))
	k2 := hex.EncodeToString(bytes.Repeat([]byte{0x22}, 32))

	// Single bare key gets default id "k1".
	kr1, err := ParseKeyRing(k1)
	if err != nil {
		t.Fatalf("ParseKeyRing single: %v", err)
	}
	if kr1.PrimaryID() != "k1" {
		t.Fatalf("PrimaryID=%q, want k1", kr1.PrimaryID())
	}
	plain := []byte(`{"kty":"EC","d":"secret"}`)
	sealed, err := kr1.Encrypt("kid1:ES256", plain)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if !IsEncrypted(sealed) || !strings.HasPrefix(sealed, "enc:v1:k1:") {
		t.Fatalf("unexpected envelope format: %q", sealed)
	}
	if strings.Contains(sealed, "secret") {
		t.Fatal("ciphertext leaked plaintext")
	}
	got, err := kr1.Decrypt("kid1:ES256", sealed, false)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("Decrypt got %q err=%v", got, err)
	}

	// Wrong AAD must fail authentication.
	if _, err := kr1.Decrypt("kid2:ES256", sealed, false); err == nil {
		t.Fatal("expected AAD mismatch to fail decryption")
	}

	// KEK rotation: new primary k2 + old k1 decrypts old rows and encrypts new rows with k2.
	krRot, err := ParseKeyRing("k2:" + k2 + ",k1:" + k1)
	if err != nil {
		t.Fatalf("ParseKeyRing rotation: %v", err)
	}
	if krRot.PrimaryID() != "k2" {
		t.Fatalf("PrimaryID=%q, want k2", krRot.PrimaryID())
	}
	gotOld, err := krRot.Decrypt("kid1:ES256", sealed, false)
	if err != nil || !bytes.Equal(gotOld, plain) {
		t.Fatalf("Decrypt old with rotated ring: %v", err)
	}
	sealedNew, err := krRot.Encrypt("kid2:ES256", plain)
	if err != nil || !strings.HasPrefix(sealedNew, "enc:v1:k2:") {
		t.Fatalf("Encrypt new with rotated ring: %q %v", sealedNew, err)
	}

	// Plaintext fails closed unless allowPlaintext=true.
	if _, err := kr1.Decrypt("kid1:ES256", string(plain), false); err == nil {
		t.Fatal("expected plaintext row to fail when allowPlaintext=false")
	}
	if p, err := (*KeyRing)(nil).Decrypt("kid1:ES256", string(plain), true); err != nil || !bytes.Equal(p, plain) {
		t.Fatalf("expected plaintext allowed in dev mode: %q %v", p, err)
	}

	// Invalid keys rejected.
	for _, bad := range []string{"short", "k1:short", "bad id:" + k1, "k1:" + k1 + ",k1:" + k2, k1 + "," + k2} {
		if _, err := ParseKeyRing(bad); err == nil {
			t.Fatalf("expected ParseKeyRing(%q) to fail", bad)
		}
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
