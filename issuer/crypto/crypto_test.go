package crypto

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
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
	sem := currentArgonSem()
	for range cap(sem) {
		sem <- struct{}{}
	}
	defer func() {
		for range cap(sem) {
			<-sem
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

func TestArgon2ConcurrencyDefaultCapAndEnvParsing(t *testing.T) {
	// Default semaphore capacity must be capped at <= 4 (256 MiB max at 64 MiB/op)
	// when AUTH_ARGON2_CONCURRENCY is not overridden.
	if os.Getenv("AUTH_ARGON2_CONCURRENCY") == "" {
		if got := Argon2Concurrency(); got < 2 || got > 4 {
			t.Fatalf("default Argon2Concurrency()=%d, want in [2, 4]", got)
		}
	}

	// Cgroup-aware default: min(max(2, GOMAXPROCS), 4).
	for _, tc := range []struct {
		procs int
		want  int
	}{
		{procs: 1, want: 2},
		{procs: 2, want: 2},
		{procs: 3, want: 3},
		{procs: 4, want: 4},
		{procs: 8, want: 4},
		{procs: 32, want: 4},
		{procs: 128, want: 4},
	} {
		got, err := parseArgon2Concurrency("", tc.procs)
		if err != nil || got != tc.want {
			t.Fatalf("parseArgon2Concurrency(\"\", %d) = (%d, %v), want (%d, nil)", tc.procs, got, err, tc.want)
		}
	}

	// Default ParseArgon2Concurrency("") always stays <= 4 regardless of host CPU count.
	def, err := ParseArgon2Concurrency("")
	if err != nil || def < 2 || def > 4 {
		t.Fatalf("ParseArgon2Concurrency(\"\") = (%d, %v), want in [2, 4]", def, err)
	}

	// Valid AUTH_ARGON2_CONCURRENCY overrides in 1..64.
	for _, tc := range []struct {
		raw  string
		want int
	}{
		{"1", 1},
		{"2", 2},
		{" 8 ", 8},
		{"64", 64},
	} {
		got, err := ParseArgon2Concurrency(tc.raw)
		if err != nil || got != tc.want {
			t.Fatalf("ParseArgon2Concurrency(%q) = (%d, %v), want (%d, nil)", tc.raw, got, err, tc.want)
		}
	}

	// Out-of-range or malformed AUTH_ARGON2_CONCURRENCY values are rejected.
	for _, bad := range []string{"0", "-1", "65", "1000", "abc", "4.5"} {
		if got, err := ParseArgon2Concurrency(bad); err == nil {
			t.Fatalf("ParseArgon2Concurrency(%q) = %d, want error", bad, got)
		}
	}

	// defaultArgonSemSize falls back to cgroup-aware default (<= 4) on invalid env.
	t.Setenv("AUTH_ARGON2_CONCURRENCY", "999")
	if got := defaultArgonSemSize(); got < 2 || got > 4 {
		t.Fatalf("defaultArgonSemSize() with invalid env = %d, want in [2, 4]", got)
	}
	t.Setenv("AUTH_ARGON2_CONCURRENCY", "6")
	if got := defaultArgonSemSize(); got != 6 {
		t.Fatalf("defaultArgonSemSize() with valid env = %d, want 6", got)
	}
}

func TestSetArgon2Concurrency(t *testing.T) {
	orig := Argon2Concurrency()
	t.Cleanup(func() { _ = SetArgon2Concurrency(orig) })

	// Out-of-range values are rejected without mutating the active semaphore.
	for _, bad := range []int{-1, 0, 65, 1000} {
		if err := SetArgon2Concurrency(bad); err == nil {
			t.Fatalf("SetArgon2Concurrency(%d) = nil, want error", bad)
		}
	}
	if got := Argon2Concurrency(); got != orig {
		t.Fatalf("Argon2Concurrency mutated after invalid calls: got %d, want %d", got, orig)
	}

	// Acquire a slot before resizing to verify release returns cleanly to the old semaphore.
	releaseOld, err := acquireArgonSlot(context.Background())
	if err != nil {
		t.Fatalf("acquireArgonSlot: %v", err)
	}
	if err := SetArgon2Concurrency(6); err != nil {
		t.Fatalf("SetArgon2Concurrency(6): %v", err)
	}
	if got := Argon2Concurrency(); got != 6 {
		t.Fatalf("Argon2Concurrency() = %d, want 6", got)
	}
	releaseOld()

	// New semaphore capacity is active and usable.
	if _, err := HashPassword("resize-check-pass"); err != nil {
		t.Fatalf("HashPassword after resize: %v", err)
	}
}
