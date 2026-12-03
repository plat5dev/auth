package crypto

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"runtime"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

const (
	MinPasswordLength = 8
	MaxPasswordLength = 512

	argonTime    uint32 = 2
	argonMemory  uint32 = 64 * 1024 // 64 MiB
	argonThreads uint8  = 1
	argonKeyLen  uint32 = 32
	argonSaltLen        = 16
)

var (
	pkceChallengeRe = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	pkceVerifierRe  = regexp.MustCompile(`^[A-Za-z0-9\-._~]{43,128}$`)

	// argonSem bounds concurrent Argon2id derivations (64 MiB each) to prevent
	// OOM under bursty sign-in/registration traffic (A4-3).
	argonSem = make(chan struct{}, max(2, runtime.NumCPU()))
)

func acquireArgonSlot(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case argonSem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func releaseArgonSlot() {
	<-argonSem
}

// HashPassword hashes a password with Argon2id in standard PHC string format.
func HashPassword(password string) (string, error) {
	return HashPasswordContext(context.Background(), password)
}

// HashPasswordContext hashes a password with Argon2id while bounding concurrency
// and respecting context cancellation while waiting for a slot.
func HashPasswordContext(ctx context.Context, password string) (string, error) {
	if err := acquireArgonSlot(ctx); err != nil {
		return "", fmt.Errorf("hash password: %w", err)
	}
	defer releaseArgonSlot()

	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate salt: %w", err)
	}
	hash := argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	return fmt.Sprintf(
		"$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version,
		argonMemory,
		argonTime,
		argonThreads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(hash),
	), nil
}

// VerifyPassword verifies a plaintext password against a PHC-formatted Argon2id hash.
func VerifyPassword(password, encoded string) bool {
	ok, _ := VerifyPasswordContext(context.Background(), password, encoded)
	return ok
}

// VerifyPasswordContext verifies a plaintext password against a PHC-formatted
// Argon2id hash, bounding concurrency and returning ctx.Err() if cancelled while queued.
func VerifyPasswordContext(ctx context.Context, password, encoded string) (bool, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return false, nil
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return false, nil
	}
	var memory, timeCost uint32
	var threads uint8
	if err := parseArgonParams(parts[3], &memory, &timeCost, &threads); err != nil {
		return false, nil
	}
	// Cap stored parameters against abusive memory/time values if corrupted.
	if memory > 256*1024 || timeCost > 16 || threads > 8 {
		return false, nil
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) == 0 {
		return false, nil
	}
	expected, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(expected) == 0 {
		return false, nil
	}
	if err := acquireArgonSlot(ctx); err != nil {
		return false, err
	}
	defer releaseArgonSlot()

	actual := argon2.IDKey([]byte(password), salt, timeCost, memory, threads, uint32(len(expected)))
	return subtle.ConstantTimeCompare(actual, expected) == 1, nil
}

func parseArgonParams(raw string, memory, timeCost *uint32, threads *uint8) error {
	var hasM, hasT, hasP bool
	for _, kv := range strings.Split(raw, ",") {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			return errors.New("bad param")
		}
		n, err := strconv.ParseUint(v, 10, 32)
		if err != nil || n == 0 {
			return errors.New("bad value")
		}
		switch k {
		case "m":
			*memory = uint32(n)
			hasM = true
		case "t":
			*timeCost = uint32(n)
			hasT = true
		case "p":
			if n > 255 {
				return errors.New("threads overflow")
			}
			*threads = uint8(n)
			hasP = true
		default:
			return errors.New("unknown param")
		}
	}
	if !hasM || !hasT || !hasP {
		return errors.New("missing params")
	}
	return nil
}

// RandomToken returns a cryptographically random base64url (unpadded) string.
func RandomToken(byteLen int) (string, error) {
	b := make([]byte, byteLen)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("random bytes: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// SHA256Hex returns the lowercase hex SHA-256 digest of s.
func SHA256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// GenerateSixDigitCode returns a cryptographically random 6-digit code ("000000"-"999999").
func GenerateSixDigitCode() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		return "", fmt.Errorf("generate code: %w", err)
	}
	return fmt.Sprintf("%06d", n.Int64()), nil
}

// ConstantTimeEqual compares two strings in constant time via SHA-256 digests so lengths never leak.
func ConstantTimeEqual(a, b string) bool {
	ha := sha256.Sum256([]byte(a))
	hb := sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(ha[:], hb[:]) == 1
}

// IsValidPKCEChallenge validates a 43-character base64url S256 PKCE code_challenge (RFC 7636).
func IsValidPKCEChallenge(challenge string) bool {
	return pkceChallengeRe.MatchString(challenge)
}

// VerifyPKCES256 verifies a PKCE S256 code_verifier against its stored code_challenge.
func VerifyPKCES256(verifier, challenge string) bool {
	if !pkceVerifierRe.MatchString(verifier) || !pkceChallengeRe.MatchString(challenge) {
		return false
	}
	sum := sha256.Sum256([]byte(verifier))
	computed := base64.RawURLEncoding.EncodeToString(sum[:])
	return ConstantTimeEqual(computed, challenge)
}
