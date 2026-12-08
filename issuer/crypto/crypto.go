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
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"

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

	minArgonConcurrency        = 1
	maxArgonConcurrency        = 64
	defaultMaxArgonConcurrency = 4
)

var (
	pkceChallengeRe = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	pkceVerifierRe  = regexp.MustCompile(`^[A-Za-z0-9\-._~]{43,128}$`)

	// argonSem bounds concurrent Argon2id derivations (64 MiB each) to prevent
	// OOM under bursty sign-in/registration traffic (A4-3).
	// Defaults to min(max(2, GOMAXPROCS), 4) (<= 256 MiB peak) and may be
	// overridden via AUTH_ARGON2_CONCURRENCY (1..64) or SetArgon2Concurrency.
	argonSem atomic.Pointer[chan struct{}]
)

func init() {
	sem := make(chan struct{}, defaultArgonSemSize())
	argonSem.Store(&sem)
}

func currentArgonSem() chan struct{} {
	return *argonSem.Load()
}

// SetArgon2Concurrency replaces the global Argon2id concurrency semaphore with
// capacity n (valid range 1..64). Callers that already acquired a slot release
// back to the semaphore instance they acquired.
func SetArgon2Concurrency(n int) error {
	if n < minArgonConcurrency || n > maxArgonConcurrency {
		return fmt.Errorf("invalid AUTH_ARGON2_CONCURRENCY %d: must be an integer between %d and %d", n, minArgonConcurrency, maxArgonConcurrency)
	}
	sem := make(chan struct{}, n)
	argonSem.Store(&sem)
	return nil
}

// Argon2Concurrency returns the currently configured Argon2id concurrency cap.
func Argon2Concurrency() int {
	return cap(currentArgonSem())
}

func defaultArgonSemSize() int {
	n, err := ParseArgon2Concurrency(os.Getenv("AUTH_ARGON2_CONCURRENCY"))
	if err != nil {
		return defaultArgonConcurrency(runtime.GOMAXPROCS(0))
	}
	return n
}

func defaultArgonConcurrency(procs int) int {
	return min(max(2, procs), defaultMaxArgonConcurrency)
}

// ParseArgon2Concurrency parses an optional AUTH_ARGON2_CONCURRENCY override
// (1..64). When raw is empty, it returns the cgroup-aware default
// min(max(2, runtime.GOMAXPROCS(0)), 4) (at most 256 MiB peak).
func ParseArgon2Concurrency(raw string) (int, error) {
	return parseArgon2Concurrency(raw, runtime.GOMAXPROCS(0))
}

func parseArgon2Concurrency(raw string, procs int) (int, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return defaultArgonConcurrency(procs), nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < minArgonConcurrency || n > maxArgonConcurrency {
		return 0, fmt.Errorf("invalid AUTH_ARGON2_CONCURRENCY %q: must be an integer between %d and %d", v, minArgonConcurrency, maxArgonConcurrency)
	}
	return n, nil
}

func acquireArgonSlot(ctx context.Context) (func(), error) {
	if ctx == nil {
		ctx = context.Background()
	}
	sem := currentArgonSem()
	select {
	case sem <- struct{}{}:
		return func() { <-sem }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// HashPassword hashes a password with Argon2id in standard PHC string format.
func HashPassword(password string) (string, error) {
	return HashPasswordContext(context.Background(), password)
}

// HashPasswordContext hashes a password with Argon2id while bounding concurrency
// and respecting context cancellation while waiting for a slot.
func HashPasswordContext(ctx context.Context, password string) (string, error) {
	release, err := acquireArgonSlot(ctx)
	if err != nil {
		return "", fmt.Errorf("hash password: %w", err)
	}
	defer release()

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
	release, err := acquireArgonSlot(ctx)
	if err != nil {
		return false, err
	}
	defer release()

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
