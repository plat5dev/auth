package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

const envelopePrefix = "enc:v1:"

var kekIDRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,32}$`)

// KeyRing performs AES-256-GCM envelope encryption for signing key material (S-4).
// The first configured key is used for new encryptions; all configured keys can
// decrypt previously encrypted ciphertexts to support zero-downtime KEK rotation.
type KeyRing struct {
	primaryID string
	ciphers   map[string]cipher.AEAD
}

// ParseKeyRing parses AUTH_KEY_ENCRYPTION_KEY.
// Accepted formats:
//   - single 32-byte key (raw base64url, standard base64, or 64-char hex), assigned id "k1"
//   - comma-separated "<id>:<key>" entries (first entry is primary encryption key)
//
// Returns (nil, nil) when raw is empty/whitespace.
func ParseKeyRing(raw string) (*KeyRing, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	parts := strings.Split(trimmed, ",")
	ciphers := make(map[string]cipher.AEAD, len(parts))
	var primaryID string

	for i, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			return nil, errors.New("AUTH_KEY_ENCRYPTION_KEY: empty entry in key list")
		}
		var id, keyStr string
		if k, v, hasColon := strings.Cut(part, ":"); hasColon {
			id = strings.TrimSpace(k)
			keyStr = strings.TrimSpace(v)
			if !kekIDRe.MatchString(id) {
				return nil, fmt.Errorf("AUTH_KEY_ENCRYPTION_KEY: invalid key id %q (want 1..32 of [A-Za-z0-9._-])", id)
			}
		} else {
			if len(parts) > 1 {
				return nil, errors.New("AUTH_KEY_ENCRYPTION_KEY: multiple keys must use <id>:<key> format")
			}
			id = "k1"
			keyStr = part
		}
		if _, dup := ciphers[id]; dup {
			return nil, fmt.Errorf("AUTH_KEY_ENCRYPTION_KEY: duplicate key id %q", id)
		}
		keyBytes, err := decode32ByteKey(keyStr)
		if err != nil {
			return nil, fmt.Errorf("AUTH_KEY_ENCRYPTION_KEY[%s]: %w", id, err)
		}
		block, err := aes.NewCipher(keyBytes)
		if err != nil {
			return nil, fmt.Errorf("AUTH_KEY_ENCRYPTION_KEY[%s]: %w", id, err)
		}
		aead, err := cipher.NewGCM(block)
		if err != nil {
			return nil, fmt.Errorf("AUTH_KEY_ENCRYPTION_KEY[%s]: %w", id, err)
		}
		if i == 0 {
			primaryID = id
		}
		ciphers[id] = aead
	}
	return &KeyRing{
		primaryID: primaryID,
		ciphers:   ciphers,
	}, nil
}

func decode32ByteKey(raw string) ([]byte, error) {
	if raw == "" {
		return nil, errors.New("key material is empty")
	}
	// 64 hex chars = 32 bytes.
	if len(raw) == 64 {
		if b, err := hex.DecodeString(raw); err == nil && len(b) == 32 {
			return b, nil
		}
	}
	for _, enc := range []*base64.Encoding{
		base64.RawURLEncoding,
		base64.URLEncoding,
		base64.RawStdEncoding,
		base64.StdEncoding,
	} {
		if b, err := enc.DecodeString(raw); err == nil && len(b) == 32 {
			return b, nil
		}
	}
	return nil, errors.New("must decode to exactly 32 bytes (base64url, base64, or 64-char hex)")
}

// PrimaryID returns the identifier of the primary encryption key.
func (kr *KeyRing) PrimaryID() string {
	if kr == nil {
		return ""
	}
	return kr.primaryID
}

// IsEncrypted reports whether stored carries the versioned envelope prefix.
func IsEncrypted(stored string) bool {
	return strings.HasPrefix(stored, envelopePrefix)
}

// Encrypt seals plaintext using the primary AES-256-GCM key and binds aad.
// Output format: "enc:v1:<kek_id>:<base64url_nopad(nonce||ciphertext)>".
func (kr *KeyRing) Encrypt(aad string, plaintext []byte) (string, error) {
	if kr == nil {
		return "", errors.New("encryption key ring is not configured")
	}
	aead := kr.ciphers[kr.primaryID]
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("generate nonce: %w", err)
	}
	sealed := aead.Seal(nonce, nonce, plaintext, []byte(aad))
	return envelopePrefix + kr.primaryID + ":" + base64.RawURLEncoding.EncodeToString(sealed), nil
}

// Decrypt opens an envelope ciphertext created by Encrypt with the matching aad.
// Plaintext rows (not starting with "enc:v1:") are only accepted when allowPlaintext is true.
func (kr *KeyRing) Decrypt(aad, stored string, allowPlaintext bool) ([]byte, error) {
	if !IsEncrypted(stored) {
		if !allowPlaintext {
			return nil, errors.New("signing key row is stored unencrypted but AUTH_KEY_ENCRYPTION_KEY is required")
		}
		return []byte(stored), nil
	}
	if kr == nil {
		return nil, errors.New("signing key row is encrypted but AUTH_KEY_ENCRYPTION_KEY is not set")
	}
	rest := strings.TrimPrefix(stored, envelopePrefix)
	kekID, b64, ok := strings.Cut(rest, ":")
	if !ok || kekID == "" || b64 == "" {
		return nil, errors.New("malformed encrypted signing key envelope")
	}
	aead, ok := kr.ciphers[kekID]
	if !ok {
		return nil, fmt.Errorf("unknown AUTH_KEY_ENCRYPTION_KEY id %q", kekID)
	}
	raw, err := base64.RawURLEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("decode encrypted signing key: %w", err)
	}
	nonceSize := aead.NonceSize()
	if len(raw) < nonceSize+aead.Overhead() {
		return nil, errors.New("encrypted signing key ciphertext too short")
	}
	plain, err := aead.Open(nil, raw[:nonceSize], raw[nonceSize:], []byte(aad))
	if err != nil {
		return nil, fmt.Errorf("decrypt signing key with %q: %w", kekID, err)
	}
	return plain, nil
}
