package keys

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

func TestSignAndVerifyAccessAndIDTokens(t *testing.T) {
	ctx := context.Background()
	ks := NewMemorySigningKeyStore()
	key, err := ks.ActiveKey(ctx)
	if err != nil {
		t.Fatalf("ActiveKey: %v", err)
	}
	jwks, err := ks.PublicJWKS(ctx)
	if err != nil {
		t.Fatalf("PublicJWKS: %v", err)
	}
	if len(jwks.Keys) != 1 || !jwks.Keys[0].IsPublic() {
		t.Fatalf("expected 1 public key, got %+v", jwks.Keys)
	}
	rawJWK, _ := json.Marshal(jwks.Keys[0])
	var jwkMap map[string]any
	_ = json.Unmarshal(rawJWK, &jwkMap)
	if _, hasPrivate := jwkMap["d"]; hasPrivate {
		t.Fatal("public JWK leaked private parameter d")
	}

	at, err := SignAccessToken(AccessTokenInput{
		Key:      key,
		Issuer:   "https://auth.example.com",
		Subject:  "01ARZ3NDEKTSV4RRFFQ69G5FAV",
		Audience: "https://api.example.com",
		Email:    "alice@example.com",
	})
	if err != nil {
		t.Fatalf("SignAccessToken: %v", err)
	}
	verified, err := ks.VerifyAccessToken(ctx, at, "https://auth.example.com")
	if err != nil {
		t.Fatalf("VerifyAccessToken: %v", err)
	}
	if verified.Subject != "01ARZ3NDEKTSV4RRFFQ69G5FAV" || verified.Email != "alice@example.com" || !verified.EmailVerified {
		t.Fatalf("unexpected verified claims: %+v", verified)
	}
	if _, err := ks.VerifyAccessToken(ctx, at, "https://other.example.com"); err == nil {
		t.Fatal("expected issuer mismatch to fail")
	}

	idTok, err := SignIDToken(IDTokenInput{
		Key:      key,
		Issuer:   "https://auth.example.com",
		Subject:  "01ARZ3NDEKTSV4RRFFQ69G5FAV",
		ClientID: "web-app",
		Nonce:    "nonce-123",
		Email:    "alice@example.com",
	})
	if err != nil {
		t.Fatalf("SignIDToken: %v", err)
	}
	parsed, err := jwt.ParseSigned(idTok, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatalf("ParseSigned id_token: %v", err)
	}
	var claims map[string]any
	if err := parsed.Claims(jwks.Keys[0].Public(), &claims); err != nil {
		t.Fatalf("verify id_token: %v", err)
	}
	if claims["aud"] != "web-app" || claims["nonce"] != "nonce-123" || claims["email"] != "alice@example.com" || claims["email_verified"] != true {
		t.Fatalf("unexpected id_token claims: %+v", claims)
	}

	expired, err := SignAccessToken(AccessTokenInput{
		Key:        key,
		Issuer:     "https://auth.example.com",
		Subject:    "01ARZ3NDEKTSV4RRFFQ69G5FAV",
		Audience:   "plat5",
		TTLSeconds: 10,
		Now:        time.Now().Add(-5 * time.Minute),
	})
	if err != nil {
		t.Fatalf("SignAccessToken expired: %v", err)
	}
	if _, err := ks.VerifyAccessToken(ctx, expired, "https://auth.example.com"); err == nil {
		t.Fatal("expected expired token to fail verification")
	}
}
