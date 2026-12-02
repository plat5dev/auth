package store

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/oklog/ulid/v2"
	"github.com/plat5dev/auth/crypto"
	"github.com/plat5dev/auth/db"
)

func testPostgresStore(t *testing.T) *PostgresStore {
	t.Helper()
	dsn := strings.TrimSpace(os.Getenv("AUTH_TEST_DATABASE_URL"))
	if dsn == "" {
		t.Skip("AUTH_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	schema := "test_auth_" + strings.ToLower(ulid.Make().String()[:10])
	pool, err := db.ConnectSchema(ctx, dsn, schema)
	if err != nil {
		t.Fatalf("ConnectSchema: %v", err)
	}
	if err := db.MigrateSchema(ctx, pool, schema); err != nil {
		pool.Close()
		t.Fatalf("MigrateSchema: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), fmt.Sprintf("DROP SCHEMA IF EXISTS %s CASCADE", schema))
		pool.Close()
	})
	return NewPostgresStore(pool)
}

func TestPostgresRefreshRotationAndReplayRevocation(t *testing.T) {
	s := testPostgresStore(t)
	ctx := context.Background()

	hash, err := crypto.HashPassword("password123")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if err := s.SetPassword(ctx, "alice@example.com", hash); err != nil {
		t.Fatalf("SetPassword: %v", err)
	}
	uid, err := s.GetOrCreateUser(ctx, "password", "alice@example.com")
	if err != nil {
		t.Fatalf("GetOrCreateUser: %v", err)
	}

	famID := ulid.Make().String()
	t1 := crypto.SHA256Hex("rt-1")
	t2 := crypto.SHA256Hex("rt-2")
	t3 := crypto.SHA256Hex("rt-3")

	if err := s.CreateRefreshToken(ctx, RefreshToken{
		TokenHash: t1,
		FamilyID:  famID,
		UserID:    uid,
		Email:     "alice@example.com",
		ClientID:  "plat5",
		Scope:     "openid email",
		ExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatalf("CreateRefreshToken: %v", err)
	}

	res1, err := s.RotateRefreshToken(ctx, RotateInput{
		TokenHash:     t1,
		NextTokenHash: t2,
		NextExpiresAt: time.Now().Add(time.Hour),
		ClientID:      "plat5",
	})
	if err != nil || res1.Status != RotateOK || res1.Record.Scope != "openid email" {
		t.Fatalf("first rotation failed: %+v, err=%v", res1, err)
	}

	// Replay of t1 must revoke the entire family (including t2).
	replay, err := s.RotateRefreshToken(ctx, RotateInput{
		TokenHash:     t1,
		NextTokenHash: t3,
		NextExpiresAt: time.Now().Add(time.Hour),
		ClientID:      "plat5",
	})
	if err != nil || replay.Status != RotateReused {
		t.Fatalf("expected RotateReused on replay, got %+v, err=%v", replay, err)
	}

	// Now t2 must also be rejected as reused/revoked.
	afterReplay, err := s.RotateRefreshToken(ctx, RotateInput{
		TokenHash:     t2,
		NextTokenHash: crypto.SHA256Hex("rt-4"),
		NextExpiresAt: time.Now().Add(time.Hour),
		ClientID:      "plat5",
	})
	if err != nil || afterReplay.Status != RotateReused {
		t.Fatalf("expected descendant t2 to be revoked after replay, got %+v, err=%v", afterReplay, err)
	}
}
