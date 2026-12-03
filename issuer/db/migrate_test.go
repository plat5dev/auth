package db

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"

	"github.com/oklog/ulid/v2"
)

func TestMigrateSchemaIdempotentAndRollbackSafety(t *testing.T) {
	dsn := TestDatabaseURL(t)
	ctx := context.Background()
	schema := "test_auth_mig_" + strings.ToLower(ulid.Make().String()[:10])
	pool, err := ConnectForMigration(ctx, dsn)
	if err != nil {
		t.Fatalf("ConnectForMigration: %v", err)
	}
	defer func() {
		_, _ = pool.Exec(context.Background(), fmt.Sprintf("DROP SCHEMA IF EXISTS %s CASCADE", schema))
		pool.Close()
	}()

	if err := MigrateSchema(ctx, pool, schema); err != nil {
		t.Fatalf("first MigrateSchema: %v", err)
	}
	if err := MigrateSchema(ctx, pool, schema); err != nil {
		t.Fatalf("second MigrateSchema (idempotent): %v", err)
	}

	// Simulate rolling back to an older binary while DB has a newer migration (B-1).
	if _, err := pool.Exec(ctx, fmt.Sprintf(`INSERT INTO %s.schema_migrations (version) VALUES ('999_future_migration')`, schema)); err != nil {
		t.Fatalf("insert future migration: %v", err)
	}
	// Non-strict mode warns and returns nil (rollback-safe).
	if err := MigrateSchemaWithOptions(ctx, pool, schema, "", MigrateOptions{Strict: false}); err != nil {
		t.Fatalf("expected rollback-safe migrate to succeed, got: %v", err)
	}
	// Strict mode refuses unknown future migrations.
	if err := MigrateSchemaWithOptions(ctx, pool, schema, "", MigrateOptions{Strict: true}); err == nil {
		t.Fatal("expected strict migrate to reject unknown future migration")
	}
}

func TestCheckAppRoleLeastPrivilegeAndAdversarialGrants(t *testing.T) {
	dsn := TestDatabaseURL(t)
	ctx := context.Background()
	suffix := strings.ToLower(ulid.Make().String()[:10])
	schema := "test_auth_role_" + suffix
	ownerRole := "test_auth_owner_" + suffix
	appRole := "test_auth_app_" + suffix

	adminPool, err := ConnectForMigration(ctx, dsn)
	if err != nil {
		t.Fatalf("admin connect: %v", err)
	}
	defer func() {
		cctx := context.Background()
		_, _ = adminPool.Exec(cctx, fmt.Sprintf("DROP SCHEMA IF EXISTS %s CASCADE", schema))
		_, _ = adminPool.Exec(cctx, fmt.Sprintf("DROP ROLE IF EXISTS %s", appRole))
		_, _ = adminPool.Exec(cctx, fmt.Sprintf("DROP ROLE IF EXISTS %s", ownerRole))
		adminPool.Close()
	}()

	if _, err := adminPool.Exec(ctx, fmt.Sprintf("CREATE ROLE %s LOGIN PASSWORD 'pw'", ownerRole)); err != nil {
		t.Fatalf("create owner role: %v", err)
	}
	if _, err := adminPool.Exec(ctx, fmt.Sprintf("CREATE ROLE %s LOGIN PASSWORD 'pw'", appRole)); err != nil {
		t.Fatalf("create app role: %v", err)
	}
	if _, err := adminPool.Exec(ctx, fmt.Sprintf("CREATE SCHEMA %s AUTHORIZATION %s", schema, ownerRole)); err != nil {
		t.Fatalf("create schema: %v", err)
	}

	replaceUser := func(rawDSN, user, pass string) string {
		u, err := url.Parse(rawDSN)
		if err != nil {
			t.Fatalf("parse dsn: %v", err)
		}
		u.User = url.UserPassword(user, pass)
		return u.String()
	}

	ownerPool, err := ConnectSchema(ctx, replaceUser(dsn, ownerRole, "pw"), schema)
	if err != nil {
		t.Fatalf("owner connect: %v", err)
	}
	defer ownerPool.Close()

	if err := MigrateSchemaWithOptions(ctx, ownerPool, schema, appRole, MigrateOptions{}); err != nil {
		t.Fatalf("migrate as owner: %v", err)
	}

	// Owner role must be rejected by CheckAppRoleSchema.
	if err := CheckAppRoleSchema(ctx, ownerPool, schema); !errors.Is(err, ErrBadAppRole) {
		t.Fatalf("expected ErrBadAppRole for owner, got %v", err)
	}

	// Least-privilege app role must pass CheckAppRoleSchema.
	appPool, err := ConnectSchema(ctx, replaceUser(dsn, appRole, "pw"), schema)
	if err != nil {
		t.Fatalf("app connect: %v", err)
	}
	defer appPool.Close()

	if err := CheckAppRoleSchema(ctx, appPool, schema); err != nil {
		t.Fatalf("expected app role to pass CheckAppRoleSchema: %v", err)
	}

	// Verify appRole cannot DELETE from users or signing_keys.
	if _, err := appPool.Exec(ctx, `DELETE FROM signing_keys`); err == nil {
		t.Fatal("expected app role DELETE on signing_keys to fail")
	}
	if _, err := appPool.Exec(ctx, `DELETE FROM users`); err == nil {
		t.Fatal("expected app role DELETE on users to fail")
	}

	// Escalating DELETE on signing_keys must make CheckAppRoleSchema fail closed.
	if _, err := ownerPool.Exec(ctx, fmt.Sprintf("GRANT DELETE ON %s.signing_keys TO %s", schema, appRole)); err != nil {
		t.Fatalf("grant delete: %v", err)
	}
	if err := CheckAppRoleSchema(ctx, appPool, schema); !errors.Is(err, ErrBadAppRole) {
		t.Fatalf("expected ErrBadAppRole when app role has DELETE on signing_keys, got %v", err)
	}
}

func TestConnectPreservesPoolMaxConns(t *testing.T) {
	dsn := TestDatabaseURL(t)
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	pool, err := ConnectSchema(context.Background(), dsn+sep+"pool_max_conns=4", Schema)
	if err != nil {
		t.Fatalf("ConnectSchema: %v", err)
	}
	defer pool.Close()
	if got := pool.Config().MaxConns; got != 4 {
		t.Fatalf("MaxConns=%d, want 4", got)
	}
}
