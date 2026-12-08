package db

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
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

	// Divergent unknown migration <= latest fails closed even in non-strict mode.
	if _, err := pool.Exec(ctx, fmt.Sprintf(`INSERT INTO %s.schema_migrations (version) VALUES ('001b_divergent')`, schema)); err != nil {
		t.Fatalf("insert divergent migration: %v", err)
	}
	if err := MigrateSchemaWithOptions(ctx, pool, schema, "", MigrateOptions{Strict: false}); err == nil {
		t.Fatal("expected non-strict migrate to reject divergent history")
	}
}

func TestCheckVersionHistoryRollbackAndDivergence(t *testing.T) {
	files := []string{"001_init.sql", "002_hardening.sql", "003_invite_verification.sql"}

	// Empty DB -> ok, not ahead.
	ahead, err := checkVersionHistory(nil, files, false)
	if err != nil || len(ahead) != 0 {
		t.Fatalf("empty db: ahead=%v err=%v", ahead, err)
	}

	// Partially applied known migrations -> ok, not ahead.
	ahead, err = checkVersionHistory([]string{"001_init"}, files, false)
	if err != nil || len(ahead) != 0 {
		t.Fatalf("partial known: ahead=%v err=%v", ahead, err)
	}

	// Exact match -> ok, not ahead.
	ahead, err = checkVersionHistory([]string{"001_init", "002_hardening", "003_invite_verification"}, files, false)
	if err != nil || len(ahead) != 0 {
		t.Fatalf("same state: ahead=%v err=%v", ahead, err)
	}

	// Clean N+1 -> N rollback (all known applied + unknown strictly > latest) -> returns ahead versions, nil err.
	ahead, err = checkVersionHistory([]string{"001_init", "002_hardening", "003_invite_verification", "004_future"}, files, false)
	if err != nil || len(ahead) != 1 || ahead[0] != "004_future" {
		t.Fatalf("rollback N+1->N: ahead=%v err=%v", ahead, err)
	}

	// Same rollback in strict mode -> fails closed.
	if _, err := checkVersionHistory([]string{"001_init", "002_hardening", "003_invite_verification", "004_future"}, files, true); err == nil {
		t.Fatal("expected strict mode error when DB is ahead")
	}

	// Divergent unknown version older than latest -> fails closed even with strict=false.
	if _, err := checkVersionHistory([]string{"001_init", "001b_branch", "002_hardening", "003_invite_verification"}, files, false); err == nil {
		t.Fatal("expected error for divergent unknown migration older than latest")
	}

	// Divergent unknown version between known migrations (<= latest) -> fails closed even with strict=false.
	if _, err := checkVersionHistory([]string{"001_init", "002_hardening", "002b_hotfix", "003_invite_verification"}, files, false); err == nil {
		t.Fatal("expected error for divergent unknown migration <= latest")
	}

	// Missing known migration while carrying strictly-ahead migration -> fails closed even with strict=false.
	if _, err := checkVersionHistory([]string{"001_init", "004_future"}, files, false); err == nil {
		t.Fatal("expected error when known migrations are missing alongside ahead version")
	}

	// Missing latest known migration while carrying strictly-ahead migration -> fails closed.
	if _, err := checkVersionHistory([]string{"001_init", "002_hardening", "004_future"}, files, false); err == nil {
		t.Fatal("expected error when latest known migration is missing alongside ahead version")
	}

	// Mix of older divergent migration AND ahead migration -> fails closed.
	if _, err := checkVersionHistory([]string{"001_init", "001b_branch", "002_hardening", "003_invite_verification", "004_future"}, files, false); err == nil {
		t.Fatal("expected error when history has both divergent older and ahead unknown versions")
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
	var quotedDB string
	defer func() {
		cctx := context.Background()
		_, _ = adminPool.Exec(cctx, fmt.Sprintf("DROP SCHEMA IF EXISTS %s CASCADE", schema))
		if quotedDB != "" {
			_, _ = adminPool.Exec(cctx, fmt.Sprintf("REVOKE ALL ON DATABASE %s FROM %s, %s", quotedDB, ownerRole, appRole))
		}
		_, _ = adminPool.Exec(cctx, fmt.Sprintf("DROP ROLE IF EXISTS %s", appRole))
		_, _ = adminPool.Exec(cctx, fmt.Sprintf("DROP ROLE IF EXISTS %s", ownerRole))
		adminPool.Close()
	}()

	var dbName string
	if err := adminPool.QueryRow(ctx, `SELECT current_database()`).Scan(&dbName); err != nil {
		t.Fatalf("current_database: %v", err)
	}
	quotedDB = pgx.Identifier{dbName}.Sanitize()

	if _, err := adminPool.Exec(ctx, fmt.Sprintf("CREATE ROLE %s LOGIN PASSWORD 'pw'", ownerRole)); err != nil {
		t.Fatalf("create owner role: %v", err)
	}
	if _, err := adminPool.Exec(ctx, fmt.Sprintf("CREATE ROLE %s LOGIN PASSWORD 'pw'", appRole)); err != nil {
		t.Fatalf("create app role: %v", err)
	}
	if _, err := adminPool.Exec(ctx, fmt.Sprintf("GRANT CONNECT ON DATABASE %s TO %s, %s", quotedDB, ownerRole, appRole)); err != nil {
		t.Fatalf("grant connect on database: %v", err)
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
	// Verify appRole retains DELETE on password_credentials and user_identities
	// required by `auth user delete <email>` inside the issuer container.
	if _, err := appPool.Exec(ctx, `DELETE FROM password_credentials WHERE email = 'nobody@example.com'`); err != nil {
		t.Fatalf("expected app role DELETE on password_credentials to succeed: %v", err)
	}
	if _, err := appPool.Exec(ctx, `DELETE FROM user_identities WHERE provider = 'password' AND identifier = 'nobody@example.com'`); err != nil {
		t.Fatalf("expected app role DELETE on user_identities to succeed: %v", err)
	}

	// Escalating DELETE on signing_keys must make CheckAppRoleSchema fail closed.
	if _, err := ownerPool.Exec(ctx, fmt.Sprintf("GRANT DELETE ON %s.signing_keys TO %s", schema, appRole)); err != nil {
		t.Fatalf("grant delete: %v", err)
	}
	if err := CheckAppRoleSchema(ctx, appPool, schema); !errors.Is(err, ErrBadAppRole) {
		t.Fatalf("expected ErrBadAppRole when app role has DELETE on signing_keys, got %v", err)
	}
}

func TestEmbeddedMigrationsInclude004(t *testing.T) {
	files, err := migrationFiles()
	if err != nil {
		t.Fatalf("migrationFiles: %v", err)
	}
	want := []string{
		"001_init.sql",
		"002_hardening.sql",
		"003_invite_verification.sql",
		"004_constraints_and_indexes.sql",
	}
	for _, f := range want {
		if !slices.Contains(files, f) {
			t.Fatalf("expected embedded migration %q in %v", f, files)
		}
	}
	if !slices.IsSorted(files) {
		t.Fatalf("expected migrationFiles to be sorted: %v", files)
	}
	if got, wantLatest := LatestVersion(), strings.TrimSuffix(files[len(files)-1], ".sql"); got != wantLatest {
		t.Fatalf("LatestVersion() = %q, want %q", got, wantLatest)
	}
}

func TestMigration004NoTransactionAndSplitSQLStatements(t *testing.T) {
	body, err := migrationFS.ReadFile("migrations/004_constraints_and_indexes.sql")
	if err != nil {
		t.Fatalf("read 004 migration: %v", err)
	}
	sqlText := string(body)
	if !isNoTransactionMigration(sqlText) {
		t.Fatal("expected 004_constraints_and_indexes.sql to declare -- no-transaction")
	}

	stmts := splitSQLStatements(sqlText)
	if len(stmts) != 10 {
		t.Fatalf("expected 10 statements in 004 migration, got %d: %#v", len(stmts), stmts)
	}
	if !strings.HasPrefix(stmts[0], "DO $$") || !strings.Contains(stmts[0], "NOT VALID") || !strings.HasSuffix(stmts[0], "END $$") {
		t.Fatalf("stmt[0] unexpected: %q", stmts[0])
	}
	if !strings.Contains(stmts[1], "VALIDATE CONSTRAINT signing_keys_active_not_revoked_check") {
		t.Fatalf("stmt[1] unexpected: %q", stmts[1])
	}
	for _, idx := range []int{2, 3, 4, 5, 9} {
		if !strings.HasPrefix(stmts[idx], "CREATE INDEX CONCURRENTLY IF NOT EXISTS ") {
			t.Fatalf("stmt[%d] expected CREATE INDEX CONCURRENTLY IF NOT EXISTS, got %q", idx, stmts[idx])
		}
	}
	for _, idx := range []int{6, 7, 8} {
		if !strings.HasPrefix(stmts[idx], "DROP INDEX CONCURRENTLY IF EXISTS ") {
			t.Fatalf("stmt[%d] expected DROP INDEX CONCURRENTLY IF EXISTS, got %q", idx, stmts[idx])
		}
	}

	// Edge cases: dollar tags, nested block comments, line comments, escaped strings, double quotes, positional params.
	edgeSQL := `
		-- leading comment; ignored
		/* outer /* nested ; comment */ still comment */
		SELECT 'a;b''c;d', E'x\';y', "col;name", $1;
		DO $body$
		BEGIN
			EXECUTE $$SELECT 'nested;semi'$$;
		END $body$;
		SELECT 42 -- inline ; comment
		; -- trailing comment only
	`
	edgeStmts := splitSQLStatements(edgeSQL)
	if len(edgeStmts) != 3 {
		t.Fatalf("expected 3 edge statements, got %d: %#v", len(edgeStmts), edgeStmts)
	}
	if !strings.Contains(edgeStmts[0], `'a;b''c;d'`) || !strings.Contains(edgeStmts[0], `E'x\';y'`) || !strings.Contains(edgeStmts[0], `"col;name"`) {
		t.Fatalf("edge stmt[0] corrupted: %q", edgeStmts[0])
	}
	if !strings.HasPrefix(edgeStmts[1], "DO $body$") || !strings.HasSuffix(edgeStmts[1], "END $body$") {
		t.Fatalf("edge stmt[1] corrupted: %q", edgeStmts[1])
	}
	if !strings.HasPrefix(edgeStmts[2], "SELECT 42") {
		t.Fatalf("edge stmt[2] corrupted: %q", edgeStmts[2])
	}
}

func TestMigration004ConstraintsAndIndexes(t *testing.T) {
	dsn := TestDatabaseURL(t)
	ctx := context.Background()
	schema := "test_auth_004_" + strings.ToLower(ulid.Make().String()[:10])
	pool, err := ConnectForMigration(ctx, dsn)
	if err != nil {
		t.Fatalf("ConnectForMigration: %v", err)
	}
	defer func() {
		_, _ = pool.Exec(context.Background(), fmt.Sprintf("DROP SCHEMA IF EXISTS %s CASCADE", schema))
		pool.Close()
	}()

	if err := MigrateSchema(ctx, pool, schema); err != nil {
		t.Fatalf("MigrateSchema: %v", err)
	}
	if err := MigrateSchema(ctx, pool, schema); err != nil {
		t.Fatalf("second MigrateSchema (idempotent): %v", err)
	}

	schemaPool, err := ConnectSchema(ctx, dsn, schema)
	if err != nil {
		t.Fatalf("ConnectSchema: %v", err)
	}
	defer schemaPool.Close()

	assertCheckViolation := func(label string, err error) {
		t.Helper()
		if err == nil {
			t.Fatalf("%s: expected check violation, got nil", label)
		}
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "23514" || pgErr.ConstraintName != "signing_keys_active_not_revoked_check" {
			t.Fatalf("%s: expected SQLSTATE 23514 on signing_keys_active_not_revoked_check, got %v", label, err)
		}
	}

	// signing_keys_active_not_revoked_check: active=true with revoked_at IS NOT NULL must be rejected.
	_, err = schemaPool.Exec(ctx, `
		INSERT INTO signing_keys (kid, alg, public_jwk, private_jwk, active, revoked_at)
		VALUES ('k-bad', 'ES256', '{}'::jsonb, 'secret', true, now())
	`)
	assertCheckViolation("insert active+revoked signing key", err)

	if _, err := schemaPool.Exec(ctx, `
		INSERT INTO signing_keys (kid, alg, public_jwk, private_jwk, active, revoked_at)
		VALUES ('k-active-valid', 'ES256', '{}'::jsonb, 'secret', true, NULL)
	`); err != nil {
		t.Fatalf("insert valid active key: %v", err)
	}
	if _, err := schemaPool.Exec(ctx, `
		INSERT INTO signing_keys (kid, alg, public_jwk, private_jwk, active, revoked_at)
		VALUES ('k-revoked-valid', 'ES256', '{}'::jsonb, 'secret', false, now())
	`); err != nil {
		t.Fatalf("insert valid revoked key: %v", err)
	}

	_, err = schemaPool.Exec(ctx, `
		UPDATE signing_keys SET revoked_at = now() WHERE kid = 'k-active-valid'
	`)
	assertCheckViolation("revoke active signing key without deactivating", err)

	// Deactivate the active key first so only the CHECK constraint (not signing_keys_single_active_idx) can reject reactivation.
	if _, err := schemaPool.Exec(ctx, `
		UPDATE signing_keys SET active = false WHERE kid = 'k-active-valid'
	`); err != nil {
		t.Fatalf("deactivate active key: %v", err)
	}
	_, err = schemaPool.Exec(ctx, `
		UPDATE signing_keys SET active = true WHERE kid = 'k-revoked-valid'
	`)
	assertCheckViolation("activate revoked signing key", err)

	// Verify constraint is validated (NOT VALID + VALIDATE CONSTRAINT completed).
	var validated bool
	if err := schemaPool.QueryRow(ctx, `
		SELECT c.convalidated
		FROM pg_constraint c
		JOIN pg_class t ON t.oid = c.conrelid
		JOIN pg_namespace n ON n.oid = t.relnamespace
		WHERE n.nspname = $1
		  AND t.relname = 'signing_keys'
		  AND c.conname = 'signing_keys_active_not_revoked_check'
	`, schema).Scan(&validated); err != nil {
		t.Fatalf("query convalidated: %v", err)
	}
	if !validated {
		t.Fatal("expected signing_keys_active_not_revoked_check to be validated")
	}

	// Verify added/replaced indexes exist with expected definitions and dead indexes are dropped.
	rows, err := schemaPool.Query(ctx, `
		SELECT indexname, indexdef
		FROM pg_indexes
		WHERE schemaname = $1
	`, schema)
	if err != nil {
		t.Fatalf("query pg_indexes: %v", err)
	}
	defer rows.Close()

	indexes := make(map[string]string)
	for rows.Next() {
		var name, def string
		if err := rows.Scan(&name, &def); err != nil {
			t.Fatalf("scan pg_indexes: %v", err)
		}
		indexes[name] = def
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate pg_indexes: %v", err)
	}

	wantIndexes := map[string]string{
		"auth_codes_email_idx":          "(email)",
		"verification_codes_email_idx":  "(email)",
		"auth_invites_unused_email_idx": "used_at IS NULL",
		"auth_invites_created_at_idx":   "created_at DESC",
		"auth_invites_used_at_idx":      "used_at IS NOT NULL",
	}
	for name, substr := range wantIndexes {
		def, ok := indexes[name]
		if !ok {
			t.Fatalf("expected index %q to exist in schema %s", name, schema)
		}
		if !strings.Contains(def, substr) {
			t.Fatalf("index %q def = %q, want substring %q", name, def, substr)
		}
	}

	droppedIndexes := []string{
		"refresh_token_families_revoked_at_idx",
		"refresh_tokens_revoked_at_idx",
	}
	for _, name := range droppedIndexes {
		if def, exists := indexes[name]; exists {
			t.Fatalf("expected dead index %q to be dropped, found %q", name, def)
		}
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
