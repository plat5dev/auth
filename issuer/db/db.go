package db

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Schema is the dedicated PostgreSQL schema owned by the auth service.
const Schema = "users"

const (
	defaultMaxConns                  = 10
	defaultStatementTimeout          = "15s"
	defaultIdleInTransactionTimeout  = "5s"
)

var schemaNameRe = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

// Connect opens a runtime pgxpool targeting the default auth schema (`users`)
// with bounded statement and idle-in-transaction timeouts.
func Connect(ctx context.Context, dsn string) (*pgxpool.Pool, error) {
	return ConnectSchema(ctx, dsn, Schema)
}

// ConnectForMigration opens a pgxpool targeting the default auth schema without
// statement_timeout so long DDL/index migrations are never aborted (B-1).
func ConnectForMigration(ctx context.Context, dsn string) (*pgxpool.Pool, error) {
	return connectSchema(ctx, dsn, Schema, false)
}

// ConnectSchema opens a runtime pgxpool pinned to schema via search_path.
func ConnectSchema(ctx context.Context, dsn, schema string) (*pgxpool.Pool, error) {
	return connectSchema(ctx, dsn, schema, true)
}

func connectSchema(ctx context.Context, dsn, schema string, applyRuntimeTimeouts bool) (*pgxpool.Pool, error) {
	if strings.TrimSpace(dsn) == "" {
		return nil, fmt.Errorf("DATABASE_URL must be set")
	}
	if !schemaNameRe.MatchString(schema) {
		return nil, fmt.Errorf("invalid schema name %q", schema)
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("parse DATABASE_URL: %w", err)
	}
	if cfg.ConnConfig.RuntimeParams == nil {
		cfg.ConnConfig.RuntimeParams = make(map[string]string)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	if applyRuntimeTimeouts {
		if _, ok := cfg.ConnConfig.RuntimeParams["statement_timeout"]; !ok {
			cfg.ConnConfig.RuntimeParams["statement_timeout"] = defaultStatementTimeout
		}
		if _, ok := cfg.ConnConfig.RuntimeParams["idle_in_transaction_session_timeout"]; !ok {
			cfg.ConnConfig.RuntimeParams["idle_in_transaction_session_timeout"] = defaultIdleInTransactionTimeout
		}
	}
	if !hasPoolParam(dsn, "pool_max_conns") {
		cfg.MaxConns = defaultMaxConns
	}
	if !hasPoolParam(dsn, "pool_max_conn_idle_time") {
		cfg.MaxConnIdleTime = 20 * time.Second
	}
	if cfg.ConnConfig.ConnectTimeout == 0 {
		cfg.ConnConfig.ConnectTimeout = 10 * time.Second
	}

	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("create pool: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping database: %w", err)
	}
	return pool, nil
}

func hasPoolParam(dsn, key string) bool {
	if u, err := url.Parse(dsn); err == nil && u.RawQuery != "" {
		if u.Query().Has(key) {
			return true
		}
	}
	return strings.Contains(dsn, key+"=")
}

// TestDatabaseURL returns AUTH_TEST_DATABASE_URL, falling back to TEST_DATABASE_URL (D-5).
// When CI=true and neither is set, it fails the test immediately instead of skipping (Q-3).
func TestDatabaseURL(t testing.TB) string {
	t.Helper()
	if dsn := strings.TrimSpace(os.Getenv("AUTH_TEST_DATABASE_URL")); dsn != "" {
		return dsn
	}
	if dsn := strings.TrimSpace(os.Getenv("TEST_DATABASE_URL")); dsn != "" {
		return dsn
	}
	if strings.EqualFold(strings.TrimSpace(os.Getenv("CI")), "true") {
		t.Fatal("AUTH_TEST_DATABASE_URL or TEST_DATABASE_URL must be set when CI=true")
	}
	t.Skip("AUTH_TEST_DATABASE_URL / TEST_DATABASE_URL not set")
	return ""
}

// EnvTestDatabaseURL resolves AUTH_TEST_DATABASE_URL then TEST_DATABASE_URL for TestMain.
func EnvTestDatabaseURL() string {
	if dsn := strings.TrimSpace(os.Getenv("AUTH_TEST_DATABASE_URL")); dsn != "" {
		return dsn
	}
	return strings.TrimSpace(os.Getenv("TEST_DATABASE_URL"))
}

// TruncateSchema truncates all runtime tables in schema between tests (Q-2).
func TruncateSchema(ctx context.Context, pool *pgxpool.Pool, schema string) error {
	if !schemaNameRe.MatchString(schema) {
		return fmt.Errorf("invalid schema name %q", schema)
	}
	q := pgx.Identifier{schema}.Sanitize()
	tables := []string{
		"verification_codes",
		"auth_codes",
		"auth_sessions",
		"refresh_tokens",
		"refresh_token_families",
		"auth_invites",
		"password_credentials",
		"user_identities",
		"signing_keys",
		"users",
	}
	qualified := make([]string, len(tables))
	for i, tbl := range tables {
		qualified[i] = q + "." + tbl
	}
	_, err := pool.Exec(ctx, "TRUNCATE "+strings.Join(qualified, ", ")+" RESTART IDENTITY CASCADE")
	return err
}
