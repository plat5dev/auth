package db

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Schema is the dedicated PostgreSQL schema owned by the auth service.
const Schema = "users"

var schemaNameRe = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

// Connect opens a pgxpool targeting the default auth schema (`users`).
func Connect(ctx context.Context, dsn string) (*pgxpool.Pool, error) {
	return ConnectSchema(ctx, dsn, Schema)
}

// ConnectSchema opens a pgxpool pinned to the specified PostgreSQL schema via search_path.
func ConnectSchema(ctx context.Context, dsn, schema string) (*pgxpool.Pool, error) {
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
	cfg.MaxConns = 10
	cfg.MaxConnIdleTime = 20 * time.Second
	cfg.ConnConfig.ConnectTimeout = 10 * time.Second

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
