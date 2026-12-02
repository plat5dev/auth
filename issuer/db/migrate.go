package db

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// DefaultAppRole is the least-privilege runtime Postgres role granted by `auth migrate`.
const DefaultAppRole = "auth_app"

const migrateLockSpace int32 = 0x706c6174 // "plat"

//go:embed migrations/*.sql
var migrationFS embed.FS

var roleNameRe = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)

// ErrBadAppRole reports that `auth serve` connected with an unsuitable DB role.
var ErrBadAppRole = errors.New("unsuitable database role for auth serve")

// LatestVersion returns the newest embedded migration version.
func LatestVersion() string {
	files, err := migrationFiles()
	if err != nil || len(files) == 0 {
		return ""
	}
	return strings.TrimSuffix(files[len(files)-1], ".sql")
}

func migrationFiles() ([]string, error) {
	entries, err := migrationFS.ReadDir("migrations")
	if err != nil {
		return nil, fmt.Errorf("read migrations: %w", err)
	}
	var versions []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		versions = append(versions, e.Name())
	}
	sort.Strings(versions)
	return versions, nil
}

// Migrate applies migrations as the schema owner and grants appRole exact
// least-privilege runtime DML access (no DDL, no schema ownership).
func Migrate(ctx context.Context, pool *pgxpool.Pool, appRole string) error {
	if appRole == "" {
		appRole = DefaultAppRole
	}
	if !roleNameRe.MatchString(appRole) {
		return fmt.Errorf("APP_ROLE %q is not a plain lowercase role name", appRole)
	}
	var me string
	var roleExists bool
	if err := pool.QueryRow(ctx,
		`SELECT current_user, EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)`,
		appRole,
	).Scan(&me, &roleExists); err != nil {
		return err
	}
	if me == appRole {
		return errors.New("APP_ROLE must not be the role migrate runs as")
	}
	if !roleExists {
		return fmt.Errorf("role %q does not exist; the deployment creates the app role", appRole)
	}
	return migrateSchema(ctx, pool, Schema, appRole)
}

// MigrateSchema applies migrations to schema without role grants; used by
// schema-isolated tests.
func MigrateSchema(ctx context.Context, pool *pgxpool.Pool, schema string) error {
	return migrateSchema(ctx, pool, schema, "")
}

func migrateSchema(ctx context.Context, pool *pgxpool.Pool, schema, appRole string) error {
	if !schemaNameRe.MatchString(schema) {
		return fmt.Errorf("invalid schema name %q", schema)
	}
	quoted := pgx.Identifier{schema}.Sanitize()

	conn, err := pool.Acquire(ctx)
	if err != nil {
		return fmt.Errorf("acquire migration connection: %w", err)
	}
	defer conn.Release()

	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock($1, hashtext($2))`, migrateLockSpace, schema); err != nil {
		return fmt.Errorf("lock migrations for schema %s: %w", schema, err)
	}
	defer func() {
		unlockCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := conn.Exec(unlockCtx, `SELECT pg_advisory_unlock($1, hashtext($2))`, migrateLockSpace, schema); err != nil {
			_ = conn.Conn().Close(unlockCtx)
		}
	}()

	var schemaExists bool
	if err := conn.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = $1)`, schema).Scan(&schemaExists); err != nil {
		return fmt.Errorf("check schema %s: %w", schema, err)
	}
	if !schemaExists {
		if _, err := conn.Exec(ctx, "CREATE SCHEMA "+quoted); err != nil {
			return fmt.Errorf("create schema %s: %w", schema, err)
		}
	}
	migrations := quoted + ".schema_migrations"
	if _, err := conn.Exec(ctx, `
		CREATE TABLE IF NOT EXISTS `+migrations+` (
			version TEXT PRIMARY KEY,
			applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
		)
	`); err != nil {
		return fmt.Errorf("create schema_migrations: %w", err)
	}

	versions, err := migrationFiles()
	if err != nil {
		return err
	}
	if err := refuseUnknown(ctx, conn, migrations, versions); err != nil {
		return err
	}

	for _, name := range versions {
		version := strings.TrimSuffix(name, ".sql")
		var exists bool
		if err := conn.QueryRow(ctx,
			`SELECT EXISTS(SELECT 1 FROM `+migrations+` WHERE version = $1)`, version,
		).Scan(&exists); err != nil {
			return fmt.Errorf("check migration %s: %w", version, err)
		}
		if exists {
			continue
		}

		body, err := migrationFS.ReadFile(path.Join("migrations", name))
		if err != nil {
			return fmt.Errorf("read migration %s: %w", name, err)
		}

		tx, err := conn.Begin(ctx)
		if err != nil {
			return fmt.Errorf("begin migration %s: %w", version, err)
		}

		if _, err := tx.Exec(ctx, "SET LOCAL search_path TO "+quoted); err != nil {
			_ = tx.Rollback(ctx)
			return fmt.Errorf("set migration search_path %s: %w", version, err)
		}

		if _, err := tx.Exec(ctx, string(body)); err != nil {
			_ = tx.Rollback(ctx)
			return fmt.Errorf("apply migration %s: %w", version, err)
		}
		if _, err := tx.Exec(ctx,
			`INSERT INTO `+migrations+` (version) VALUES ($1)`, version,
		); err != nil {
			_ = tx.Rollback(ctx)
			return fmt.Errorf("record migration %s: %w", version, err)
		}
		if err := tx.Commit(ctx); err != nil {
			return fmt.Errorf("commit migration %s: %w", version, err)
		}
	}

	if appRole != "" {
		if err := grantAppRole(ctx, conn, quoted, appRole); err != nil {
			return err
		}
	}
	return nil
}

func grantAppRole(ctx context.Context, conn *pgxpool.Conn, quotedSchema, appRole string) error {
	role := pgx.Identifier{appRole}.Sanitize()
	crudTables := []string{
		"users",
		"user_identities",
		"password_credentials",
		"signing_keys",
		"auth_sessions",
		"auth_codes",
		"refresh_token_families",
		"refresh_tokens",
		"verification_codes",
		"auth_invites",
	}
	grants := []string{
		"REVOKE ALL ON SCHEMA " + quotedSchema + " FROM " + role,
		"REVOKE ALL ON ALL TABLES IN SCHEMA " + quotedSchema + " FROM " + role,
		"REVOKE ALL ON ALL SEQUENCES IN SCHEMA " + quotedSchema + " FROM " + role,
		"GRANT USAGE ON SCHEMA " + quotedSchema + " TO " + role,
		"GRANT SELECT ON " + quotedSchema + ".schema_migrations TO " + role,
	}
	for _, tbl := range crudTables {
		grants = append(grants, "GRANT SELECT, INSERT, UPDATE, DELETE ON "+quotedSchema+"."+tbl+" TO "+role)
	}
	return pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		for _, g := range grants {
			if _, err := tx.Exec(ctx, g); err != nil {
				return fmt.Errorf("%s: %w", g, err)
			}
		}
		return nil
	})
}

// CheckAppRole refuses to start `auth serve` if the connected role is a
// superuser, owns schema `users`, can create objects in the schema, or lacks
// required runtime DML privileges.
func CheckAppRole(ctx context.Context, pool *pgxpool.Pool) error {
	var table *string
	if err := pool.QueryRow(ctx, `SELECT to_regclass('users.users')::text`).Scan(&table); err != nil {
		return err
	}
	if table == nil {
		return errors.New("users.users does not exist; run auth migrate first")
	}
	var applied bool
	if err := pool.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM users.schema_migrations WHERE version = $1)`,
		LatestVersion(),
	).Scan(&applied); err != nil {
		return fmt.Errorf("%w: cannot read users.schema_migrations; run auth migrate with APP_ROLE set to this role: %v", ErrBadAppRole, err)
	}
	if !applied {
		return fmt.Errorf("migration %s is not applied; run auth migrate first", LatestVersion())
	}

	var me string
	var isSuper, ownsSchema, canCreate, hasDML bool
	if err := pool.QueryRow(ctx, `
		SELECT current_user,
			r.rolsuper,
			pg_has_role(current_user, n.nspowner, 'MEMBER'),
			has_schema_privilege('users', 'CREATE'),
			(has_table_privilege('users.users', 'SELECT')
				AND has_table_privilege('users.users', 'INSERT')
				AND has_table_privilege('users.signing_keys', 'SELECT')
				AND has_table_privilege('users.signing_keys', 'INSERT')
				AND has_table_privilege('users.refresh_tokens', 'UPDATE')
				AND has_table_privilege('users.auth_sessions', 'DELETE'))
		FROM pg_roles r
		JOIN pg_namespace n ON n.nspname = 'users'
		WHERE r.rolname = current_user
	`).Scan(&me, &isSuper, &ownsSchema, &canCreate, &hasDML); err != nil {
		return err
	}
	if isSuper || ownsSchema || canCreate {
		return fmt.Errorf("%w: role %q holds elevated or DDL privileges on schema users; run serve as the least-privilege app role", ErrBadAppRole, me)
	}
	if !hasDML {
		return fmt.Errorf("%w: role %q lacks required users privileges; run auth migrate with APP_ROLE=%s", ErrBadAppRole, me, me)
	}
	return nil
}

func refuseUnknown(ctx context.Context, conn *pgxpool.Conn, migrations string, files []string) error {
	known := make(map[string]bool, len(files))
	for _, name := range files {
		known[strings.TrimSuffix(name, ".sql")] = true
	}
	rows, err := conn.Query(ctx, `SELECT version FROM `+migrations+` ORDER BY version`)
	if err != nil {
		return fmt.Errorf("read schema_migrations: %w", err)
	}
	applied, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("read schema_migrations: %w", err)
	}
	for _, v := range applied {
		if !known[v] {
			return fmt.Errorf("schema has migration %q that this build doesn't know; drop the schema or use a fresh database", v)
		}
	}
	return nil
}
