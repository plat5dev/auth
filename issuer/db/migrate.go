package db

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"log/slog"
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

// MigrateOptions controls migration safety behavior (B-1).
type MigrateOptions struct {
	// Strict fails when the database contains migrations newer than this binary.
	// Default false: warn and exit 0 without clobbering newer role grants (rollback-safe).
	Strict bool
	Logger *slog.Logger
}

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
// least-privilege runtime DML access (no DDL, no schema ownership, no DELETE on
// users or signing_keys).
func Migrate(ctx context.Context, pool *pgxpool.Pool, appRole string) error {
	return MigrateWithOptions(ctx, pool, appRole, MigrateOptions{})
}

// MigrateWithOptions applies migrations with explicit rollback/strict options.
func MigrateWithOptions(ctx context.Context, pool *pgxpool.Pool, appRole string, opts MigrateOptions) error {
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
	return migrateSchema(ctx, pool, Schema, appRole, opts)
}

// MigrateSchema applies migrations to schema without role grants; used by
// schema-isolated tests.
func MigrateSchema(ctx context.Context, pool *pgxpool.Pool, schema string) error {
	return migrateSchema(ctx, pool, schema, "", MigrateOptions{})
}

// MigrateSchemaWithOptions applies migrations to schema with explicit options.
func MigrateSchemaWithOptions(ctx context.Context, pool *pgxpool.Pool, schema, appRole string, opts MigrateOptions) error {
	return migrateSchema(ctx, pool, schema, appRole, opts)
}

func migrateSchema(ctx context.Context, pool *pgxpool.Pool, schema, appRole string, opts MigrateOptions) error {
	if !schemaNameRe.MatchString(schema) {
		return fmt.Errorf("invalid schema name %q", schema)
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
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
	applied, err := readAppliedVersions(ctx, conn, migrations)
	if err != nil {
		return err
	}
	ahead, err := checkVersionHistory(applied, versions, opts.Strict)
	if err != nil {
		return err
	}
	if len(ahead) > 0 {
		// B-1 rollback safety: do not fail or clobber newer role grants when rolling back to an older binary.
		logger.Warn("database schema is ahead of this binary; skipping migration and role re-grant for rollback safety",
			"schema", schema,
			"ahead_versions", strings.Join(ahead, ","),
			"latest_known", LatestVersion(),
		)
		return nil
	}

	appliedSet := make(map[string]bool, len(applied))
	for _, v := range applied {
		appliedSet[v] = true
	}

	for _, name := range versions {
		version := strings.TrimSuffix(name, ".sql")
		if appliedSet[version] {
			continue
		}

		body, err := migrationFS.ReadFile(path.Join("migrations", name))
		if err != nil {
			return fmt.Errorf("read migration %s: %w", name, err)
		}

		if isNoTransactionMigration(string(body)) {
			if err := applyNoTransaction(ctx, conn, quoted, migrations, version, string(body)); err != nil {
				return err
			}
			continue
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

func isNoTransactionMigration(sql string) bool {
	trimmed := strings.TrimSpace(sql)
	firstLine, _, _ := strings.Cut(trimmed, "\n")
	return strings.EqualFold(strings.TrimSpace(firstLine), "-- no-transaction")
}

func applyNoTransaction(ctx context.Context, conn *pgxpool.Conn, quotedSchema, migrations, version, body string) error {
	if _, err := conn.Exec(ctx, "SET search_path TO "+quotedSchema); err != nil {
		return fmt.Errorf("set search_path for %s: %w", version, err)
	}
	defer func() {
		resetCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := conn.Exec(resetCtx, "RESET search_path"); err != nil {
			_ = conn.Conn().Close(resetCtx)
		}
	}()
	// Execute each top-level statement separately so PostgreSQL does not wrap a
	// multi-statement simple query in an implicit transaction block (which would
	// reject CREATE/DROP INDEX CONCURRENTLY with SQLSTATE 25001).
	for i, stmt := range splitSQLStatements(body) {
		if _, err := conn.Exec(ctx, stmt); err != nil {
			return fmt.Errorf("apply non-transactional migration %s (statement %d): %w", version, i+1, err)
		}
	}
	if _, err := conn.Exec(ctx, `INSERT INTO `+migrations+` (version) VALUES ($1)`, version); err != nil {
		return fmt.Errorf("record migration %s: %w", version, err)
	}
	return nil
}

func isSQLIdentChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func isSQLIdentStart(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_'
}

func isSQLSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r' || b == '\n' || b == '\f'
}

func matchDollarQuoteTag(sql string, pos int) int {
	if pos >= len(sql) || sql[pos] != '$' {
		return 0
	}
	if pos+1 < len(sql) && sql[pos+1] == '$' {
		return 2
	}
	if pos+1 >= len(sql) || !isSQLIdentStart(sql[pos+1]) {
		return 0
	}
	j := pos + 2
	for j < len(sql) && isSQLIdentChar(sql[j]) {
		j++
	}
	if j < len(sql) && sql[j] == '$' {
		return j - pos + 1
	}
	return 0
}

// splitSQLStatements splits a PostgreSQL script into individual top-level
// statements delimited by ';', preserving single-quoted strings (including
// E'...' escapes), double-quoted identifiers, dollar-quoted blocks ($$...$$
// and $tag$...$tag$), single-line comments (--), and nested block comments
// (/* ... */). Comment-only or empty chunks are omitted.
func splitSQLStatements(sql string) []string {
	var stmts []string
	var buf strings.Builder
	hasCode := false

	for i := 0; i < len(sql); {
		b := sql[i]

		if b == '-' && i+1 < len(sql) && sql[i+1] == '-' {
			start := i
			i += 2
			for i < len(sql) && sql[i] != '\n' {
				i++
			}
			if i < len(sql) && sql[i] == '\n' {
				i++
			}
			if hasCode {
				buf.WriteString(sql[start:i])
			}
			continue
		}

		if b == '/' && i+1 < len(sql) && sql[i+1] == '*' {
			start := i
			i += 2
			depth := 1
			for i < len(sql) && depth > 0 {
				if sql[i] == '/' && i+1 < len(sql) && sql[i+1] == '*' {
					depth++
					i += 2
				} else if sql[i] == '*' && i+1 < len(sql) && sql[i+1] == '/' {
					depth--
					i += 2
				} else {
					i++
				}
			}
			if hasCode {
				buf.WriteString(sql[start:i])
			}
			continue
		}

		if b == '\'' {
			hasCode = true
			isEscapeStr := i > 0 && (sql[i-1] == 'E' || sql[i-1] == 'e') && (i == 1 || !isSQLIdentChar(sql[i-2]))
			start := i
			i++
			for i < len(sql) {
				if isEscapeStr && sql[i] == '\\' && i+1 < len(sql) {
					i += 2
					continue
				}
				if sql[i] == '\'' {
					if i+1 < len(sql) && sql[i+1] == '\'' {
						i += 2
						continue
					}
					i++
					break
				}
				i++
			}
			buf.WriteString(sql[start:i])
			continue
		}

		if b == '"' {
			hasCode = true
			start := i
			i++
			for i < len(sql) {
				if sql[i] == '"' {
					if i+1 < len(sql) && sql[i+1] == '"' {
						i += 2
						continue
					}
					i++
					break
				}
				i++
			}
			buf.WriteString(sql[start:i])
			continue
		}

		if b == '$' {
			if tagLen := matchDollarQuoteTag(sql, i); tagLen > 0 {
				hasCode = true
				tag := sql[i : i+tagLen]
				start := i
				i += tagLen
				if idx := strings.Index(sql[i:], tag); idx >= 0 {
					i += idx + tagLen
				} else {
					i = len(sql)
				}
				buf.WriteString(sql[start:i])
				continue
			}
		}

		if b == ';' {
			if hasCode {
				if stmt := strings.TrimSpace(buf.String()); stmt != "" {
					stmts = append(stmts, stmt)
				}
				buf.Reset()
				hasCode = false
			}
			i++
			continue
		}

		if isSQLSpace(b) {
			if hasCode {
				buf.WriteByte(b)
			}
			i++
			continue
		}

		hasCode = true
		buf.WriteByte(b)
		i++
	}

	if hasCode {
		if stmt := strings.TrimSpace(buf.String()); stmt != "" {
			stmts = append(stmts, stmt)
		}
	}
	return stmts
}

func grantAppRole(ctx context.Context, conn *pgxpool.Conn, quotedSchema, appRole string) error {
	role := pgx.Identifier{appRole}.Sanitize()
	// Runtime role NEVER receives DELETE on users or signing_keys.
	noDeleteTables := []string{
		"users",
		"signing_keys",
	}
	crudTables := []string{
		"user_identities",
		"password_credentials",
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
	for _, tbl := range noDeleteTables {
		grants = append(grants, "GRANT SELECT, INSERT, UPDATE ON "+quotedSchema+"."+tbl+" TO "+role)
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
// superuser, owns schema `users`, can create objects in the schema, can DELETE
// from `users` or `signing_keys`, or lacks required runtime DML privileges.
func CheckAppRole(ctx context.Context, pool *pgxpool.Pool) error {
	return CheckAppRoleSchema(ctx, pool, Schema)
}

// CheckAppRoleSchema checks least-privilege role invariants for a specific schema.
func CheckAppRoleSchema(ctx context.Context, pool *pgxpool.Pool, schema string) error {
	if !schemaNameRe.MatchString(schema) {
		return fmt.Errorf("invalid schema name %q", schema)
	}
	quoted := pgx.Identifier{schema}.Sanitize()

	var table *string
	if err := pool.QueryRow(ctx, `SELECT to_regclass($1)::text`, schema+".users").Scan(&table); err != nil {
		return err
	}
	if table == nil {
		return fmt.Errorf("%s.users does not exist; run auth migrate first", schema)
	}
	var applied bool
	if err := pool.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM `+quoted+`.schema_migrations WHERE version = $1)`,
		LatestVersion(),
	).Scan(&applied); err != nil {
		return fmt.Errorf("%w: cannot read %s.schema_migrations; run auth migrate with APP_ROLE set to this role: %v", ErrBadAppRole, schema, err)
	}
	if !applied {
		return fmt.Errorf("migration %s is not applied; run auth migrate first", LatestVersion())
	}

	var me string
	var isSuper, ownsSchema, canCreate, canDeleteProtected, hasDML bool
	if err := pool.QueryRow(ctx, `
		SELECT current_user,
			r.rolsuper,
			pg_has_role(current_user, n.nspowner, 'MEMBER'),
			has_schema_privilege($1, 'CREATE'),
			(has_table_privilege($1 || '.users', 'DELETE')
				OR has_table_privilege($1 || '.signing_keys', 'DELETE')),
			(has_table_privilege($1 || '.users', 'SELECT')
				AND has_table_privilege($1 || '.users', 'INSERT')
				AND has_table_privilege($1 || '.users', 'UPDATE')
				AND has_table_privilege($1 || '.signing_keys', 'SELECT')
				AND has_table_privilege($1 || '.signing_keys', 'INSERT')
				AND has_table_privilege($1 || '.signing_keys', 'UPDATE')
				AND has_table_privilege($1 || '.password_credentials', 'SELECT')
				AND has_table_privilege($1 || '.password_credentials', 'INSERT')
				AND has_table_privilege($1 || '.password_credentials', 'UPDATE')
				AND has_table_privilege($1 || '.password_credentials', 'DELETE')
				AND has_table_privilege($1 || '.refresh_tokens', 'UPDATE')
				AND has_table_privilege($1 || '.auth_sessions', 'DELETE')
				AND has_table_privilege($1 || '.auth_invites', 'UPDATE'))
		FROM pg_roles r
		JOIN pg_namespace n ON n.nspname = $1
		WHERE r.rolname = current_user
	`, schema).Scan(&me, &isSuper, &ownsSchema, &canCreate, &canDeleteProtected, &hasDML); err != nil {
		return err
	}
	if isSuper || ownsSchema || canCreate {
		return fmt.Errorf("%w: role %q holds elevated or DDL privileges on schema %s; run serve as the least-privilege app role", ErrBadAppRole, me, schema)
	}
	if canDeleteProtected {
		return fmt.Errorf("%w: role %q holds DELETE privilege on %s.users or %s.signing_keys; re-run auth migrate with APP_ROLE=%s", ErrBadAppRole, me, schema, schema, me)
	}
	if !hasDML {
		return fmt.Errorf("%w: role %q lacks required %s privileges; run auth migrate with APP_ROLE=%s", ErrBadAppRole, me, schema, me)
	}
	return nil
}

func readAppliedVersions(ctx context.Context, conn *pgxpool.Conn, migrations string) ([]string, error) {
	rows, err := conn.Query(ctx, `SELECT version FROM `+migrations+` ORDER BY version`)
	if err != nil {
		return nil, fmt.Errorf("read schema_migrations: %w", err)
	}
	applied, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("read schema_migrations: %w", err)
	}
	return applied, nil
}

// checkVersionHistory inspects applied versions against known embedded files.
// Returns strictly-ahead versions only when !strict, every unknown applied
// version is strictly greater than the latest known migration, and every known
// migration is already applied; fails closed on strict mode or divergent history.
func checkVersionHistory(applied, files []string, strict bool) ([]string, error) {
	known := make(map[string]bool, len(files))
	var latest string
	for _, f := range files {
		v := strings.TrimSuffix(f, ".sql")
		known[v] = true
		if v > latest {
			latest = v
		}
	}

	var ahead []string
	for _, v := range applied {
		if known[v] {
			continue
		}
		if strict {
			return nil, fmt.Errorf("schema has migration %q that this build doesn't know (latest known: %s; strict mode enabled)", v, latest)
		}
		if latest != "" && v <= latest {
			return nil, fmt.Errorf("schema has divergent migration %q not newer than binary latest %q; manual intervention required", v, latest)
		}
		ahead = append(ahead, v)
	}
	if len(ahead) > 0 {
		// Ensure every migration known to this binary is already applied before treating DB as cleanly ahead.
		appliedSet := make(map[string]bool, len(applied))
		for _, v := range applied {
			appliedSet[v] = true
		}
		for _, f := range files {
			v := strings.TrimSuffix(f, ".sql")
			if !appliedSet[v] {
				return nil, fmt.Errorf("schema is missing known migration %q while also carrying ahead migration %q; divergent history", v, ahead[0])
			}
		}
	}
	return ahead, nil
}
