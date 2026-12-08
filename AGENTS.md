# Plat5 Auth — Agent Guide

Standalone OpenID Connect 1.0 + OAuth 2.0 reference issuer written in Go (`issuer/`).

## Architecture & Boundaries
- **Standalone Go module:** `issuer/` has zero Go dependencies on `plat5`, `operator`, or `cli`. Wire compatibility is enforced strictly via OIDC 1.0, OAuth 2.0 (RFC 6749/7636/9068), and JWKS standards.
- **Least-privilege Postgres (`users` schema):** `auth migrate` runs as schema owner (`auth_owner`) and grants `APP_ROLE` (`auth_app`) DML only — never DDL and never `DELETE` on `users` or `signing_keys`. `auth serve` enforces this via `db.CheckAppRole` at boot.
- **Key encryption at rest:** `signing_keys.private_jwk` is AES-256-GCM envelope-encrypted with `AUTH_KEY_ENCRYPTION_KEY` (required whenever `!AUTH_DEV_MODE`). Rotate keys with `auth keys rotate [--revoke-previous]`.
- **Token types & email verification:** Access tokens are minted with RFC 9068 `typ: "at+jwt"` and `client_id`. `email_verified` is persisted per user in `users.email_verified`; unlocked invites require 6-digit email-code verification (`purpose = 'invite'`) before atomic redemption so all redeemed invites produce `email_verified = true` accounts (refused without SMTP unless `AUTH_DEV_MODE=true`).
- **Production fail-closed defaults:** When `AUTH_DEV_MODE` is not `"true"`, `PUBLIC_ISSUER_URL` and `AUTH_KEY_ENCRYPTION_KEY` are mandatory at boot.

## Running Tests
Tests run against real PostgreSQL 17 using `AUTH_TEST_DATABASE_URL` (falling back to `TEST_DATABASE_URL`). No in-memory fake stores exist in production packages.

```bash
cd issuer
TEST_DATABASE_URL="postgres://postgres:postgres@127.0.0.1:5432/postgres?sslmode=disable" \
  go test -race -count=1 ./...
```

## Package Layout (`issuer/`)
- `config/`: Env/file configuration parsing (`AUTH_CLIENTS_FILE`, `AUTH_THEME_FILE`, `PUBLIC_ISSUER_URL`, `AUTH_KEY_ENCRYPTION_KEY`, `TRUSTED_PROXIES`).
- `crypto/`: Bounded-concurrency Argon2id, PKCE S256, and AES-256-GCM `KeyRing`.
- `db/`: `pgxpool` connection, rollback-safe migrations (`--strict` optional), and `CheckAppRole`.
- `keys/`: `PostgresSigningKeyStore` (encrypted keys, `singleflight`, stale-while-error JWKS, rotation/revocation) and JWT signing/verification.
- `store/`: Domain-split Postgres persistence (`users.go`, `sessions.go`, `tokens.go`, `invites.go`, `purge.go`).
- `telemetry/`: OTel resource/exporter init (env overrides defaults), JSON `slog` with trace correlation, and HTTP/DB/`pgxpool`/`auth_*` Prometheus metrics.
- `ui/`: HTML page templates, CSS sanitization, bounded in-memory rate limiter, and context-aware SMTP sender.
- `server/`: Domain-split HTTP handlers (`server.go`, `internal.go`, `oidc.go`, `forms.go`, `dev.go`, `helpers.go`).
