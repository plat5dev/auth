# Environment variables

For Plat5 Auth, an optional reference OpenID Connect 1.0 + OAuth 2.0 issuer written in Go.

## Issuer (`auth serve`) and migrations (`auth migrate`)

| Variable | Purpose | Default / notes |
|----------|---------|-----------------|
| `DATABASE_URL` | Postgres DSN. Use `auth_owner` for `auth migrate` and least-privilege `auth_app` for `auth serve` | Required |
| `APP_ROLE` | Runtime Postgres role granted DML privileges by `auth migrate` | `auth_app` |
| `PORT` | Public OIDC / OAuth 2.0 / Auth UI port | `5000` |
| `INTERNAL_PORT` | Internal `/health/live`, `/health/ready`, and `/metrics` (not public; must differ from `PORT`) | `5001` |
| `LOG_LEVEL` | Structured JSON log threshold (`debug`, `info`, `warn`/`warning`, `error`) | `info` |
| `AUTH_KEY_ENCRYPTION_KEY` | AES-256-GCM key-encryption key (KEK) for `signing_keys.private_jwk`: single 32-byte key (base64, base64url, or 64-char hex, id `k1`) or comma-separated `<id>:<key>` entries for rotation (first encrypts new keys) | Required unless `AUTH_DEV_MODE=true` |
| `PUBLIC_ISSUER_URL` | Pins JWT `iss`, OIDC discovery (`/.well-known/openid-configuration`), RFC 8414 metadata, and `POST /dev/token`. Bare `http://` or `https://` origin without path, query, or fragment | Required unless `AUTH_DEV_MODE=true` |
| `AUTH_CLIENTS_FILE` | Path to a JSON array of per-client configs (max 1 MiB): `[{"id":"web","redirect_uris":["https://app.example.com/callback"],"audiences":["https://api.example.com"]}]`. Mutually exclusive with `AUTH_ALLOWED_*` flat vars | Unset |
| `AUTH_ALLOWED_CLIENTS` | Single OAuth client ID (at most 1 client; multiple clients require `AUTH_CLIENTS_FILE`) | `plat5` |
| `AUTH_ALLOWED_REDIRECT_URIS` | Comma-separated redirect URI allowlist for the single flat client (`http://`/`https://`, no `#fragment`) | Empty (deny all `/authorize`). Dev compose defaults to `http://localhost:5173/callback` |
| `AUTH_ALLOWED_AUDIENCES` | Comma-separated audience allowlist for the single flat client (wildcard `*` forbidden) | Empty = `audience` omitted or `client_id` |
| `AUTH_ALLOWED_ORIGINS` | Comma-separated browser CORS origins (bare `http://`/`https://` origins) | Empty (no CORS headers) |
| `TRUSTED_PROXIES` | Comma-separated IPv4/IPv6 addresses or CIDRs whose `X-Forwarded-For` header is trusted for rate limiting | Empty (trust no proxies) |
| `AUTH_DISPLAY_NAME` | Password-challenge email copy, and login UI title when `AUTH_THEME_FILE` omits `title` | `Plat5` |
| `AUTH_THEME_FILE` | Optional path to a Theme JSON object (max 1 MiB: `title`, `favicon`, `logo`, `background`, `primary`, `font`, `radius`, `css`) | Unset (bundled Plat5 theme) |
| `SMTP_HOST` / `SMTP_PORT` / `SMTP_USER` / `SMTP_PASS` / `SMTP_FROM` | Outbound SMTP for registration, password reset, and unlocked-invite verification codes (`SMTP_PORT` default `587`, `SMTP_TLS_INSECURE` default `false`) | Required unless `AUTH_DEV_MODE=true` or `AUTH_DISABLE_SIGNUP=true` (unlocked invites also require SMTP or `AUTH_DEV_MODE=true`) |
| `AUTH_DISABLE_SIGNUP` | Disables public `/register`, `/register/verify`, and `prompt=create`. Pair with `auth user set` / `auth invite create --email <addr>` for zero-SMTP onboarding (unlocked invites require SMTP or `AUTH_DEV_MODE=true`) | `false` (`"true"` enables) |
| `AUTH_TOKEN_EMAIL` | Controls verified `email` + `email_verified: true` claims in access tokens, ID tokens, and `/userinfo` | **`true`** (unset/empty/`"true"` emits; `"false"` omits) |
| `AUTH_ARGON2_CONCURRENCY` | Max concurrent Argon2id password hashes/verifications (64 MiB each; integer `1`–`64`) | `min(max(2, GOMAXPROCS), 4)` (≤ 256 MiB peak) |
| `AUTH_DEV_MODE` | Enables dev-only `POST /dev/token`, logging login codes when SMTP is incomplete, and plaintext key fallback. Never enable in production | `false` (`"true"` enables) |
| `AUTH_DEV_USERS` | Dev-only seeded password logins (`email:password,...`). Requires `AUTH_DEV_MODE=true` | Unset (dev compose seeds `dev@example.com:password`) |
| `USER_PASSWORD` | Non-interactive password input for `auth user set <email>` | Unset (prompts on TTY / reads stdin) |
| `OTEL_EXPORTER_OTLP_HEADERS` | Optional collector auth headers (`key=value,...`) sent on OTLP/HTTP trace and metric pushes (also supports `_TRACES_` / `_METRICS_` overrides) | Unset |
| `OTEL_*` | Standard OpenTelemetry variables (`OTEL_EXPORTER_OTLP_ENDPOINT`, `OTEL_SERVICE_NAME`, `OTEL_RESOURCE_ATTRIBUTES`, `OTEL_TRACES_EXPORTER`, `OTEL_METRICS_EXPORTER`, `OTEL_TRACES_SAMPLER_RATIO`, `OTEL_METRIC_EXPORT_INTERVAL`, `OTEL_SDK_DISABLED`). See [`telemetry.md`](telemetry.md) | — |

## Tests

| Variable | Purpose | Default / notes |
|----------|---------|-----------------|
| `TEST_DATABASE_URL` | Postgres DSN for Go integration tests (`go test ./...`) | Unset (integration tests skip locally; required when `CI=true`) |
| `AUTH_TEST_DATABASE_URL` | Auth-specific integration test DSN; takes precedence over `TEST_DATABASE_URL` | Unset |

## Compose

| Variable | Default / notes |
|----------|-----------------|
| `AUTH_VERSION` | Image tag for `ghcr.io/plat5dev/auth` (prod compose; from this repo's `v*` tags) |
| `AUTH_BIND_ADDR` | Host interface bound on port 5000 (`127.0.0.1` in prod compose) |
| `AUTH_CONFIG_DIR` | Host directory bind-mounted at `/config:ro` (`./config`) |
| `AUTH_DATABASE_URL` / `AUTH_OWNER_DATABASE_URL` | Optional `DATABASE_URL` overrides for managed Postgres / TLS (leave unset for bundled Postgres) |
| `POSTGRES_USER` | `auth` |
| `POSTGRES_PASSWORD` | Required in prod compose |
| `POSTGRES_DB` | `auth` |
| `AUTH_OWNER_PASSWORD` | Required in prod compose (schema owner role `auth_owner` for `auth-migrate`) |
| `AUTH_APP_PASSWORD` | Required in prod compose (least-privilege runtime role `auth_app` for `issuer`) |
