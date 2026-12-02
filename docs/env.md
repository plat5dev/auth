# Environment variables

For Plat5 Auth, an optional reference OpenID Connect 1.0 + OAuth 2.0 issuer written in Go.

## issuer (`auth serve`) and migrations (`auth migrate`)

| Variable | Purpose | Default / notes |
|----------|---------|-----------------|
| `DATABASE_URL` | Postgres DSN. Use `auth_owner` for `auth migrate` and least-privilege `auth_app` for `auth serve` | Required |
| `APP_ROLE` | Runtime Postgres role granted DML privileges by `auth migrate` | `auth_app` |
| `PORT` | Public OIDC / OAuth 2.0 / Auth UI port | `5000` |
| `INTERNAL_PORT` | Internal `/health/live`, `/health/ready`, and `/metrics` (not public) | `5001` |
| `PUBLIC_ISSUER_URL` | Pins JWT `iss`, OIDC discovery (`/.well-known/openid-configuration`), RFC 8414 metadata, and `POST /dev/token`. Set when container hostname differs from public origin | Optional (required in prod compose); bare `http://` or `https://` origin without path, query, or fragment |
| `AUTH_CLIENTS_FILE` | Path to a JSON array of per-client configs: `[{"id":"web","redirect_uris":["https://app.example.com/callback"],"audiences":["https://api.example.com"]}]`. Mutually exclusive with `AUTH_ALLOWED_*` flat vars | Unset |
| `AUTH_ALLOWED_CLIENTS` | Single OAuth client ID (at most 1 client; multiple clients require `AUTH_CLIENTS_FILE`) | `plat5` |
| `AUTH_ALLOWED_REDIRECT_URIS` | Comma-separated redirect URI allowlist for the single flat client (`http://`/`https://`, no `#fragment`) | Empty (deny all `/authorize`). Dev compose defaults to `http://localhost:5173/callback` |
| `AUTH_ALLOWED_AUDIENCES` | Comma-separated audience allowlist for the single flat client (wildcard `*` forbidden) | Empty = `audience` omitted or `client_id` |
| `AUTH_ALLOWED_ORIGINS` | Comma-separated browser CORS origins (bare `http://`/`https://` origins) | Empty (no CORS headers) |
| `TRUSTED_PROXIES` | Comma-separated IPv4/IPv6 addresses or CIDRs whose `X-Forwarded-For` header is trusted for rate limiting | Empty (trust no proxies) |
| `AUTH_DISPLAY_NAME` | Password-challenge email copy, and login UI title when `AUTH_THEME_FILE` omits `title` | `Plat5` |
| `AUTH_THEME_FILE` | Optional path to a Theme JSON object (`title`, `favicon`, `logo`, `background`, `primary`, `font`, `radius`, `css`) | Unset (bundled Plat5 theme) |
| `SMTP_HOST` / `SMTP_PORT` / `SMTP_USER` / `SMTP_PASS` / `SMTP_FROM` | Outbound SMTP for registration & password reset codes (`SMTP_PORT` default `587`, `SMTP_TLS_INSECURE` default `false`) | Required unless `AUTH_DEV_MODE=true` or `AUTH_DISABLE_SIGNUP=true` |
| `AUTH_DEV_MODE` | Enables dev-only `POST /dev/token` and logging login codes when SMTP is incomplete. Never enable in production | `false` (`"true"` enables) |
| `AUTH_DEV_USERS` | Dev-only seeded password logins (`email:password,...`). Requires `AUTH_DEV_MODE=true` | Unset (dev compose seeds `dev@example.com:password`) |
| `AUTH_DISABLE_SIGNUP` | Disables public `/register`, `/register/verify`, and `prompt=create`. Pair with `./auth user set` / `./auth invite create` | `false` (`"true"` enables) |
| `AUTH_TOKEN_EMAIL` | Controls verified `email` + `email_verified: true` claims in access tokens, ID tokens, and `/userinfo` | **`true`** (unset/empty/`"true"` emits; `"false"` omits) |
| `OTEL_*` | See [`telemetry.md`](telemetry.md). Standard OpenTelemetry variables | — |

## Compose

| Variable | Default |
|----------|---------|
| `AUTH_VERSION` | Image tag for `ghcr.io/plat5dev/auth` (prod compose; from this repo's `v*` tags) |
| `POSTGRES_USER` | `auth` |
| `POSTGRES_PASSWORD` | (set in prod) |
| `POSTGRES_DB` | `auth` |
| `AUTH_OWNER_PASSWORD` | Password for schema owner role `auth_owner` (used by `auth-migrate`) |
| `AUTH_APP_PASSWORD` | Password for least-privilege runtime role `auth_app` (used by `issuer`) |
