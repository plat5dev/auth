# Issuer

Bun-based service for **Plat5 Auth**, a native OAuth 2.0 issuer of signed JWT access tokens. Issues ES256 access tokens and rotating refresh tokens (no ID token; no name in any token) and serves JWKS and authorization server metadata (RFC 8414).

## Local development

Requires Bun and Postgres.

```bash
bun install

export DATABASE_URL=postgres://auth:auth@localhost:5432/auth?sslmode=disable

bun dev
bun start
tsc --noEmit
bun test
```

Entry point: `src/issuer.ts`

Login UI theme is a JSON `Theme` object. Omit `AUTH_THEME_FILE` for the bundled Plat5 theme and `/static/*` assets (`public/`). Set `AUTH_THEME_FILE` to a JSON file and bind-mount it; missing/invalid JSON fails startup. `AUTH_DISPLAY_NAME` is the password-challenge email name, and fills `theme.title` when the file omits `title`.

Prefer compose from the Auth product root:

```bash
cd ../compose && docker compose up --build
```

## Storage

| Concern | Store |
|---------|--------|
| Users + identities | Postgres schema **`users`** (`DATABASE_URL`) |
| OAuth 2.0 & credentials (sessions, codes, refresh tokens, passwords, signing keys, invites) | Postgres tables in schema **`users`** |

User ids are **ULID** stored directly in the standard JWT `sub` claim (plus top-level `email` when `AUTH_TOKEN_EMAIL=true`).

## Env

| Var | Purpose |
|-----|---------|
| `DATABASE_URL` | Auth Postgres |
| `PORT` | Public OAuth 2.0 + Auth UI (default `5000`) |
| `PUBLIC_ISSUER_URL` | Pin JWT `iss` + RFC 8414 authorization server metadata (bare `http://`/`https://` origin) |
| `INTERNAL_PORT` | Health + `/metrics` (default `5001`) |
| `AUTH_CLIENTS_FILE` | Multi-client JSON file with per-client `id`, `redirect_uris`, and optional `audiences` (mutually exclusive with flat client env vars) |
| `AUTH_ALLOWED_CLIENTS` | Single OAuth client ID (default `plat5`; max 1 — use `AUTH_CLIENTS_FILE` for multiple clients) |
| `AUTH_ALLOWED_REDIRECT_URIS` | Redirect URIs for the single flat client (`http://`/`https://`, no `#fragment`) |
| `AUTH_ALLOWED_AUDIENCES` | Optional audience allowlist for the single flat client (empty = omitted or `client_id` only) |
| `AUTH_ALLOWED_ORIGINS` | Browser CORS origins (bare `http://`/`https://` origins) |
| `TRUSTED_PROXIES` | Comma-separated proxy IPs/CIDRs trusted for `X-Forwarded-For` client IP resolution (empty = trust none) |
| `AUTH_DISABLE_SIGNUP` | Exactly `true` disables `/register`, `/register/verify`, and `prompt=create` (invite + CLI onboarding) |
| `AUTH_TOKEN_EMAIL` | Exactly `true` adds top-level `email` claim to access tokens (for operator issuers) |
| `AUTH_DISPLAY_NAME` | Email copy; login UI title if theme file omits `title` (default `Plat5`) |
| `AUTH_THEME_FILE` | Optional Theme JSON path. Omit = bundled Plat5 theme |
| `SMTP_HOST` / `SMTP_USER` / `SMTP_PASS` / `SMTP_FROM` | Password challenge email. All four required at startup unless `AUTH_DEV_MODE=true` or `AUTH_DISABLE_SIGNUP=true` |
| `AUTH_DEV_MODE` | Exactly `true` enables the dev-only conveniences: `POST /dev/token` mint (any email → valid token) and logging login codes when SMTP is incomplete. Off otherwise. Never in production |
| `OTEL_*` | Telemetry: [`../docs/telemetry.md`](../docs/telemetry.md). Standard OpenTelemetry variables; an invalid value stops the issuer at boot |

Dev mint (only when `AUTH_DEV_MODE=true`): `POST /dev/token` `{ "email" }` → JWT + `user_id`. See [`../docs/oauth-surface.md`](../docs/oauth-surface.md#dev-only-token-mint).

Full list: [`../docs/env.md`](../docs/env.md).

## Telemetry

Contract: [`../docs/telemetry.md`](../docs/telemetry.md). Logs are JSON on stdout; `/metrics` is on `INTERNAL_PORT`; traces and metrics push over OTLP when `OTEL_EXPORTER_OTLP_ENDPOINT` is set. `bun dev` and `bun start` report `service.version` `dev`; the image reports its build's `VERSION`.
