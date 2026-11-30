# Environment variables

For Plat5 Auth, an optional reference OAuth 2.0 issuer of signed JWT access tokens, built on OpenAuth.

## issuer

| Variable | Purpose | Default / notes |
|----------|---------|-----------------|
| `DATABASE_URL` | Postgres for users + OpenAuth storage | Required |
| `PORT` | Public OAuth 2.0 / Auth UI port | `5000` |
| `INTERNAL_PORT` | Internal health + `/metrics` (not public) | `5001` |
| `PUBLIC_ISSUER_URL` | Pins JWT `iss` and the authorization server metadata to this origin (OpenAuth 0.4.3 has no `issuer:` option; the issuer injects `X-Forwarded-*` so `getRelativeUrl` uses it). Also used by `POST /dev/token` when enabled. Set this when the request origin is the container hostname, otherwise `iss` is the container origin and relying-party `AUTH_ISSUER` checks 401. | Optional (required in prod compose); must be `http://` or `https://` when set; trailing slash stripped |
| `AUTH_ALLOWED_CLIENTS` | OAuth client IDs (comma-separated) | `plat5` |
| `AUTH_ALLOWED_REDIRECT_URIS` | Redirect URI allowlist | Empty (deny all `/authorize`); explicit opt-in required. Dev compose defaults to `http://localhost:5173/callback`; required in prod compose. |
| `AUTH_ALLOWED_AUDIENCES` | Audience allowlist checked on `/authorize` | Empty = any audience. Non-empty = `audience` required and must match |
| `AUTH_ALLOWED_ORIGINS` | Browser CORS origins | Empty (no CORS headers) |
| `AUTH_DISPLAY_NAME` | Password-challenge email copy, and login UI title when `AUTH_THEME_FILE` omits `title` | `Plat5` |
| `AUTH_THEME_FILE` | Optional path to an OpenAuth Theme JSON object. Passed to `issuer({ theme })`. Omit = the bundled Plat5 theme (paper and ink, the blue bar, light or dark from the system). The issuer serves `/static/wordmark.svg`, `/static/wordmark-dark.svg`, `/static/favicon.svg`, and `/static/inter-latin.woff2` for any theme to use. Missing file or invalid JSON fails startup. | unset |
| `SMTP_HOST` | Password-challenge SMTP host | Required when sending email (no default). BYO provider or host-published MTA |
| `SMTP_PORT` | SMTP port | `587` |
| `SMTP_USER` / `SMTP_PASS` | SMTP auth | With `SMTP_HOST`, enables email. If any is missing, sending a code fails, unless `AUTH_DEV_MODE=true` (then the code is logged) |
| `SMTP_FROM` | From address | `noreply@plat5.test` |
| `SMTP_TLS_INSECURE` | Skip TLS verify (local only) | Only `true` skips |
| `AUTH_DEV_MODE` | Enables the dev-only conveniences: the `POST /dev/token` mint ([`oauth-surface.md`](oauth-surface.md#dev-only-token-mint)), and logging login codes when SMTP is incomplete. Both let anyone sign in as **any** email, so never enable it in production. Logs a warning at boot when on | Off. Only the exact string `true` enables it. Dev compose sets it; prod compose does not |
| `AUTH_DEV_USERS` | Dev-only seeded password logins: comma-separated `email:password` (password at least 8 characters). Set at every boot, so the env is the truth. Needs `AUTH_DEV_MODE=true`, or startup fails | Unset. Dev compose seeds `dev@example.com:password` |
| `AUTH_DISABLE_SIGNUP` | Disables self-service registration (`/password/register` returns 403, `prompt=create` is ignored, register link hidden). Use container CLI (`bun run user:set`, `bun run invite:create`) for zero-SMTP closed onboarding | Off. Only the exact string `true` enables it |
| `AUTH_TOKEN_EMAIL` | Adds `email` to the access token's subject properties (`properties.email`). For an operator issuer, whose relying party records who acted. Leave it off for customers | Off. Only the exact string `true` enables it |
| `OTEL_*` | See [`telemetry.md`](telemetry.md). Standard OpenTelemetry variables; an invalid value stops the issuer at boot | — |

## Password challenge delivery

| Mode | When | Behavior |
|------|------|----------|
| Email | `SMTP_HOST` + `SMTP_USER` + `SMTP_PASS` set | Sent via SMTP. The code is never logged |
| Log | SMTP incomplete and `AUTH_DEV_MODE=true` | Code logged on issuer (local dev only) |
| Error | SMTP incomplete, `AUTH_DEV_MODE` not `true` | Sending the code fails and the code is not logged. There is no startup check, so the issuer boots and fails on the first code |

## Compose

| Variable | Default |
|----------|---------|
| `AUTH_VERSION` | Image tag for `ghcr.io/plat5dev/auth` (prod compose; from this repo’s `v*` tags) |
| `POSTGRES_USER` | `auth` |
| `POSTGRES_PASSWORD` | (set in prod) |
| `POSTGRES_DB` | `auth` |
