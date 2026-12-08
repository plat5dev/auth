# OIDC & OAuth surface

What Plat5 Auth exposes. It is a **minimal development and small self-hosted reference OpenID Connect 1.0 + OAuth 2.0 issuer** issuing ES256-signed RFC 9068 JWT access tokens (`typ: "at+jwt"`), rotating refresh tokens, and (when `openid` scope is requested) OIDC ID tokens.

Tokens carry no display name. A relying party like Plat5 owns a person's profile/display name, while Plat5 Auth attests the verified `email` (`email_verified: true`) by default (opt-out via `AUTH_TOKEN_EMAIL=false`).

## Positioning & scope limits

Plat5 Auth is intentionally small and opinionated for local development, CI/E2E tests, and small self-hosted deployments with password + email-code login:

- **Supported grants:** `authorization_code` (public clients with mandatory PKCE `S256`, `token_endpoint_auth_methods_supported: ["none"]`) and `refresh_token` (rotating with family reuse detection).
- **Supported scopes:** `openid`, `email`, and `offline_access` only; unknown scopes are rejected with `invalid_scope`.
- **Standard claims only:** `sub`, `iss`, `aud`, `exp`, `iat`, `nonce`, `client_id` (access tokens), `email`, and `email_verified`.
- **Intentionally omitted:** No custom JWT claims, groups, or roles; no `client_credentials` (M2M) grant or confidential client authentication; no SAML/OIDC federation, SCIM directory sync, or MFA/passkeys.
- **Enterprise SSO & M2M:** If you need enterprise SSO, MFA, custom policy claims (such as operator groups/roles), or `client_credentials` machine-to-machine tokens, deploy a full-featured IdP such as **Keycloak**, **Auth0**, **Okta**, or **WorkOS**. Plat5 and Operator accept any standard OIDC/JWKS issuer.

## Endpoints (local compose)

| Surface | URL |
|---------|-----|
| Public issuer / UI | `http://localhost:5401` |
| OIDC Discovery (OpenID Connect 1.0) | `http://localhost:5401/.well-known/openid-configuration` |
| Authorization server metadata (RFC 8414) | `http://localhost:5401/.well-known/oauth-authorization-server` |
| JWKS | `http://localhost:5401/.well-known/jwks.json` |
| UserInfo (OIDC Core §5.3) | `http://localhost:5401/userinfo` |
| Authorize | `http://localhost:5401/authorize` |
| Token | `http://localhost:5401/token` |

Listens on **5000**; the dev compose publishes host port **5401** (the Plat5 local port block). Internal health & Prometheus metrics (not published): `INTERNAL_PORT` default `5001` (`/health/live`, `/health/ready`, `/metrics`).

## Token identity

| Concern | Value |
|---------|--------|
| User id type | ULID string |
| JWT subject claim | Standard `sub` (`"<ulid>"`), plus verified `email` and `email_verified: true` by default (opt-out via `AUTH_TOKEN_EMAIL=false` in [`env.md`](env.md)). Never a name |
| ID Token | Issued on `POST /token` when `scope` includes `openid`; `aud` is `client_id`, echoes `nonce` on `authorization_code` grant |
| Signing | ES256 JWKS (`kid` in header); keys stored in Postgres `users.signing_keys` |
| `iss` | `PUBLIC_ISSUER_URL` when set, else the incoming request origin |

Relying parties use standard OIDC claims (`sub`, `email`, `email_verified`).

## Clients and redirects

| Env | Purpose |
|-----|---------|
| `AUTH_CLIENTS_FILE` | Multi-client JSON file with per-client `id`, `redirect_uris`, and optional `audiences` (mutually exclusive with flat client env vars) |
| `AUTH_ALLOWED_CLIENTS` | Single OAuth client ID (default `plat5`; at most 1 client — use `AUTH_CLIENTS_FILE` for multiple clients) |
| `AUTH_ALLOWED_REDIRECT_URIS` | Redirect URI allowlist for the single flat client (unset defaults to empty → deny-all; validated as `http://`/`https://` without `#fragment`) |
| `AUTH_ALLOWED_AUDIENCES` | Optional audience allowlist for the single flat client (empty = omitted or `client_id` only; wildcard `*` is forbidden) |
| `AUTH_ALLOWED_ORIGINS` | Browser CORS origins (bare `http://`/`https://` origins) |

Per-client `redirect_uris` and `audiences` are enforced on `/authorize`, `/token` (both `authorization_code` and `refresh_token`), and `/dev/token`.

## Auth flows

- Password verification codes via email when `SMTP_*` is set (BYO SMTP); codes are logged only when `AUTH_DEV_MODE=true`.
- OAuth 2.0 / OIDC authorization code + mandatory PKCE (`code_challenge` + `code_challenge_method=S256`, RFC 7636) and rotating refresh tokens with family reuse detection. Requests to `/authorize` without a valid 43-character base64url `S256` `code_challenge` are rejected with `400 invalid_request`; `/token` requires a matching RFC 7636 `code_verifier`. `client_credentials` and confidential client auth are not supported.
- Supported scopes are strictly `openid`, `email`, and `offline_access`. `scope` and `nonce` on `/authorize` are persisted through authorization code exchange (and `scope` across refresh rotation) to mint OIDC `id_token`s.
- Default first UI after `/authorize` is password **login** (`/login`). Add `prompt=create` to land on **register** (`/register`) instead (unless `AUTH_DISABLE_SIGNUP=true`).
- **Single-use invites (`/invite/<token>`):**
  - **Email-locked invites (`auth invite create --email user@example.com`):** the administrator pre-binds the email address; redeeming the invite sets a password and creates the user with `email_verified: true` without requiring SMTP (works with `AUTH_DISABLE_SIGNUP=true` and no SMTP).
  - **Unlocked invites (`auth invite create` without `--email`):** the invitee chooses an email and password, then confirms a 6-digit email verification code (delivered via `SMTP_*`, or logged when `AUTH_DEV_MODE=true`) before the invite is atomically redeemed with `email_verified: true`. When neither `SMTP_*` nor `AUTH_DEV_MODE=true` is configured, `/invite/<token>` refuses unlocked invites so users can never be created with an unverified email dead-end.

## Dev-only token mint

When `AUTH_DEV_MODE=true` (exact string), the issuer exposes:

```
POST /dev/token
Content-Type: application/json

{ "email": "e2e-a@plat5.test", "client_id": "plat5" }
```

| Field | Required | Notes |
|-------|----------|--------|
| `email` | yes | Lowercased; `getOrCreateUser(password, email)` → stable ULID |
| `client_id` | no | Defaults to the first configured client; must be a configured client |
| `audience` | no | Defaults to `client_id`. When that client's `audiences` is empty, must match `client_id`; when non-empty, must be in that client's `audiences` |

**Response `200`:**

```json
{
  "access_token": "<jwt>",
  "token_type": "Bearer",
  "expires_in": 3600,
  "user_id": "<ulid>"
}
```

JWT shape matches normal access tokens (`sub` = user ULID, plus verified `email` & `email_verified: true` unless `AUTH_TOKEN_EMAIL=false`, `aud` = audience/client_id, signed with the same JWKS keys).

**Off by default.** Unless `AUTH_DEV_MODE` is exactly `true`, the route is not registered (returns 404). Never enable in production.

## Database & Least-Privilege Roles

Own Postgres. Default local DB name: `auth`. Schema `users` (relational tables for users, password credentials, signing keys, auth sessions/codes, refresh tokens, verification codes, and invites).

- `auth migrate` connects as schema owner (`auth_owner`), applies embedded SQL migrations, and grants least-privilege DML permissions to `APP_ROLE` (default `auth_app`).
- `auth serve` connects as `auth_app` and refuses to boot if the connected role is a superuser, owns schema `users`, or holds `CREATE` privileges.

## Network boundary

Own Docker network (`auth`). Do not join other products' networks. Publish its port 5000; consumers reach JWKS and OIDC discovery over host or public URL.
