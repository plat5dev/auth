# Plat5 Auth

A minimal OpenID Connect 1.0 and OAuth 2.0 issuer for local development and small self-hosted Plat5 deployments. Ships as a single static Go binary (`serve`, `migrate`, `keys`, `user`, `invite`) with ES256 JWKS, OIDC discovery, `/userinfo`, authorization code + PKCE `S256`, `id_token`, rotating refresh tokens, password login with email verification codes, and verified-email invite onboarding.

**Scope:** Public PKCE interactive logins only (`authorization_code`, `refresh_token`), standard OAuth scopes (`openid`, `email`, `offline_access`), and standard claims (`sub`, `email`, `email_verified`). Custom JWT claims or groups, `client_credentials` M2M grants, MFA, and SAML/OIDC federation are intentionally out of scope — use **Keycloak**, **Auth0**, **Okta**, or **WorkOS** when you need those. See [`docs/oauth-surface.md`](docs/oauth-surface.md).

Runs self-contained on its own Compose network and Postgres database with least-privilege `auth_owner` and `auth_app` roles. Listens on port `5000` (dev Compose publishes `5401` on the host).

Image: `ghcr.io/plat5dev/auth` (multi-arch). Pin with **`AUTH_VERSION`**, independent of Plat5 runtime tags.

## Layout

| Path | Role |
|------|------|
| `issuer/` | Go OIDC 1.0 + OAuth 2.0 issuer (`serve`, `migrate`, `user`, `invite`) |
| `compose/` | Dev + prod stacks (Postgres + `auth-migrate` + `issuer`) |
| `docs/` | OIDC/OAuth surface, env, telemetry |

## Run (dev)

```bash
cd compose
docker compose up --build
```

- Auth UI / OIDC / OAuth 2.0: `http://localhost:5401`
- OIDC Discovery: `http://localhost:5401/.well-known/openid-configuration`
- JWKS: `http://localhost:5401/.well-known/jwks.json`
- UserInfo: `http://localhost:5401/userinfo`
- Dev: signup codes appear in issuer logs (`AUTH_DEV_MODE=true`)
- Dev login: `AUTH_DEV_USERS=email:password,…` (dev compose: `dev@example.com` / `password`)
- Dev mint: `POST /dev/token` with `{ "email": "…" }` → JWT + `user_id` (`AUTH_DEV_MODE=true` only)

## Prod (images)

```bash
cd compose
cp .env.template .env   # set secrets + AUTH_VERSION
docker compose -f docker-compose.prod.yml --env-file .env up -d
```

Local image build: add `-f docker-compose.prod.build.yml` and `--build`. See [`compose/README.md`](compose/README.md).

## Admin CLI

Inside the running image (or local binary):

```bash
./auth migrate
./auth user set alice@example.com
./auth user list
./auth user delete alice@example.com
./auth invite create --email alice@example.com --ttl 7d
./auth invite list
./auth invite revoke <id>
```

## License

MIT — see [LICENSE](LICENSE).
