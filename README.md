# Plat5 Auth

Optional **reference OpenID Connect 1.0 + OAuth 2.0 issuer** (ES256 JWKS, OIDC discovery, `/userinfo`, authorization code + PKCE `S256`, `id_token`, rotating refresh tokens, password + email verification codes, invite onboarding) for the Plat5 product family. Written in Go as a single static binary (`serve`, `migrate`, `user`, `invite`).

Self-contained: own compose network, own Postgres with least-privilege `auth_owner`/`auth_app` roles, own docs. Listens on `5000` (dev compose publishes host `5401`).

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
