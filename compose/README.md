# Plat5 Auth compose

Self-contained Auth stack (`issuer` + `auth-migrate` + Postgres).

## Dev

```bash
cd compose && docker compose up --build
```

Runs at `http://localhost:5401` (`/.well-known/openid-configuration`, `/.well-known/jwks.json`) with `AUTH_DEV_MODE=true` (verification codes logged to stdout, no SMTP required) and a seeded `dev@example.com` / `password` account. Do not attach other services to this network.

## Prod

```bash
cp .env.template .env   # set AUTH_VERSION, POSTGRES_PASSWORD, AUTH_OWNER_PASSWORD, AUTH_APP_PASSWORD, AUTH_KEY_ENCRYPTION_KEY, PUBLIC_ISSUER_URL
docker compose -f docker-compose.prod.yml --env-file .env up -d
# Build locally instead of pulling ghcr.io/plat5dev/auth: add -f docker-compose.prod.build.yml --build
```

- **Hardened defaults:** An `auth` / `auth_internal` (`internal: true`) network split isolates Postgres and `auth-migrate`. `issuer` binds `${AUTH_BIND_ADDR:-127.0.0.1}:5000`, mounts `${AUTH_CONFIG_DIR:-./config}:/config:ro` (for `AUTH_CLIENTS_FILE` / `AUTH_THEME_FILE`), and uses the built-in `/usr/local/bin/auth healthcheck`.
- **Database & mail:** Override the bundled Postgres with `AUTH_DATABASE_URL` and `AUTH_OWNER_DATABASE_URL` for managed Postgres or TLS. Mail is not bundled: configure `SMTP_*` (`host.docker.internal` is supported) or set `AUTH_DISABLE_SIGNUP=true`.
- **Full reference:** [`../docs/env.md`](../docs/env.md) and [plat5 deploy](https://github.com/plat5dev/plat5/blob/master/docs/guides/deploy.md).
