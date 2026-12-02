# Plat5 Auth compose

Self-contained Auth stack. Own network. Issuer + Postgres only.

## Quick start (dev)

No mail. Password challenge codes are logged by the issuer, because dev compose sets `AUTH_DEV_MODE: "true"`.

```bash
cd compose
docker compose up --build
```

| URL | Service |
|-----|---------|
| `http://localhost:5401` | Issuer (OAuth 2.0 / Auth UI) |
| `http://localhost:5401/.well-known/jwks.json` | JWKS |

Postgres DB `auth`. Relying parties reach JWKS via the published host URL. Do not join this network from other products.

## Prod

Pull the published image (`ghcr.io/plat5dev/auth:${AUTH_VERSION}`; tags from this repo’s `v*` releases):

```bash
cp .env.template .env   # set secrets + AUTH_VERSION=v0.6.0
docker compose -f docker-compose.prod.yml --env-file .env up -d
```

Build the issuer image from this checkout instead of pulling:

```bash
docker compose -f docker-compose.prod.yml -f docker-compose.prod.build.yml --env-file .env up --build -d
```

Required: `POSTGRES_PASSWORD`, `PUBLIC_ISSUER_URL` (bare origin that pins JWT `iss` / authorization server metadata behind a proxy), `AUTH_ALLOWED_REDIRECT_URIS` (or `AUTH_CLIENTS_FILE` for multi-client setups), and `SMTP_HOST`, `SMTP_USER`, `SMTP_PASS`, `SMTP_FROM` (unless `AUTH_DISABLE_SIGNUP=true` for closed invite/CLI onboarding). Binds `127.0.0.1:5000` by default (override with `AUTH_BIND_ADDR`); terminate TLS in a reverse proxy on the host and set `TRUSTED_PROXIES` to the proxy's IP/CIDR so rate limiting keys on real client IPs. Optional: other `SMTP_*`, client/audience/origin allowlists, `AUTH_CLIENTS_FILE`, `AUTH_DISABLE_SIGNUP`, `AUTH_TOKEN_EMAIL`, `OTEL_*`, `AUTH_THEME_FILE` (Theme JSON; bind-mount the file, e.g. `./theme.json:/config/theme.json:ro` and `AUTH_THEME_FILE=/config/theme.json`).

**Mail is not bundled.** Set `SMTP_*` to any SMTP server (hosted provider, or a host-published local MTA). The issuer gives up on an unreachable server after 10 s (connect and greeting; 30 s socket idle); the user sees "Sign-up is temporarily unavailable." and the cause is in the issuer log. Host SMTP: `SMTP_HOST=host.docker.internal` (prod compose already sets `extra_hosts: ["host.docker.internal:host-gateway"]` on the issuer).

Wire to Plat5 + TLS + SPA allowlists: [plat5 deploy](https://github.com/plat5dev/plat5/blob/master/docs/guides/deploy.md).
