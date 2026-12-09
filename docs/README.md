# Plat5 Auth docs

Plat5 Auth is an optional reference OpenID Connect 1.0 + OAuth 2.0 issuer for signed JWT access tokens. Tokens carry no display name; relying parties like Plat5 own user profiles.

| Document | Purpose |
|----------|---------|
| [`oauth-surface.md`](oauth-surface.md) | OIDC/OAuth endpoints, JWKS, token claims, clients, and least-privilege DB roles |
| [`telemetry.md`](telemetry.md) | Structured JSON logs, Prometheus `/metrics`, and OTLP export |
| [`env.md`](env.md) | Runtime, test, and Compose environment variables |

Service & admin CLI: [`../issuer/README.md`](../issuer/README.md) · Compose runbook: [`../compose/README.md`](../compose/README.md).
