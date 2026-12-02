# Plat5 Auth Issuer

Single-binary Go OIDC 1.0 + OAuth 2.0 issuer and admin CLI (`github.com/plat5dev/auth`).

## Subcommands

```bash
go run . migrate
go run . serve
go run . user set <email> [password]
go run . user list
go run . user delete <email>
go run . invite create [--email <email>] [--ttl 7d]
go run . invite list
go run . invite revoke <id>
```

## Tests

```bash
go vet ./...
go test -race -count=1 ./...
# With Postgres integration tests:
AUTH_TEST_DATABASE_URL=postgres://auth:auth@localhost:5432/auth?sslmode=disable go test -race -count=1 ./...
```
