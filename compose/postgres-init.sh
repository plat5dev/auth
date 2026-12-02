#!/bin/sh
# Creates schema-scoped non-superuser owner (auth_owner) and runtime (auth_app)
# roles for Plat5 Auth (`users` schema). Postgres runs this once on an empty data dir.
set -eu
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  -v auth_owner_password="$AUTH_OWNER_PASSWORD" \
  -v auth_app_password="$AUTH_APP_PASSWORD" <<'SQL'
CREATE ROLE auth_owner LOGIN PASSWORD :'auth_owner_password';
CREATE ROLE auth_app LOGIN PASSWORD :'auth_app_password';
CREATE SCHEMA users AUTHORIZATION auth_owner;
SQL
