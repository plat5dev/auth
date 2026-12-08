#!/bin/sh
# Creates schema-scoped non-superuser owner (auth_owner) and runtime (auth_app)
# roles for Plat5 Auth (`users` schema). Postgres runs this once on an empty data dir.
set -eu

: "${POSTGRES_USER:?POSTGRES_USER must be set and non-empty}"
: "${POSTGRES_DB:?POSTGRES_DB must be set and non-empty}"
: "${AUTH_OWNER_PASSWORD:?AUTH_OWNER_PASSWORD must be set and non-empty}"
: "${AUTH_APP_PASSWORD:?AUTH_APP_PASSWORD must be set and non-empty}"

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  -v db_name="$POSTGRES_DB" \
  -v auth_owner_password="$AUTH_OWNER_PASSWORD" \
  -v auth_app_password="$AUTH_APP_PASSWORD" <<'SQL'
CREATE ROLE auth_owner LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD :'auth_owner_password';
CREATE ROLE auth_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD :'auth_app_password';
REVOKE CONNECT, TEMPORARY ON DATABASE :"db_name" FROM PUBLIC;
GRANT CONNECT ON DATABASE :"db_name" TO auth_owner, auth_app;
CREATE SCHEMA users AUTHORIZATION auth_owner;
REVOKE ALL ON SCHEMA users FROM PUBLIC;
SQL
