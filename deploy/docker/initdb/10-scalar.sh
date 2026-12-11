#!/bin/sh
# Runs once, when the PostgreSQL volume is first initialized: create SCALAR's role with the
# same privileges as the native install (`createuser --no-superuser --no-createdb
# --no-createrole`), owning the scalar database.
set -eu
pw=$(cat /run/scalar-db/db_password)
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname postgres --set pw="$pw" <<'SQL'
CREATE ROLE scalar LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD :'pw';
CREATE DATABASE scalar OWNER scalar;
SQL
