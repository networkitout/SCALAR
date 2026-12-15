#!/bin/sh
# One-shot setup for the Docker deployment (compose service `init`, runs as root).
# Idempotent: creates directories with the ownership the services need, seeds config.yaml,
# and generates the database passwords on first run. Never overwrites existing files.
set -eu
umask 077
APP=10001        # scalar uid/gid in the image
SYSLOG=10002     # rsyslog's syslog user (member of gid 10001)

install -d -o "$APP" -g "$APP" -m 0700 /var/lib/scalar /var/lib/scalar/archive \
    /var/lib/scalar-vault /var/lib/scalar-key /export
install -d -o "$APP" -g "$APP" -m 0750 /run/scalar /var/log/scalar
install -d -o "$SYSLOG" -g "$APP" -m 0770 /var/log/scalar/syslog
install -d -o "$SYSLOG" -g "$APP" -m 0770 /var/spool/rsyslog
install -d -o "$APP" -g "$APP" -m 0750 /etc/scalar

# PostgreSQL first-run scripts, refreshed from the image every run (postgres reads them).
install -d -m 0755 /docker-entrypoint-initdb.d
install -m 0755 /opt/scalar/initdb/*.sh /docker-entrypoint-initdb.d/

if [ ! -e /etc/scalar/config.yaml ]; then
    install -o "$APP" -g "$APP" -m 0640 /opt/scalar/config.docker.yaml /etc/scalar/config.yaml
    echo "init: wrote config.yaml from the Docker example; edit it before adding devices"
fi

# Readable inside the containers that mount these volumes (db and the scalar services
# run as different uids); the volumes themselves live under root-only /var/lib/docker.
new_secret() {
    if [ ! -s "$1" ]; then
        python -c 'import secrets; print(secrets.token_urlsafe(32))' > "$1.tmp"
        mv "$1.tmp" "$1"
        echo "init: generated $1"
    fi
    chmod 0444 "$1"
}
new_secret /run/scalar-db/db_password
new_secret /run/scalar-db-admin/postgres_password
