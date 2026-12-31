#!/usr/bin/env bash
# Install scalar (tested on Ubuntu 24.04; other hosts with systemd >= 250 and Python >= 3.12 can install).
# Run as root from the repository root:
#   sudo bash deploy/install.sh
# Idempotent: re-running upgrades the package and keeps config, vault and state.
set -euo pipefail
umask 022

PREFIX=/opt/scalar
SRC_DIR=$(cd "$(dirname "$0")/.." && pwd)

die() { echo "error: $*" >&2; exit 1; }

usage() {
    cat <<'EOF'
Usage:
  sudo bash deploy/install.sh
  sudo bash deploy/install.sh --verify-only

The default action installs or upgrades scalar without replacing local configuration
or customized systemd units. --verify-only makes no changes and checks the installed CLI,
configuration, systemd units, and local PostgreSQL connection.
EOF
}

verify_installation() {
    local expected_version installed_version
    echo "==> verifying installation"
    [[ -x "$PREFIX/venv/bin/scalar" ]] || die "installed CLI is missing"
    [[ -r /etc/scalar/config.yaml ]] || die "/etc/scalar/config.yaml is missing or unreadable"
    [[ -r /etc/systemd/system/scalar.service ]] || die "monitoring systemd unit is missing"
    [[ -r /etc/systemd/system/scalar-web.service ]] || die "web systemd unit is missing"

    expected_version=$("$PREFIX/venv/bin/python" -c \
        'import sys, tomllib; print(tomllib.load(open(sys.argv[1], "rb"))["project"]["version"])' \
        "$SRC_DIR/pyproject.toml")
    installed_version=$(runuser -u scalar -- "$PREFIX/venv/bin/scalar" version) \
        || die "scalar service user cannot run the installed CLI"
    [[ "$installed_version" == "$expected_version" ]] \
        || die "installed CLI version $installed_version does not match checkout $expected_version"
    runuser -u scalar -- "$PREFIX/venv/bin/scalar" web --help >/dev/null \
        || die "installed web commands are unavailable"
    runuser -u scalar -- "$PREFIX/venv/bin/scalar" \
        --config /etc/scalar/config.yaml config validate >/dev/null \
        || die "installed configuration is invalid"
    systemd-analyze verify /etc/systemd/system/scalar.service \
        /etc/systemd/system/scalar-web.service >/dev/null \
        || die "installed systemd units failed verification"
    [[ $(runuser -u scalar -- psql -XAt -d scalar -c "SELECT 1") == 1 ]] \
        || die "scalar service user cannot connect to the local database"
    echo "    scalar $installed_version: CLI, config, units, and database verified"
}

# Check what SCALAR needs from the host, not its release number: any distribution with
# these capabilities can install. All problems are reported together, before any change.
preflight() {
    local problems="" systemd_ver
    # shellcheck disable=SC1091
    . /etc/os-release
    if [[ "${ID:-}" != "ubuntu" || "${VERSION_ID:-}" != "24.04" ]]; then
        echo "note: SCALAR is tested on Ubuntu 24.04; this host is ${PRETTY_NAME:-unknown}." \
             "Continuing: the checks below decide whether it can run SCALAR."
    fi

    systemd_ver=$(systemctl --version 2>/dev/null | awk 'NR==1 {print $2}')
    systemd_ver=${systemd_ver%%[!0-9]*}
    if ! command -v systemd-creds >/dev/null 2>&1; then
        problems+="  - systemd-creds is missing (systemd ${systemd_ver:-unknown} here): the vault key"
        problems+=$'\n    is sealed with LoadCredentialEncrypted=, which needs systemd 250 or later\n'
    fi
    if ! command -v python3 >/dev/null 2>&1; then
        problems+=$'  - python3 is missing: SCALAR needs Python 3.12 or later\n'
    elif ! python3 -c 'import sys; sys.exit(sys.version_info < (3, 12))' 2>/dev/null; then
        problems+="  - $(python3 -V 2>&1) is too old: SCALAR needs Python 3.12 or later"$'\n'
    fi

    [[ -z "$problems" ]] && return 0
    printf 'error: this host cannot run SCALAR yet:\n%s' "$problems" >&2
    if [[ "${ID:-}" == "ubuntu" && "${VERSION_ID:-}" == "22.04" ]]; then
        echo "Ubuntu 22.04 ships systemd 249 and Python 3.10; upgrade the host to 24.04" \
             "(sudo do-release-upgrade) and run this installer again." >&2
        echo "Or run SCALAR in Docker on this host instead (docker compose up -d);" \
             "see README.md, \"Install with Docker\"." >&2
    fi
    exit 1
}

[[ $EUID -eq 0 ]] || die "run as root"
[[ -s "$SRC_DIR/requirements.lock" ]] || die "requirements.lock is missing; use a complete release checkout"

case "${1:-}" in
    "")
        ;;
    --verify-only)
        verify_installation
        exit 0
        ;;
    -h|--help)
        usage
        exit 0
        ;;
    *)
        usage >&2
        die "unknown argument: $1"
        ;;
esac

preflight

echo "==> packages"
apt-get update -qq
# No `| grep -q` here: it exits at the first match, and pipefail then reports apt-cache's SIGPIPE.
if [[ $(LC_ALL=C apt-cache policy postgresql-16 2>/dev/null) != *"Candidate: "[0-9]* ]]; then
    die "postgresql-16 is not available from this host's apt sources; add the PostgreSQL" \
        "apt repository (https://wiki.postgresql.org/wiki/Apt) and run this installer again"
fi
DEBIAN_FRONTEND=noninteractive apt-get install -y python3-venv python3-pip rsyslog nftables postgresql-16

echo "==> accounts"
getent group scalar-admin >/dev/null || groupadd --system scalar-admin
id scalar >/dev/null 2>&1 || useradd --system --user-group --home-dir /var/lib/scalar \
    --shell /usr/sbin/nologin --comment "scalar service" scalar
usermod -a -G scalar syslog   # rsyslog writes NetScaler syslog files for scalar to read

echo "==> directories"
install -d -m 0770 -o root -g scalar /etc/scalar
install -d -m 0700 -o scalar -g scalar /var/lib/scalar
install -d -m 0750 -o scalar -g scalar /var/log/scalar
install -d -m 0770 -o syslog -g scalar /var/log/scalar/syslog
# Per-sender directories made before the drop-in set $Umask 0002 are 0750, so scalar cannot
# remove consumed files. Repair as their owner: root must not chmod through syslog's symlinks.
runuser -u syslog -- find /var/log/scalar/syslog -mindepth 1 -maxdepth 1 -type d \
    -exec chmod g+rwx {} + \
    || echo "    warning: some directories in /var/log/scalar/syslog are not 0770; fix them by hand"
install -d -m 0700 -o root -g root /etc/credstore.encrypted

echo "==> host key for systemd-creds"
systemd-creds setup >/dev/null
if [[ -e /dev/tpm0 || -e /dev/tpmrm0 ]]; then
    echo "    TPM2 present: consider re-sealing with --with-key=host+tpm2 (see docs/operations.md)"
fi

echo "==> python environment"
python3 -m venv "$PREFIX/venv"
"$PREFIX/venv/bin/pip" install -q --require-hashes -r "$SRC_DIR/requirements.lock"
"$PREFIX/venv/bin/pip" install -q --force-reinstall --no-deps --no-build-isolation "$SRC_DIR"
chmod 0755 "$PREFIX"
chmod -R a+rX "$PREFIX/venv"
if [[ ! "$SRC_DIR/README.md" -ef "$PREFIX/README.md" ]]; then
    install -m 0644 "$SRC_DIR/README.md" "$PREFIX/README.md"
fi
ln -sf "$PREFIX/venv/bin/scalar" /usr/local/sbin/scalar

install -m 0644 "$SRC_DIR/deploy/scalar-syslog.logrotate" /etc/logrotate.d/scalar-syslog

echo "==> configuration"
if [[ ! -f /etc/scalar/config.yaml ]]; then
    install -m 0640 -o root -g scalar "$SRC_DIR/deploy/config.example.yaml" /etc/scalar/config.yaml
    echo "    wrote /etc/scalar/config.yaml from the example - edit it before starting"
fi
if [[ ! -f /etc/systemd/system/scalar.service ]]; then
    install -m 0644 "$SRC_DIR/deploy/scalar.service" /etc/systemd/system/scalar.service
else
    install -m 0644 "$SRC_DIR/deploy/scalar.service" /etc/systemd/system/scalar.service.packaged
    echo "    kept existing unit; updated template is scalar.service.packaged"
    if grep -qx 'ReadOnlyPaths=/etc/scalar' /etc/systemd/system/scalar.service; then
        sed -i.admin-backup 's|^ReadOnlyPaths=/etc/scalar$|ReadWritePaths=/etc/scalar|' /etc/systemd/system/scalar.service
        echo "    enabled daemon-side settings writes; other unit customizations kept"
    fi
fi
install -d -m 0755 /etc/systemd/system/scalar.service.d
if [[ ! -f /etc/systemd/system/scalar-web.service ]]; then
    install -m 0644 "$SRC_DIR/deploy/scalar-web.service" /etc/systemd/system/scalar-web.service
else
    install -m 0644 "$SRC_DIR/deploy/scalar-web.service" /etc/systemd/system/scalar-web.service.packaged
fi
if [[ ! -f /etc/systemd/system/scalar.service.d/egress.conf ]]; then
    install -m 0644 "$SRC_DIR/deploy/egress.conf.example" /etc/systemd/system/scalar.service.d/egress.conf
fi
systemctl daemon-reload

echo "==> PostgreSQL"
systemctl enable --now postgresql
if [[ $(runuser -u postgres -- psql -XAt -v ON_ERROR_STOP=1 -c "SELECT count(*) FROM pg_roles WHERE rolname='scalar'") == 0 ]]; then
    runuser -u postgres -- createuser --no-superuser --no-createdb --no-createrole scalar
fi
if [[ $(runuser -u postgres -- psql -XAt -v ON_ERROR_STOP=1 -c "SELECT count(*) FROM pg_database WHERE datname='scalar'") == 0 ]]; then
    runuser -u postgres -- createdb --owner=scalar scalar
fi
runuser -u scalar -- "$PREFIX/venv/bin/scalar" --config /etc/scalar/config.yaml db init

verify_installation

cat <<'EOF'

Installed and verified, but not started. Next steps (README.md, "Install on Ubuntu 24.04"):
    1. Edit /etc/scalar/config.yaml: your devices, HA pairs and notification destinations
       sudo scalar config validate
    2. sudo scalar bootstrap --escrow-out /root/scalar-escrow.json
       Move the escrow file offline, then remove the server copy.
    3. sudo scalar device pin <nsip>             -> verify, then paste spki_pin into config.yaml
    4. sudo scalar device allow-network          (lets the service reach the appliances)
    5. Add notification destinations to /etc/systemd/system/scalar.service.d/egress.conf
    6. sudo scalar snippets <device> --server-ip <this-server>
       Review and apply the printed commands on the NetScaler.
    7. sudo scalar cred set sc_nitro
       sudo scalar cred test sc_nitro
    8. sudo scalar probe <device> && sudo scalar exposure
    9. sudo scalar rsyslog-config | sudo tee /etc/rsyslog.d/60-scalar.conf >/dev/null
       sudo rsyslogd -N1 && sudo systemctl restart rsyslog
       sudo scalar rsyslog-config --nft          -> add to your nftables configuration
   10. sudo systemctl daemon-reload && sudo systemctl enable --now scalar
   11. sudo bash deploy/install.sh --verify-only
       sudo systemctl is-active scalar
       sudo -u scalar scalar status
       sudo -u scalar scalar notify test

The service is not started automatically. After an upgrade, restart both services:
    sudo systemctl restart scalar scalar-web

Web dashboard (no default username/password):
    sudo scalar web user-set admin
    sudo systemctl enable --now scalar-web
    Open http://127.0.0.1:8080 on the server, or use the SSH tunnel in README.md, "Use the dashboard".
    The legacy admin account (or first account) becomes the bootstrap administrator.
    Other legacy accounts become operators; assign roles from the Users screen.
EOF
