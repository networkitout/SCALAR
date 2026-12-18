#!/bin/sh
# Install deploy/docker/nginx-scalar.conf as an nginx site on a host that already serves an
# HTTPS site with a certificate for the same host name (for example kevlar), reusing that
# certificate. Run as root:
#   sudo sh deploy/docker/nginx-scalar-install.sh HOSTNAME [EXISTING_SITE]
# EXISTING_SITE (default: the first other file in /etc/nginx/sites-enabled whose
# ssl_certificate covers HOSTNAME) is only read. If `nginx -t` fails, the SCALAR site and its
# enabled link are put back as they were before this run (a rerun keeps a working site), so the
# existing sites keep running unchanged.
set -eu
name="${1:?usage: $0 HOSTNAME [EXISTING_SITE]}"
here=$(cd "$(dirname "$0")" && pwd)
site=/etc/nginx/sites-available/scalar
link=/etc/nginx/sites-enabled/scalar

# Sets cert and key from site $1; succeeds when both are readable and the cert covers $name.
usable() {
    cert=$(awk '$1 == "ssl_certificate" {sub(/;$/, "", $2); print $2; exit}' "$1")
    key=$(awk '$1 == "ssl_certificate_key" {sub(/;$/, "", $2); print $2; exit}' "$1")
    [ -n "$cert" ] && [ -n "$key" ] && [ -r "$cert" ] && [ -r "$key" ] &&
        openssl x509 -in "$cert" -noout -checkhost "$name" 2>/dev/null | grep -q 'does match'
}

src=""
if [ -n "${2:-}" ]; then
    usable "$2" || { echo "$2: no readable ssl_certificate/key covering $name" >&2; exit 1; }
    src="$2"
else
    for candidate in /etc/nginx/sites-enabled/*; do
        [ -f "$candidate" ] && [ "$candidate" != "$link" ] || continue
        grep -q -E '^[[:space:]]*ssl_certificate[[:space:]]' "$candidate" || continue
        if usable "$candidate"; then src="$candidate"; break; fi
    done
    [ -n "$src" ] || { echo "No enabled site has a readable certificate covering $name;" \
        "pass EXISTING_SITE" >&2; exit 1; }
fi

sed -e "s/scalar\.example\.internal/$name/g" \
    -e "s#/etc/nginx/ssl/scalar\.crt#$cert#" \
    -e "s#/etc/nginx/ssl/scalar\.key#$key#" \
    "$here/nginx-scalar.conf" > "$site.tmp"
chmod 0644 "$site.tmp"

# Remember the current SCALAR site and link (a rerun) so a failed test restores them.
backup=""
if [ -e "$site" ]; then
    backup="$site.bak.$$"
    cp -p "$site" "$backup"
fi
old_target=""
if [ -L "$link" ]; then old_target=$(readlink "$link"); fi
mv "$site.tmp" "$site"
ln -sfn "$site" "$link"

if nginx -t; then
    [ -z "$backup" ] || rm -f "$backup"
    systemctl reload nginx
    echo "SCALAR dashboard: https://$name:8443/ (certificate from $src)"
else
    if [ -n "$backup" ]; then
        mv "$backup" "$site"
    else
        rm -f "$site"
    fi
    if [ -n "$old_target" ]; then ln -sfn "$old_target" "$link"; else rm -f "$link"; fi
    echo "nginx -t failed; restored the previous SCALAR site, existing sites unchanged" >&2
    exit 1
fi
