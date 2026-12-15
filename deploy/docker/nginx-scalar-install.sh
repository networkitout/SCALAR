#!/bin/sh
# Install deploy/docker/nginx-scalar.conf as an nginx site on a host that already serves an
# HTTPS site with a certificate for the same host name (for example kevlar), reusing that
# certificate. Run as root:
#   sudo sh deploy/docker/nginx-scalar-install.sh HOSTNAME [EXISTING_SITE]
# EXISTING_SITE (default: the first other file in /etc/nginx/sites-enabled with an
# ssl_certificate) is only read. If `nginx -t` fails the new site is removed again, so the
# existing sites keep running unchanged.
set -eu
name="${1:?usage: $0 HOSTNAME [EXISTING_SITE]}"
here=$(cd "$(dirname "$0")" && pwd)
site=/etc/nginx/sites-available/scalar
link=/etc/nginx/sites-enabled/scalar

src="${2:-$(grep -l -E '^[[:space:]]*ssl_certificate[[:space:]]' /etc/nginx/sites-enabled/* \
    2>/dev/null | grep -v "^$link\$" | head -n1)}"
[ -n "$src" ] || { echo "No existing site with ssl_certificate; pass EXISTING_SITE" >&2; exit 1; }
cert=$(awk '$1 == "ssl_certificate" {sub(/;$/, "", $2); print $2; exit}' "$src")
key=$(awk '$1 == "ssl_certificate_key" {sub(/;$/, "", $2); print $2; exit}' "$src")
[ -r "$cert" ] && [ -r "$key" ] || { echo "Cannot read certificate/key named in $src" >&2; exit 1; }
openssl x509 -in "$cert" -noout -checkhost "$name" | grep -q 'does match' \
    || { echo "$cert does not cover $name" >&2; exit 1; }

sed -e "s/scalar\.example\.internal/$name/g" \
    -e "s#/etc/nginx/ssl/scalar\.crt#$cert#" \
    -e "s#/etc/nginx/ssl/scalar\.key#$key#" \
    "$here/nginx-scalar.conf" > "$site.tmp"
chmod 0644 "$site.tmp"
mv "$site.tmp" "$site"
ln -sfn "$site" "$link"

if nginx -t; then
    systemctl reload nginx
    echo "SCALAR dashboard: https://$name:8443/ (certificate from $src)"
else
    rm -f "$link"
    echo "nginx -t failed; removed $link, existing sites unchanged" >&2
    exit 1
fi
