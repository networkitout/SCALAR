#!/bin/sh
# Called by rsyslog (omfile rotation.sizeLimitCommand) when quarantine.log reaches its size
# limit; keeps three compressed copies, like deploy/scalar-syslog.logrotate does natively.
set -eu
f="${1:-/var/log/scalar/syslog/quarantine.log}"
[ -f "$f" ] || exit 0
rm -f "$f.3.gz"
[ ! -f "$f.2.gz" ] || mv "$f.2.gz" "$f.3.gz"
[ ! -f "$f.1.gz" ] || mv "$f.1.gz" "$f.2.gz"
mv "$f" "$f.1"
gzip -f "$f.1"
