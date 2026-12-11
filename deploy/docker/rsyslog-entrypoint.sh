#!/bin/sh
# Generate the rsyslog drop-in from the device inventory, validate it, run rsyslogd.
# After changing devices in config.yaml: docker compose restart rsyslog
set -eu
scalar --config /etc/scalar/config.yaml rsyslog-config \
    --quarantine-limit "${SCALAR_QUARANTINE_LIMIT:-50m}" > /etc/rsyslog.d/60-scalar.conf
rsyslogd -N1 -f /etc/rsyslog.conf
exec rsyslogd -n -iNONE -f /etc/rsyslog.conf
