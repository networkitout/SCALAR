# Changelog

## Unreleased

**Two-factor sign-in.** Dashboard users can turn on authenticator codes (TOTP, with ten one-time
recovery codes) and add passkeys under **My account**, and sign out their other sessions there.
Administrators see who uses them and can reset a user; `sudo scalar web mfa-reset <user>` does
the same on the server. Sign-ins and failed attempts are now in the administration audit log.
Existing accounts keep working unchanged. Once somebody uses the feature, older releases refuse
the user file instead of ignoring the second factor. `web.require_second_factor: admins` (or
`everyone`) makes it mandatory. New dependencies: `webauthn`, `segno`.

**Docker.** `db` no longer stays unhealthy, and rsyslog can rotate its quarantine file, when the
checkout was made with a restrictive umask such as 007. `deploy/docker/nginx-scalar.conf` and
`nginx-scalar-install.sh` set up HTTPS access through nginx on port 8443.

**Vault backup and restore left the dashboard.** An administrator could download a backup with
every stored password, encrypted with a passphrase of their own choice, so one stolen dashboard
password was enough to read every appliance credential. Both now run on the server only:
`sudo scalar vault backup|restore`. The control socket refuses the old actions.

**Installer.** `deploy/install.sh` stopped on a fresh Ubuntu 24.04 with "postgresql-16 is not
available", although it was: the check broke when `grep` found its match before `apt-cache` had
finished. The database check of `--verify-only` had the same flaw.

**Webhooks and internal CAs.** Webhook certificates are now checked against the server's trust
store, like SMTP and the SIEM, so an endpoint signed by a CA you installed with
`update-ca-certificates` works.

**Log format of current firmware.** Checked against log lines published by Citrix for 13.1 and
14.1, which differ from the format SCALAR expected:

- `User nsroot - ADM_User NONE - Remote_ip ...` was read as a user named
  `nsroot - ADM_User NONE`. No administrator matched `syslog.admin_users`, so every command
  raised `mgmt-unknown-admin-user`, and attributions showed the wrong name.
- Commands are logged with unescaped quotes. Text after the first inner quote was lost, so
  `shell "cat /nsconfig/keys/..."` did not trigger `mgmt-key-access`.
- Lines from an appliance without a host name were read with the wrong time zone if the
  device's `timezone` was not UTC.

The summary of a configuration change now names the account behind each privileged grant
instead of leaving the list empty.

**Advisory data (2026-12-29).** The CVE table now covers Citrix bulletins CTX697305
(November 12) and CTX697390 (December 10). Minimum safe builds are now 14.1-73.64,
13.1-64.43 and 13.1-FIPS/NDcPP 37.296. Both bulletins include flaws that need no special
configuration, so every older build is reported as vulnerable: expect new exposure findings
after upgrading. The bulletins' other CVEs, mostly for features SCALAR does not detect, are described in
comments in `cve_builds.yaml`.

**Acknowledging findings.** Notification emails told responders to run `scalar findings ack`,
which did not exist, and printed the raw dedup key, whose `|` characters a shell would treat as
pipes. The command now exists and takes a short hexadecimal id:

- `scalar findings ack <id> [--note "..."]` records who reviewed a finding and when. It does
  not mute anything: a recurrence is delivered as before and shows as unacknowledged.
- `scalar findings` shows each id and acknowledgement; `--unacked` lists only open findings.
  `--json` adds `ack_id` and `acknowledged`.
- The `finding_acks` table is created automatically and follows `retention.findings_days`.

**Dependencies.** `requirements.lock` is regenerated to match the minimum versions in
`pyproject.toml` (psycopg 3.3.10, sqlalchemy 2.1.10, typer 0.30.1 and uvicorn 0.58.0, or
later).

**Reviews in the dashboard.** Findings show who acknowledged them and can be filtered to those
nobody has. Operators and administrators can acknowledge a finding from its details, and
approve a running-configuration snapshot from **Configuration**. Both are recorded in the
administration audit trail; viewers see them but cannot change them.

**Configuration baseline.** The first poll of a device used to accept its configuration
silently, even if it was already compromised. It now raises one `config-baseline-recorded`
finding with the forensic checks' results and an inventory to review. **After upgrading, expect
one such finding per device already monitored.**

- `scalar config approve <device> <snapshot>` records who reviewed a running configuration.
  `scalar status` shows the approval and how many changes followed it.
- An `ns.conf` edited on disk before SCALAR's first poll is reported as `config-saved-tamper`
  when the appliance claims to have no unsaved changes.
- Fix: the forensic checks no longer call a command policy unrestricted when it only allows
  `show` and `stat` commands, as SCALAR's own `scalar_ro` policy does.

**Documentation.** The README now starts with installation: a table to choose between the
native, Docker and Docker Desktop installs, a shared "What goes in config.yaml" guide, and
numbered steps for each method. Fixes where the docs and files disagreed:

- The native steps never ran `scalar device allow-network`, so the daemon could not reach the
  appliances once started (its unit denies all egress). It is now step 5; `egress.conf` is
  only for notification destinations, and its example and the unit's comments say so.
- The Docker steps now say to paste the `spki_pin` line into `config.yaml`.
- Upgrades run the installer from the repository checkout; `/opt/scalar` has no `deploy/`.
- The installer's printed next steps follow the README's order.
- Docker Desktop: no `sudo`, a `.env` port override, and why syslog collection is unreliable.

**Docker deployment.** `docker compose up -d --build` runs SCALAR on any Linux host with
Docker Engine and Compose v2, including hosts the native installer rejects (Ubuntu 22.04).
One image (`Dockerfile`, Python 3.12, hash-pinned dependencies, uid 10001) and a
`compose.yaml` with `init`, `db` (PostgreSQL 16), `migrate`, `scalar`, `web` and `rsyslog`
services. See README, "Install with Docker", and the new "Docker deployment" section of
`docs/threat-model.md`: the vault key is stored unsealed in a volume only the daemon mounts,
and egress is unrestricted until the script from `device allow-network --docker` is run.

- `SCALAR_VAULT_KEY_FILE`: keep the vault key in a file (0600) instead of systemd-creds;
  `bootstrap`, `vault restore` and `vault rekey` write it.
- `SCALAR_DB_PASSWORD_FILE`: database password from a file, registered for redaction.
- `SCALAR_WATCHDOG_SEC`: outside systemd, the daemon exits after an event-loop stall.
- New `scalar health` (status freshness for container health checks),
  `web serve --container` (HTTPS reverse proxy via `web.public_url`),
  `device allow-network --docker` (egress firewall script),
  `rsyslog-config --quarantine-limit`.
- `install.sh` points Ubuntu 22.04 hosts to the Docker quick start.

- Fix: on Ubuntu, rsyslog created per-sender syslog directories `0750` instead of `0770`
  (its `/etc/rsyslog.conf` sets `$Umask 0022`), so the daemon could not remove consumed
  source files. The generated drop-in now sets `$Umask 0002`. To upgrade, regenerate
  `/etc/rsyslog.d/60-scalar.conf` (README step 7) and rerun `deploy/install.sh`, which makes
  existing per-sender directories group-writable.
- Syslog housekeeping logs a warning and skips a source file it may not remove, instead of
  failing.

## 0.5.0

**Renamed from netrescale to SCALAR (breaking).** Install fresh; there is no in-place upgrade.
Package and CLI are `scalar`; service user/group `scalar` and `scalar-admin`; paths
`/etc/scalar`, `/var/lib/scalar`, `/var/log/scalar`, `/opt/scalar`; units `scalar.service` and
`scalar-web.service`; database `scalar`; environment variables `SCALAR_*`; appliance-side
account names `sc_nitro`, `sc_fim`, `sc_sweep`, `sc_syslog`. The vault/escrow file format is
unchanged apart from the renamed credential store file `scalar.vault-key`.

## 0.4.4

Security hardening release. Behavior changes to review before upgrading:

- Browser settings can no longer change appliance addresses, TLS trust files, credential
  references, new appliances or notification destinations. Edit those in the config file on
  the host, or set `web.allow_sensitive_settings: true` there.
- `notify.smtp.credential` now requires `starttls: true`.
- The control-socket peer check refuses when the peer identity cannot be read (Linux only in
  practice; other platforms are for development).
- Per-username login throttle; unauthenticated `/api/auth` no longer reports the version.
- HSTS adds `includeSubDomains`; the session cookie is `Secure` on any HTTPS request.
- Settings validation warns on HTTP dashboard, plain-TCP SIEM and SMTP without STARTTLS.
- `install.sh` installs a logrotate rule bounding the syslog quarantine file.
- Dependencies: certifi, opentelemetry-api and setuptools updated.
- Documentation uses the project name SCALAR.
- Project: MIT license, `SECURITY.md`, Dependabot, CI dependency/static/secret scanning.

## 0.4.3

Browser administration and monitoring (first public baseline).
