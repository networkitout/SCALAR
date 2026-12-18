# Changelog

## Unreleased

**Collection without NITRO.** Each device now chooses where its ns.conf and firmware build
come from (`config_source`), and whether NITRO is used at all (`nitro`). Existing
configurations are unchanged: both default to NITRO.
- `config_source: ssh` reads the running and saved config, change times and firmware over
  read-only SSH (asyncssh). Only four `show` commands can be sent, enforced in code; the host
  key is pinned with `ssh_hostkey`; one attempt per connection with the `sc_ssh` vault
  credential (password or SSH key), never retried after a rejection. `scalar snippets` prints
  the `sc_ssh` account and its command policy.
- `config_source: dropfolder` ingests ns.conf files written by existing backup tooling into the
  same snapshot history, so diffs, risk scoring, forensics and `/api/v1/devices/<name>/config`
  work unchanged. Files are untrusted: size limits, no symlinks, hard links, set-id or
  world-writable files, no archives, read only once settled. A name containing `running` is a
  running config; anything else is a saved ns.conf. The firmware build comes from the
  `#NS14.1 Build 47.46` header, and the CVE feature gates from the config text.
  `dropfolder-stale` fires when no new file arrives within `stale_after_hours`.
- With `nitro: false` a device needs no NITRO account, TLS pin or CA bundle. File-integrity
  monitoring, log pulls and live feature detection report "not available for this source"
  instead of failing health.
- Each device's source and its health appear in `status.json` (`source`, `config`), on the
  Health page, in the Settings device editor and in `/api/v1/devices`. `nitro` in
  `status.json` keeps its meaning for NITRO-sourced devices.
- The drop folder (`paths.dropfolder`, default `/var/lib/scalar-drop`) is read-only in
  `deploy/scalar.service` (`ReadOnlyPaths=`) and a read-only bind mount (`docker-data/dropfolder`)
  for the `scalar` container in `compose.yaml`. Docker egress rules open the SSH port for
  `ssh` devices. New dependency: `asyncssh`.
- `mode: active` (SSH log pulls and host sweeps) is still unavailable; its warning now points
  to `config_source: ssh`.

**Programmatic API.** A stable, read-only JSON API under `/api/v1` on the dashboard service,
authenticated with expiring bearer tokens. *Platform* tokens belong to the installation and
survive staff changes: administrators manage them under Users > API tokens or with `scalar web
token-create | token-list | token-revoke`. *Personal* tokens belong to one account (My account >
My API tokens), are capped at its role and stop working when it is disabled, deleted or
its password changes. `viewer` tokens read daemon telemetry, devices, findings, events and redacted
ns.conf history and diffs (also as plain text). `operator` tokens also read raw syslog from the
archive, pulled appliance log files and hunt runs, through the audited daemon. Tokens cannot
reach any `POST` route. See "Programmatic API" in the README.

**Review fixes for the API and Docker HTTPS site.**
- The daemon writes a redacted, vault-scrubbed copy of every ns.conf snapshot; the dashboard
  and `/api/v1` serve only those (the web service never has vault secrets to scrub with).
- Daemon calls on behalf of an API token carry the token ID the web service verified. A
  revoked or replaced token gets nothing, an `api.` name is never an account, and new
  account names cannot start with `api.`.
- API tokens are accepted only under `/api/v1`, not on the dashboard's routes.
- A malformed token file is rejected cleanly; failed-token tracking keeps 20 entries per address.
- `nginx-scalar.conf` uses `listen ... ssl http2` (Ubuntu 24.04's nginx 1.24 rejects
  `http2 on;`), and `nginx-scalar-install.sh` restores the previous SCALAR site if `nginx -t`
  fails on a rerun.

**Second review round.**
- Scrubbed ns.conf copies carry the vault state they were made with; after a credential is
  added or rotated, older copies are withheld (`503`) within 15 seconds until rewritten. A
  scrubbing failure no longer blocks recording a capture, and a damaged history entry is
  skipped by the backfill instead of stopping the daemon.
- SSH: one deadline covers opening the channel as well as reading the output; a cut-off or
  unparseable config is refused before it is stored; the exposure check and the dashboard's
  poll and probe reuse the poller's connection (one SSH session per device; credential tests
  still log in afresh), and feature gates come from the running config.
  A damaged `ssh_hostkey` is rejected when the settings are saved.
- Drop folder: non-UTF-8 files are refused; the first file from a new folder is a quiet
  baseline, recorded in one step with the files it keeps as history; unreadable files no
  longer block newer ones; a delayed older backup cannot hide a newer firmware build; and a
  firmware-only change is seen against snapshots recorded by earlier releases.
- `nginx-scalar-install.sh` picks the first enabled site whose certificate covers the host name.

**Clean configuration on install.** `deploy/config.example.yaml` and
`deploy/docker/config.docker.yaml` no longer ship placeholder appliances, an HA pair or
notification destinations (SCALAR tried to deliver to the placeholders). Add your own in the
file or the dashboard; the README shows each section's shape. Tests use
`tests/fixtures/config.sample.yaml`.

**Docker fixes.** A checkout made with a restrictive umask (for example 007) no longer stops
`db` from starting: the PostgreSQL init script now comes from the image through a `db-initdb`
volume instead of a bind mount, and every file the image copies has an explicit mode (this also
lets rsyslog run `scalar-rotate-quarantine`). `deploy/docker/nginx-scalar.conf` and
`nginx-scalar-install.sh` add HTTPS dashboard access on port 8443 alongside other sites.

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
