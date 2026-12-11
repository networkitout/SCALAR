# Docker deployment for SCALAR — design

Status: draft for review, 2026-12-11

## Intent

SCALAR installs only natively (`deploy/install.sh`), and the installer's preflight
(commit 93cfe37) needs `systemd-creds` (systemd ≥ 250) and Python ≥ 3.12. Ubuntu 22.04
(systemd 249, Python 3.10) fails it. The user expected SCALAR to ship as a Docker
deployment that carries its own requirements. This adds a second, supported way to run
SCALAR: `docker compose up` on any Linux host with Docker Engine and Compose v2, with no
host packages beyond Docker.

Success: on a Linux host, `docker compose up -d` brings up the daemon, the web dashboard
and PostgreSQL 16; `docker compose exec scalar scalar bootstrap`, `... cred set`, and
`... status` work; the security trade-offs of the container layout are written down in
`docs/threat-model.md`.

## Goals

- One `compose.yaml` and one `Dockerfile` at the repository root; zero host preparation
  beyond cloning the repo and installing Docker.
- Same application behaviour as native: same CLI, same config schema, same syslog file
  layout, same web/daemon split and control socket.
- Every security property that the container layout weakens or drops is named in the
  threat model, with what replaces it (if anything).

## Non-goals

- Kubernetes, Swarm, Podman-specific support, or publishing images to a registry.
- Replacing the native install; it remains the recommended deployment where it runs.
- Migrating an existing native install into containers (documented as manual: vault
  backup/restore works across both).
- TPM-bound keys inside containers.

## Anti-goals (fail even if it "works")

- The vault key or DB password visible in `docker inspect`, compose files, image layers,
  or environment variables.
- The web container able to read the vault, the vault key or the raw syslog archive.
- Syslog files keyed by an address other than the real NetScaler sender IP (for example
  the Docker bridge gateway) — that would silently break the anti-forgery property and
  device attribution.
- The dashboard reachable from the network by default.
- A stalled daemon that Docker reports as "running" forever.

## Constraints found in the code

- `scalar bootstrap`, `vault restore`, `vault rekey` call `systemd-creds encrypt/decrypt`
  (`secrets/systemd_creds.py`); the daemon loads the key from `$CREDENTIALS_DIRECTORY`
  (`runtime.default_key_loader`).
- `sdnotify.notify` already returns `False` when `NOTIFY_SOCKET` is unset and
  `watchdog_interval()` returns `None` without `WATCHDOG_USEC`; the daemon then never
  starts its watchdog task. Docker's restart policy restarts only exited containers,
  never "unhealthy" ones.
- The daemon writes `state_dir/status.json` every 10 s from an asyncio task
  (`status_loop`); `scalar status` treats > 60 s as stale and exits non-zero for any
  non-"healthy" state (including "degraded" with no devices).
- The daemon starts and keeps running with no vault/devices (`setup_error`), so it can be
  up before `bootstrap`. `Runtime.provider` loads the key lazily.
- Web ↔ daemon RPC is a Unix socket (`paths.control_socket`, `/run/scalar/control.sock`)
  authenticated with `SO_PEERCRED`: the server accepts its own uid; the client accepts a
  socket owned by its own uid or 0. Works across containers sharing a volume when both
  run as the same numeric uid (same kernel, no userns remap).
- The web validator (`config.Web._transport`) refuses a non-loopback `web.host` unless
  `web.public_url` or `web.allow_http` is set. Inside a container the listener must bind
  0.0.0.0 to be reachable through a published port.
- `web allow-http` restricts clients with systemd `IPAddressAllow=` on the web unit;
  `device allow-network` writes an `IPAddressAllow=` drop-in. Neither applies in Docker.
- Raw archive is hard-wired to `state_dir/archive`; the vault (and `vault.bak`) default to
  `state_dir/vault`. Natively the web unit hides both with `InaccessiblePaths=`.
- `rsyslog_conf()` writes files with `fileOwner="syslog" fileGroup="scalar"` (by name) into
  `{paths.log_dir}/syslog/<fromhost-ip>/<date>.log`.
- Database: `database_url` defaults to `postgresql+psycopg:///scalar` (Unix socket, peer
  auth). `install.sh verify_installation` checks peer auth with `runuser ... psql`.

## Decisions (made with the user)

1. **Vault key: plaintext key file in a volume only the daemon mounts** (option A).
   Rejected: passphrase unlock after every start (unattended restarts leave monitoring
   locked; an attacker who can force a restart blinds SCALAR); sealing with host
   `systemd-creds` (needs systemd ≥ 250 — not available on the 22.04 hosts this exists for).
2. **Syslog: rsyslog in its own container on the host network** (option A), same generated
   config. Rejected: host rsyslog + bind mount (host setup before `compose up`), in-process
   listener (loses rsyslog's disk queue across restarts; parsing/filing rework).
3. Accepted as proposed by me (user did not object):
   - Supervision: `restart: unless-stopped` + HEALTHCHECK on status freshness + an
     in-process stall watchdog that exits so Docker restarts.
   - PostgreSQL 16 as a compose service (image pinned by digest), internal network, no
     published port, password auth with the password in a generated secret file.
   - Egress: document the gap; `scalar device allow-network --docker` prints `DOCKER-USER`
     rules for an admin to review and apply.
   - Web: same image, separate container, published only on `127.0.0.1:8080`, no access
     to vault/key/archive.

## Approaches considered (overall shape)

- **A. One image, compose services per process (chosen).** `scalar` (daemon), `web`,
  `rsyslog`, `db`, plus a one-shot `init`. Mirrors the native process split and its
  privilege separation.
- B. Single container running daemon + web + rsyslog under a supervisor (s6/supervisord).
  Fewer moving parts for the operator, but loses per-process mounts (web would see the
  vault volume) and adds a supervisor to the trusted base.
- C. Systemd inside the container. Would let the existing units run unchanged, but needs a
  privileged/cgroup-writable container and still lacks `systemd-creds` host keys —
  worse isolation than A for no gain on 22.04.

## Design

### Image (`Dockerfile`, repo root)

Multi-stage, one file, two final targets:

- `build`: `python:3.12-slim-bookworm` pinned by digest. `pip install --require-hashes
  -r requirements.lock` into `/opt/scalar/venv`, then `pip install --no-deps
  --no-build-isolation .` (same as `install.sh`).
- `app` (default target): `python:3.12-slim-bookworm` (same digest), copies the venv; no
  compilers. Creates `scalar` user/group with fixed **uid/gid 10001** (no login shell,
  home `/var/lib/scalar`). `USER scalar`. `ENTRYPOINT ["scalar"]`,
  `CMD ["--config", "/etc/scalar/config.yaml", "daemon"]`.
  `ENV SCALAR_VAULT_KEY_FILE=/var/lib/scalar-key/scalar.vault-key`,
  `SCALAR_WATCHDOG_SEC=180`, `PYTHONDONTWRITEBYTECODE=1`.
  `HEALTHCHECK CMD ["scalar", "--config", "/etc/scalar/config.yaml", "health"]`
  (interval 30 s, start period 60 s, retries 3).
- `rsyslog`: from `app`, as root `apt-get install --no-install-recommends rsyslog`,
  creates user `syslog` (uid 10002) as a member of group `scalar` (gid 10001) so the
  generated `fileOwner/fileGroup` names resolve. Entrypoint script (`deploy/docker/
  rsyslog-entrypoint.sh`): `scalar --config /etc/scalar/config.yaml rsyslog-config >
  /etc/rsyslog.d/60-scalar.conf`, validate with `rsyslogd -N1`, then `exec rsyslogd -n
  -iNONE` with a minimal `/etc/rsyslog.conf` (no imuxsock/imklog; work directory for the
  disk queue on a volume; `$PrivDropToUser syslog` / `$PrivDropToGroup scalar` after
  binding 514).

### Compose services (`compose.yaml`, repo root)

| Service | Image target | User | Networks | Mounts |
|---|---|---|---|---|
| `init` (one-shot) | app | root | none | config dir (rw), export dir (rw), `db-secret`, `db-admin`, `state`, `vault`, `key`, `logs`, `run` (rw, to chown) |
| `db` | `postgres:16` @digest | postgres | `backend` (internal) | `pgdata`, `db-secret` (ro), `db-admin` (ro), `deploy/docker/initdb` (ro) |
| `migrate` (one-shot) | app | 10001 | `backend` | config (ro), `db-secret` (ro); runs `scalar db init` (idempotent) |
| `scalar` | app | 10001 | `backend`, `egress` | config (rw), export dir (rw), `state` (rw), `vault` (rw), `key` (rw), `logs` (rw — the tailer deletes consumed files), `run` (rw), `db-secret` (ro) |
| `web` | app | 10001 | `backend`, `egress` | config (ro), `state` (ro), empty tmpfs over `/var/lib/scalar/archive`, `run` (rw), `db-secret` (ro) |
| `rsyslog` | rsyslog | root → drops to syslog | `network_mode: host` | config (ro), `logs` (rw), `rsyslog-queue` (rw) |

- `init` runs once before the others (`depends_on: condition: service_completed_successfully`):
  chowns volumes to 10001 (logs: `syslog` dir 0770 owned 10002:10001), seeds
  `config.yaml` from `deploy/docker/config.docker.yaml` if absent, and generates the DB
  password into `db-secret/db_password` (32 random bytes, base64) if absent, mode 0444
  in a volume mounted only by `db`, `migrate`, `scalar`, `web`, and a throwaway PostgreSQL
  superuser password into `db-admin/postgres_password` (mounted only by `db`). Idempotent.
  `scalar` and `web` depend on `migrate` having completed.
- Config dir is a **host bind mount**, `${SCALAR_CONFIG_DIR:-./docker-data/config}` →
  `/etc/scalar`, so operators edit `config.yaml` on the host. Export dir is a host bind
  mount `${SCALAR_EXPORT_DIR:-./docker-data/export}` → `/export` in `scalar` only, for
  escrow files and vault backups (`docker cp` cannot read tmpfs). Other data are named
  volumes. My call: `./docker-data` next to `compose.yaml`; both paths are overridable.
- Volumes: `state` → `/var/lib/scalar`; `vault` → `/var/lib/scalar-vault`; `key` →
  `/var/lib/scalar-key` (**daemon only**); `logs` → `/var/log/scalar`; `run` →
  `/run/scalar` (control socket; daemon + web only); `pgdata`; `rsyslog-queue`.
- `deploy/docker/config.docker.yaml`: the example config with
  `paths.vault: /var/lib/scalar-vault/vault`,
  `paths.sealed_vault_key: /var/lib/scalar-key/scalar.vault-key`,
  `database_url: postgresql+psycopg://scalar@db:5432/scalar`.
- DB auth: `db` keeps the `postgres` superuser (`POSTGRES_PASSWORD_FILE` → `db-admin`).
  An initdb script (`deploy/docker/initdb/10-scalar.sh`) creates role `scalar`
  `NOSUPERUSER NOCREATEDB NOCREATEROLE` with the password from `db-secret` and database
  `scalar` owned by it — the same privileges as the native `createuser`/`createdb`
  (a superuser app role would allow `COPY … TO PROGRAM`). SCALAR reads the password from
  `SCALAR_DB_PASSWORD_FILE` (code change below) — never from env or config.
  `db` healthcheck `pg_isready -U scalar`; `scalar` and `web` depend on it being healthy.
- Hardening on `scalar`/`web`: `read_only: true`, `tmpfs: /tmp`, `cap_drop: [ALL]`,
  `security_opt: [no-new-privileges:true]`, `init: true`, `stop_grace_period: 30s`,
  `restart: unless-stopped`. `rsyslog`: `cap_drop: [ALL]`, `cap_add: [NET_BIND_SERVICE,
  SETUID, SETGID, CHOWN]`, no-new-privileges, `restart: unless-stopped`.
- `web`: `command: ["--config", "/etc/scalar/config.yaml", "web", "serve", "--container"]`,
  `ports: ["127.0.0.1:${SCALAR_WEB_PORT:-8080}:8080"]`, healthcheck overridden with an HTTP
  GET of the login page via Python (no curl in the image).
- Networks: `backend` (`internal: true`), `egress` (bridge, fixed subnet
  `${SCALAR_EGRESS_SUBNET:-172.31.250.0/24}` so firewall rules can name it).

### Code changes

1. **File key store** (`secrets/key_file.py`, new): `write_key_file(key, path)` (atomic,
   0600, base64 like systemd-creds payload, refuses to overwrite unless `replace=True`)
   and `read_key_file(path)` (rejects group/other-readable files and wrong length).
   `runtime.default_key_loader`: if `SCALAR_VAULT_KEY_FILE` is set, read it; else the
   existing `CREDENTIALS_DIRECTORY` / `unseal_key` path unchanged.
   CLI `bootstrap`, `vault restore`, `vault rekey`: when `SCALAR_VAULT_KEY_FILE` is set,
   write/read the key file instead of `seal_key`/`unseal_key`; the "already exists" check
   looks at that file. `bootstrap`'s `--escrow-out` must be a path the container can
   write; document `--escrow-out /dev/stdout`-style alternatives only if `write_escrow`
   supports it, otherwise document writing to `/tmp` then `docker compose cp` out
   Docker: `--escrow-out /export/escrow.json`, then move it off the host from
   `./docker-data/export/` and delete it (a path in `state` is not OK — web can read it;
   `/tmp` is tmpfs, which `docker cp` cannot read).
   `_chown_service` failures are expected in-container (already non-fatal) — silence
   the warning when already running as the target user.
2. **DB password file**: `store/database.py` (or where the engine is built): if
   `SCALAR_DB_PASSWORD_FILE` is set and the URL has no password, read the file and set
   it as the connection password (SQLAlchemy `URL.set(password=...)`), register it with
   the redaction registry. Never logged.
3. **Container watchdog** (`daemon/sdnotify.py` or `daemon/watchdog.py`): when
   `WATCHDOG_USEC` is unset and `SCALAR_WATCHDOG_SEC` is set, the daemon runs an asyncio
   heartbeat task (every ≤ 30 s) and a daemon thread that, if the heartbeat is older than
   `SCALAR_WATCHDOG_SEC`, logs one line and calls `os._exit(70)`. Never active under
   systemd (systemd's watchdog wins). Docker's restart policy then restarts the container.
4. **`scalar health`** (new CLI command): exit 0 iff `status.json` exists and is < 60 s
   old; no DB access, no output beyond one line. (`status` stays as is.)
5. **`web serve --container`**: binds `0.0.0.0:<web.port>` instead of `web.host`, allowed
   only when the configured `web.host` is loopback (meaning "host-local", delivered by the
   compose publish on 127.0.0.1) and `allow_http` is false; otherwise refuses with an
   explanation. HTTPS/`public_url` setups keep their configured behaviour. Container
   detection is not automatic — the flag is explicit in `compose.yaml`.
6. **`device allow-network --docker`**: prints (does not apply) an iptables `DOCKER-USER`
   rule set: from `SCALAR_EGRESS_SUBNET` (or `--subnet`), accept established/related,
   accept to each device `nsip` (NITRO port), commented placeholders for SMTP/SIEM/webhook,
   drop the rest. No root check in this mode.
7. **Quarantine bound**: natively logrotate caps `quarantine.log` at 50M×3. `rsyslog-config
   --quarantine-limit 50m` adds omfile `rotation.sizeLimit` with a
   `rotation.sizeLimitCommand` script shipped in the rsyslog image that keeps 3
   compressed copies; the Docker entrypoint passes it. The host-side nftables rules from
   `rsyslog-config --nft` still apply (rsyslog is in the host network namespace).
8. `web allow-http` and non-`--docker` `device allow-network` refuse with a Docker hint
   when `SCALAR_VAULT_KEY_FILE` is set (they edit systemd units that don't exist there).

### Docs

- README: new section **"Quick start: Docker (any Linux host)"** next to "Quick start:
  Ubuntu 24.04": prerequisites, `docker compose up -d`, edit `docker-data/config/
  config.yaml`, `exec scalar scalar bootstrap --escrow-out /tmp/escrow.json` +
  `docker compose cp`, `cred set`, `device pin`, `restart rsyslog` after device changes,
  `docker compose restart scalar` after bootstrap and the first `cred set` (the daemon
  waits for a reload after a non-transient setup error, as natively it is started only
  after setup), `web user-set` (run in the `scalar` container), SSH tunnel to 127.0.0.1:8080, upgrade
  (`git pull && docker compose build && docker compose up -d`), backups (which volumes;
  never back up `key` with `vault`).
- `install.sh` preflight failure message on 22.04: point to the Docker quick start.
- `docs/threat-model.md`: a "Docker deployment" section (below).
- CHANGELOG entry.

### Threat-model changes (`docs/threat-model.md`, new section)

| Native property | Docker deployment |
|---|---|
| Vault key sealed with host key (`credential.secret`), useless if copied alone | Key is plaintext base64 in the `key` volume (`/var/lib/docker/volumes/…`, root-only). Copying the volume to another host works. **Volume backups must keep `key` and `vault` apart.** |
| Root can unseal the key | Root **and every member of the `docker` group** (root-equivalent) can read it, `exec` into the daemon, or mount the volume |
| Hardened unit: no caps, `ProtectSystem=strict`, syscall filter, private users/tmp/devices | `cap_drop: ALL`, read-only rootfs, no-new-privileges, Docker's default seccomp profile, non-root uid 10001. No equivalent of the extra `SystemCallFilter=~…` sets, `ProtectProc`, `PrivateUsers` |
| Egress allowlist (`IPAddressAllow=`) | **None by default.** `device allow-network --docker` prints `DOCKER-USER` rules; until an admin applies them, the daemon and web can reach any address |
| PostgreSQL peer auth (OS identity) | Password auth over an internal Docker network; password in the `db-secret` volume, readable inside `db`, `migrate`, `scalar`, `web`. App role is still non-superuser |
| Control socket trusts uid `scalar` | Trusts uid 10001 in any container mounting the `run` volume (only `scalar` and `web`) |
| Web: loopback listener; `allow-http` restricted by `IPAddressAllow=` | Container listens on 0.0.0.0 inside its own netns; reachable only via the `127.0.0.1` publish. Changing the publish to `0.0.0.0` exposes it (and Docker publishes bypass ufw). `allow-http` is not supported in Docker; use an SSH tunnel or an HTTPS reverse proxy. All browser clients appear as the bridge gateway IP, so login throttling is per-host, not per-client (same as tunneled native access) |
| Web cannot see vault/archive (`InaccessiblePaths=`) | Separate `vault`/`key` volumes not mounted in `web`; empty tmpfs masks `state/archive` |
| rsyslog drops privileges on the host | rsyslog container on the host network namespace, starts as root with 4 capabilities, drops to `syslog` |

### Testing

- Unit (CI, run on macOS too where possible; Linux-only bits marked `linux`):
  key file round trip, permission rejection, wrong length, no-overwrite; key-loader
  precedence (`SCALAR_VAULT_KEY_FILE` > `CREDENTIALS_DIRECTORY` > `unseal_key`);
  CLI `bootstrap`/`restore`/`rekey` with the key-file env (no `systemd-creds` on PATH);
  `sdnotify.notify` no-op without `NOTIFY_SOCKET`; container watchdog fires on a stalled
  heartbeat (injected exit function, short timeout) and is off when `WATCHDOG_USEC` is set;
  `scalar health` fresh/stale/missing; `web serve --container` accepts loopback config,
  refuses non-loopback/allow_http; DB password file applied and redacted;
  `allow-network --docker` output.
- Static: `docker compose config` validates; a test asserting `compose.yaml` never mounts
  `key`/`vault` into `web`/`rsyslog` and publishes web only on 127.0.0.1.
- Manual smoke (documented, run by the builder on a Linux Docker host before claiming
  done): `docker compose up -d --build`; all services healthy; `exec scalar scalar
  bootstrap`, `cred set --stdin`, `status`; `web user-set` and login through
  127.0.0.1:8080; send a test syslog line over TCP 514 from a non-loopback address
  and confirm the file lands under its real source IP; `docker compose exec scalar kill 1`
  and confirm Docker restarts it (the stall watchdog itself is unit-tested: a SIGSTOPped
  process cannot exit).

## Left to the builder

- Exact image digests; non-root ownership details in `init`; rsyslog base `rsyslog.conf`.
- Web container healthcheck form.
- Wording of README and threat-model text within the table above.
