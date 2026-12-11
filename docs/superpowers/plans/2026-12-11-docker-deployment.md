# Docker Deployment Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `docker compose up -d` runs SCALAR (daemon, web, rsyslog, PostgreSQL 16) on any Linux Docker host, with `bootstrap`, `cred set` and `status` working through `docker compose exec`.

**Architecture:** One multi-stage `Dockerfile` (targets `app`, `rsyslog`) and a `compose.yaml` with services `init`, `db`, `migrate`, `scalar`, `web`, `rsyslog`. Small code changes let the existing CLI/daemon run without systemd: a file key store selected by `SCALAR_VAULT_KEY_FILE`, a DB password file, an in-process stall watchdog, a `health` command, `web serve --container`, and Docker-specific egress/quarantine output.

**Tech Stack:** Python 3.12, Typer, SQLAlchemy/psycopg, uvicorn, Docker Engine + Compose v2, rsyslog (Debian bookworm), postgres:16.

**Spec:** `docs/superpowers/specs/2026-12-11-docker-deployment-design.md`

## Global Constraints

- Container uid/gid for `scalar`: **10001:10001**; rsyslog's `syslog` user uid **10002**, member of gid 10001.
- Env names: `SCALAR_VAULT_KEY_FILE`, `SCALAR_DB_PASSWORD_FILE`, `SCALAR_WATCHDOG_SEC` (180), `SCALAR_EGRESS_SUBNET` (default `172.31.250.0/24`), `SCALAR_CONFIG_DIR` (default `./docker-data/config`), `SCALAR_EXPORT_DIR` (default `./docker-data/export`), `SCALAR_WEB_PORT` (default 8080).
- Container paths: config `/etc/scalar`, state `/var/lib/scalar`, vault `/var/lib/scalar-vault/vault`, key `/var/lib/scalar-key/scalar.vault-key`, logs `/var/log/scalar`, control socket dir `/run/scalar`, DB secret `/run/scalar-db/db_password`, export `/export`.
- Install deps with `pip install --require-hashes -r requirements.lock`; base image `python:3.12-slim-bookworm` and `postgres:16` pinned by digest.
- No secret (vault key, DB password) in env vars, compose files, image layers or logs.
- `web` never mounts `vault`, `key`, export dir; `rsyslog` never mounts `vault`, `key`, `run`, `state`; web published only on `127.0.0.1`.
- Native behaviour unchanged when the new env vars are unset.
- Commit messages end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. Don't push.

## Review Focus

1. Key file copied in with loose permissions (0644) or the wrong length → daemon/CLI refuse with a message naming the file, never load it.
2. `bootstrap` run a second time in Docker → refuses, key file and vault untouched.
3. Daemon started before `bootstrap` (fresh `compose up`) → `scalar health` still passes (status.json fresh), so Docker does not restart-loop it; `status` shows the setup error.
4. DB password file with a trailing newline (as `echo > file` writes) → newline stripped, login works; password registered with the redaction registry.
5. `web.host` set to a non-loopback address (or `allow_http: true`) with `web serve --container` → refuses rather than binding 0.0.0.0 behind the operator's back.

---

### Task 1: File key store and Docker-aware vault commands

**Files:**
- Create: `src/scalar/secrets/key_file.py`
- Modify: `src/scalar/runtime.py` (`default_key_loader`), `src/scalar/cli/main.py` (`bootstrap`, `vault_restore`, `vault_rekey`, `_chown_service`)
- Test: `tests/unit/test_key_file.py`, `tests/unit/test_cli.py`

**Interfaces:**
- Produces: `KEY_FILE_ENV = "SCALAR_VAULT_KEY_FILE"`; `key_file_path() -> Path | None` (from env); `write_key_file(key: bytes, path: Path, *, replace: bool = False) -> None` (atomic via `atomic_write`, mode 0600, base64 + `\n` — reuse `_encode_key`/`_decode_key` from `systemd_creds`); `read_key_file(path: Path) -> bytes` raising `KeyFileError(VaultError)` on missing file, `st_mode & 0o077`, bad base64 or wrong length. CLI helpers `_store_key(cfg, key, *, replace)` / `_load_sealed_key(cfg)` / `_sealed_key_exists(cfg)` that pick the key file when `key_file_path()` is set, else `seal_key`/`unseal_key`/`cfg.paths.sealed_vault_key.exists()`.

- [ ] **Step 1: Write failing tests** in `tests/unit/test_key_file.py`: `test_round_trip` (write then read returns key; file mode `0o600`), `test_refuses_group_readable` (chmod 0o640 → `KeyFileError` with path in message), `test_refuses_wrong_length`, `test_refuses_overwrite_without_replace`, `test_replace_overwrites`, `test_loader_prefers_key_file` (env `SCALAR_VAULT_KEY_FILE` and `CREDENTIALS_DIRECTORY` both set → key file used), `test_loader_native_unchanged` (no env → `unseal_key` called, monkeypatched).
  In `tests/unit/test_cli.py`: `test_bootstrap_with_key_file` (env set, `shutil.which` patched to return None for systemd-creds, passphrase via patched `cli._prompt_secret`; exit 0, key file and vault exist, escrow written), `test_bootstrap_twice_refuses` (second run exit 1, key file bytes unchanged), `test_rekey_with_key_file` (new key in file opens rekeyed vault).
- [ ] **Step 2:** `pytest tests/unit/test_key_file.py tests/unit/test_cli.py -k "key_file or bootstrap or rekey" -q` → FAIL (module missing).
- [ ] **Step 3: Implement** `secrets/key_file.py`; in `runtime.default_key_loader` check `key_file_path()` first; route the three CLI commands through the helpers. `_chown_service`: skip silently when `os.geteuid() == pwd.getpwnam(user).pw_uid`.
- [ ] **Step 4:** same pytest command → PASS; full `pytest -q` still green.
- [ ] **Step 5: Commit** `Add file key store for container deployments`.

### Task 2: Database password file

**Files:**
- Modify: `src/scalar/store/database.py` (`Database.__init__`)
- Test: `tests/unit/test_database.py`

**Interfaces:**
- Produces: `database_url_with_password(url: str) -> URL` — if `SCALAR_DB_PASSWORD_FILE` is set and the URL has no password, returns `make_url(url).set(password=<file contents stripped of trailing "\n">)` and registers the password with `scalar.redact.registry`; otherwise `make_url(url)`. `Database.__init__` passes its result to `create_engine`.

- [ ] **Step 1: Failing tests:** `test_password_file_applied` (file `"s3cret\n"` → `.password == "s3cret"`), `test_password_in_url_wins`, `test_no_env_unchanged`, `test_password_registered_for_redaction` (`registry.scrub("x s3cret y")` hides it), `test_missing_password_file_errors` (clear `ValueError` naming the env var).
- [ ] **Step 2:** `pytest tests/unit/test_database.py -k password -q` → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** → PASS.
- [ ] **Step 5: Commit** `Read the database password from SCALAR_DB_PASSWORD_FILE`.

### Task 3: Container stall watchdog and `scalar health`

**Files:**
- Create: `src/scalar/daemon/watchdog.py`
- Modify: `src/scalar/daemon/service.py` (`run_service`), `src/scalar/cli/main.py` (new `health` command)
- Test: `tests/unit/test_watchdog.py`, `tests/unit/test_cli.py`

**Interfaces:**
- Produces: `container_watchdog_seconds() -> float | None` (value of `SCALAR_WATCHDOG_SEC` only when `WATCHDOG_USEC` is unset); `class StallWatchdog(timeout: float, *, check_every: float = 15.0, exit: Callable[[int], None] = os._exit)` with `beat() -> None`, `start() -> None` (daemon thread), `stop() -> None`; on stall logs one error line and calls `exit(70)`. `async def heartbeat(watchdog: StallWatchdog, every: float) -> None` loop. `run_service` starts both when `container_watchdog_seconds()` is not None, heartbeat every `min(30, timeout/6)`.
- `health` command: exit 0 and print `ok` iff `state_dir/status.json` exists and its `updated_at` is < 60 s old; else exit 1 with one line. No DB access.

- [ ] **Step 1: Failing tests:** `test_notify_noop_without_socket` (env cleared → `sdnotify.notify("READY=1") is False`); `test_watchdog_off_under_systemd` (`WATCHDOG_USEC` set → `container_watchdog_seconds() is None`); `test_watchdog_seconds_from_env`; `test_stall_triggers_exit` (timeout 0.2, check_every 0.05, no beats, injected exit records 70 within 1 s); `test_beats_prevent_exit`; `test_health_fresh` / `test_health_stale` / `test_health_missing` via `CliRunner` with a written `status.json`.
- [ ] **Step 2:** `pytest tests/unit/test_watchdog.py tests/unit/test_cli.py -k "watchdog or notify or health" -q` → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** → PASS.
- [ ] **Step 5: Commit** `Add container stall watchdog and scalar health`.

### Task 4: Container-aware CLI output (web bind, egress rules, quarantine cap, refusals)

**Files:**
- Modify: `src/scalar/web/server.py` (`serve`), `src/scalar/cli/main.py` (`web_serve`, `web_allow_http`, `device_allow_network`, `rsyslog_config`), `src/scalar/appliance.py`, `src/scalar/rsyslog.py`
- Create: `deploy/docker/rotate-quarantine.sh`
- Test: `tests/unit/test_cli.py`, `tests/unit/test_rsyslog.py`, `tests/unit/test_web.py`

**Interfaces:**
- Produces: `container_bind_host(cfg: Config) -> str` in `web/server.py` returning `"0.0.0.0"` when `ipaddress.ip_address(cfg.web.host).is_loopback and not cfg.web.allow_http and not cfg.web.public_url`, else raising `ValueError` explaining the compose publish is the access boundary; `serve(config_path: Path, *, container: bool = False)` uses it for `uvicorn.Config(host=...)`. CLI `web serve --container`.
- `docker_egress_rules(cfg: Config, subnet: str) -> str` in `appliance.py`: iptables-restore-style lines for chain `DOCKER-USER`: `-s <subnet> -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN`, one `-s <subnet> -d <nsip>/32 -p tcp --dport <nitro_port> -j RETURN` per device, commented `# -s <subnet> -d <SMTP/SIEM ip> ... -j RETURN` placeholders, then `-s <subnet> -j DROP`. CLI `device allow-network --docker [--subnet]` prints it (no root check; subnet default from `SCALAR_EGRESS_SUBNET` or `172.31.250.0/24`).
- `rsyslog_conf(cfg, port=514, quarantine_limit: str | None = None)`: when set, the quarantine `omfile` gets `rotation.sizeLimit="<limit>" rotation.sizeLimitCommand="/usr/local/bin/scalar-rotate-quarantine"`. CLI `rsyslog-config --quarantine-limit 50m`. The script keeps 3 gzip copies (`quarantine.log.1.gz`..`.3.gz`).
- When `SCALAR_VAULT_KEY_FILE` is set: `web allow-http` and `device allow-network` (without `--docker`) exit 1 with `not available in the Docker deployment; see README "Quick start: Docker"`.

- [ ] **Step 1: Failing tests:** `test_container_bind_loopback_config` (→ `"0.0.0.0"`), `test_container_bind_refuses_non_loopback`, `test_container_bind_refuses_allow_http`; `test_docker_egress_rules` (two devices → both `/32` lines, ESTABLISHED first, DROP last, subnet in every rule); `test_allow_network_docker_no_root` (geteuid 1000 → exit 0); `test_host_commands_refuse_in_docker` (env set → both commands exit 1 with "Docker"); `test_quarantine_limit` (output contains `rotation.sizeLimit="50m"`; without it, output is byte-identical to today's).
- [ ] **Step 2:** run those tests → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** → PASS; `ruff check src tests` and `mypy src` clean.
- [ ] **Step 5: Commit** `Add Docker modes for web serve, egress rules and rsyslog quarantine`.

### Task 5: Dockerfile, compose and container scripts

**Files:**
- Create: `Dockerfile`, `compose.yaml`, `.dockerignore`, `deploy/docker/config.docker.yaml`, `deploy/docker/init.sh`, `deploy/docker/rsyslog-entrypoint.sh`, `deploy/docker/rsyslog.conf`, `deploy/docker/initdb/10-scalar.sh`
- Test: `tests/unit/test_docker.py`

**Interfaces:**
- Consumes: env/paths from Global Constraints; `scalar health` (Task 3); `web serve --container` (Task 4); `rsyslog-config --quarantine-limit` (Task 4); `SCALAR_DB_PASSWORD_FILE` (Task 2); `SCALAR_VAULT_KEY_FILE` (Task 1).
- Service/volume layout exactly as the spec's compose table (including `migrate` running `scalar --config /etc/scalar/config.yaml db init`, `init` chowning and seeding, `db` initdb script creating a NOSUPERUSER `scalar` role, `web` with tmpfs over `/var/lib/scalar/archive`, rsyslog `network_mode: host` with `cap_drop: ALL` + `NET_BIND_SERVICE, SETUID, SETGID, CHOWN`).

- [ ] **Step 1: Failing tests** in `tests/unit/test_docker.py` (parse `compose.yaml` with `yaml.safe_load`): `test_web_has_no_secret_volumes` (no mount target under `/var/lib/scalar-vault`, `/var/lib/scalar-key`, `/export`); `test_rsyslog_has_no_secret_or_state_volumes`; `test_key_volume_only_in_daemon_and_init`; `test_web_published_on_loopback_only` (every `ports` entry starts with `127.0.0.1:`); `test_no_secret_env` (no env key containing `PASSWORD` other than `*_FILE`); `test_db_not_published`; `test_docker_config_validates` (`load_config(deploy/docker/config.docker.yaml)` succeeds and has the container paths); `test_dockerfile_uses_require_hashes_and_nonroot` (text contains `--require-hashes -r requirements.lock` and `USER scalar`, base image has `@sha256:`).
- [ ] **Step 2:** `pytest tests/unit/test_docker.py -q` → FAIL.
- [ ] **Step 3: Implement** the files. Look up current digests with `docker buildx imagetools inspect python:3.12-slim-bookworm` / `postgres:16`.
- [ ] **Step 4:** `pytest tests/unit/test_docker.py -q` → PASS; `docker compose config -q` → no output; `docker compose build` → succeeds.
- [ ] **Step 5: Commit** `Add Dockerfile and compose deployment`.

### Task 6: Smoke test on Docker

- [ ] **Step 1:** `docker compose up -d --build`; `docker compose ps` → `db` healthy, `init`/`migrate` exited 0, `scalar`/`web` healthy, `rsyslog` running.
- [ ] **Step 2:** `docker compose exec scalar scalar status` shows setup error (no vault) but `scalar health` → `ok`.
- [ ] **Step 3:** `docker compose exec scalar scalar bootstrap --escrow-out /export/escrow.json` (passphrase), file appears in `./docker-data/export/`; `printf 'pw\n' | docker compose exec -T scalar scalar cred set sc_nitro --stdin`; `docker compose exec scalar scalar cred list` lists it; `docker compose restart scalar`; `status` runs and reports DB counts.
- [ ] **Step 4:** `docker compose exec scalar scalar web user-set admin`; `curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8080/` → 200.
- [ ] **Step 5:** With a device `nsip` in config, `docker compose restart rsyslog`, send a line over TCP 514 from another container/host address; file appears under `logs/syslog/<real sender ip>/` (or `quarantine.log` for an unknown sender, with the real IP in the line).
- [ ] **Step 6:** `docker compose exec scalar kill 1` → container restarts (`docker compose ps` shows it up again).
- [ ] **Step 7:** `docker compose down -v`; record results in the commit message of Task 7.

### Task 7: Documentation

**Files:**
- Modify: `README.md` (new "Quick start: Docker (any Linux host)" section right after "Quick start: Ubuntu 24.04"), `docs/threat-model.md` (new "Docker deployment" section with the spec's table; add key/vault rows' Docker locations), `deploy/install.sh` (22.04 preflight message also points to the Docker quick start), `CHANGELOG.md`, `.gitignore` (`docker-data/`)
- Test: `tests/unit/test_install.py` (if it asserts the 22.04 message, update it)

- [ ] **Step 1:** Write the README section: prerequisites; `docker compose up -d`; edit `docker-data/config/config.yaml`; bootstrap → `/export/escrow.json`, move offline; `cred set`, `device pin`, `snippets`; `docker compose restart scalar`; `docker compose restart rsyslog` after device changes; nftables from `rsyslog-config --nft`; `device allow-network --docker`; `web user-set` in `scalar`; SSH tunnel; upgrades; backups (never back up `key` with `vault`); 22.04 note.
- [ ] **Step 2:** threat-model section; install.sh message; CHANGELOG.
- [ ] **Step 3:** `pytest -q`, `ruff check`, `mypy src` → green.
- [ ] **Step 4: Commit** `Document the Docker deployment`.
