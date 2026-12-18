# SCALAR threat model

## What we protect

| Asset | Where | Why it matters |
|---|---|---|
| NetScaler credentials (`sc_nitro`, `sc_ssh`, `sc_sweep`) | `/var/lib/scalar/vault` (AES-256-GCM) | `sc_sweep` is a superuser on every appliance; `sc_ssh` may run only four `show` commands |
| Vault master key | `/etc/credstore.encrypted/scalar.vault-key` (systemd-creds, host key); Docker: `scalar_key` volume, unsealed (see below) | It decrypts the vault |
| Escrow / backup files | Offline (operator's custody) | With the passphrase, they recover the vault on any host |
| Config history | `/var/lib/scalar/configs` (raw, 0600) | Forensic record. Contains NetScaler-encrypted secrets and password hashes |
| Findings | PostgreSQL findings/outbox, SIEM, email | Incident evidence |
| Raw syslog | `/var/lib/scalar/archive`, daily zstd frames and manifests | Unredacted forensic data; treat backups as sensitive |
| Web login hashes | `/var/lib/scalar/web-users.json` (Argon2id, 0600) | Authorizes browser access to monitoring evidence |

## Trust boundaries

1. **NetScaler → SCALAR.** The appliances may be compromised, which is the reason this
   tool exists. Everything they return is untrusted input: parsers never execute it, and
   log lines are matched with regexes and never evaluated.
2. **SCALAR → NetScaler.** SCALAR is read-only: the NITRO client allows only GET and
   login/logout, and appliance changes are printed for a human to apply. TLS keys are
   pinned, so a man-in-the-middle can't collect credentials.
3. **Root on the SCALAR server.** Root is trusted. Without a TPM, root can unseal the
   vault key and read every credential. This is the main residual risk; see below.
4. **Outbound notifications.** Email, webhooks and the SIEM receive redacted diffs and
   findings, never secrets. Payloads are checked against the in-memory secret values before
   sending, and a hit blocks the send.
5. **Browser access.** The separate dashboard uses local accounts, bounded Argon2 verification,
   login throttling, opaque HttpOnly/SameSite sessions, host/origin validation and CSRF checks.
   It has no vault key or appliance client. It is loopback-only by default; network access
   normally uses HTTPS, Secure cookies and a trusted local reverse proxy. Explicit
   `web.allow_http` opt-in supports trusted internal HTTP with a restricted client allowlist.
   In that mode, passwords, session cookies, submitted credentials and monitoring data are
   exposed to on-path observers; the network is part of the trust boundary. Authentication,
   CSRF and origin checks remain active. Local administrator,
   operator, and viewer roles are enforced by both the web API and daemon control socket.
   Mutations require recent authentication and produce administration audit records.
   SSO and MFA are not built in. Settings saved from the browser cannot change appliance
   addresses, TLS trust files, credential references, new appliances or notification
   destinations (`web.allow_sensitive_settings`, host-managed and false by default), so a
   compromised administrator session cannot redirect vault credentials to another host.

## Threats and mitigations

| Threat | Mitigation |
|---|---|
| Server compromise (root) exposes every NetScaler credential | Harden and monitor this server. `sc_nitro` is least-privilege (show/stat only). Restrict NSIP management access by ACL. Rotate credentials (`cred rotate`; an age finding fires after 90 days). Revisit when a TPM is available (`--with-key=host+tpm2`) |
| Stolen disk or backup of the server | The vault is useless without `/var/lib/systemd/credential.secret`. A full disk image includes it, so treat server backups as sensitive |
| Lost server, no recovery path | Passphrase escrow file and `vault backup`/`restore`. Test the restore on a VM |
| Credential spraying locks out NetScaler accounts | Lockout guard: one rejection blocks that credential on that device until it is rotated |
| MITM on the management network | SPKI pinning, checked before any HTTP bytes (and credentials) are sent. A pin change is a critical finding and polling stops |
| Attacker hides changes from the monitor | Independent running/saved config checks, recoverable findings, audit-command candidates when the feed is fresh, HA config comparison, and syslog-silence alerts. Polling can miss transient changes |
| Attacker tampers with logs | Ingest truncation detection and a raw archive whose hash-chain head is included in the daily digest. SSH pull cross-checks remain unimplemented |
| Secrets leak through logs or alerts | `Credential` objects never print secrets. A redacting log filter runs on all output. Outbound payloads are checked before sending. CLI arguments never carry passwords |
| Malicious config content (e.g. huge or odd quoting) | The tokenizer is bounded per line and rejects unterminated quotes. Diffs are capped in alerts |
| Vault file tampering or corruption | AES-GCM authentication with AAD binding each entry to its name and key id. A key-check block detects a wrong key. Writes are atomic, with a `.bak` copy |
| SCALAR itself is exploited | Hardened systemd unit (no capabilities, `ProtectSystem=strict`, syscall filter, private users/tmp/devices, egress IP allowlist). Hash-pinned dependencies |

## Docker deployment

The Docker deployment (README, "Install with Docker") runs the same code with the same
web/daemon split, but without systemd. These properties differ from the native install:

| Native install | Docker deployment |
|---|---|
| Vault key sealed with the host key (`/var/lib/systemd/credential.secret`); a copy of the sealed file alone is useless | The key is stored **unsealed** (base64, mode 0600, uid 10001) in the `scalar_key` volume under `/var/lib/docker/volumes` (root-only). A copy of that volume decrypts the vault on any host. **Back up `scalar_vault` and `scalar_key` separately, never together**; escrow files and `vault backup` are the portable recovery path |
| Root can unseal the key | Root **and every member of the `docker` group** can read the key: `docker` group membership is root-equivalent (exec into the daemon, mount the volume). Limit it like root |
| Hardened unit: no capabilities, `ProtectSystem=strict`, extra syscall filter sets, private users/tmp/devices, `ProtectProc=invisible` | `scalar`/`web`: non-root uid 10001, `cap_drop: ALL`, read-only root filesystem, `no-new-privileges`, Docker's default seccomp profile. No equivalent of the extra `SystemCallFilter=~…` sets, `PrivateUsers=` or `ProtectProc=` |
| Egress allowlist (`IPAddressDeny=any` + `IPAddressAllow=`) | **No egress restriction until an admin applies firewall rules.** `scalar device allow-network --docker` prints a script that installs a `SCALAR-EGRESS` chain, jumped to from the top of `DOCKER-USER`, for SCALAR's egress subnet. Until it runs, and after any Docker restart until it runs again, the daemon and dashboard can reach any address |
| PostgreSQL peer authentication (OS identity) | Password authentication on an internal Docker network (no published port). The password is generated on first start into the `scalar_db-secret` volume, readable inside `db`, `migrate`, `scalar` and `web`; never in environment variables or compose files. SCALAR's database role is still not a superuser |
| Control socket trusts the `scalar` OS user | Trusts uid 10001 in any container that mounts the `scalar_run` volume (only `scalar` and `web`) |
| Dashboard on a loopback listener; `web allow-http` limited by `IPAddressAllow=` | The dashboard listens on all interfaces of its own container network namespace and is published only on the host's `127.0.0.1`. Publishing it on another address exposes it, and Docker's published ports bypass host firewalls such as ufw. **Docker Engine 27 and earlier** also forward traffic that a host on the same layer-2 network routes directly to the container address (`172.31.250.x:8080`); use Docker 28 or later, or drop such traffic in `DOCKER-USER`. The dashboard still requires a login. A host reverse proxy reaches it from the egress gateway address, whose `X-Forwarded-*` headers are trusted `web allow-http` is not available; use an SSH tunnel or an HTTPS reverse proxy. Every browser appears to come from the bridge gateway address, so login throttling applies per host, as for SSH-tunneled access natively |
| `InaccessiblePaths=` hides the vault, its backup and the raw archive from the dashboard | `web` does not mount the vault, key or export volumes; an empty tmpfs hides `state/archive`; the state volume is read-only |
| rsyslog drops privileges on the host | rsyslog runs in a container in the host network namespace (needed to see the real sender IP), starts as root with `NET_BIND_SERVICE`, `SETUID`, `SETGID`, `CHOWN`, and drops to `syslog:scalar` after binding TCP 514. Restrict 514 with the host nftables rules from `scalar rsyslog-config --nft` |
| `WatchdogSec=` restarts a stalled daemon | The daemon exits itself after a 180 s event-loop stall (`SCALAR_WATCHDOG_SEC`) and Docker's restart policy restarts it. Docker has no start limit, so a crash loop never ends in a "failed" state: monitor the restart count |
| `/var/lib/scalar` on the host disk | Escrow files are written to the host directory `docker-data/export` (owned by uid 10001); move them offline and delete them as with the native `/root` copy |

## Known gaps (tracked in design.md)

- **NetScaler formats:** log line formats and some NITRO response shapes come from
   documentation and public research. `scalar probe` confirms read-only NITRO access,
   not all log formats. Inspect actual archived events on one production HA secondary
   before expanding the rollout.
- **Local trust:** PostgreSQL peer authentication and the local control socket trust the
   service OS user. The daemon checks the named account's role but a compromise of that OS
   identity is inside the local trust boundary. Root CLI bootstrap/rekey remains direct.
- **Configuration administration:** the daemon can atomically replace application config;
   the web sandbox cannot. Host-managed paths and OS group changes require offline migration.
   A web administrator can change monitoring targets or suppress monitoring by configuration,
   so administrator accounts must be limited to trusted operators.
- **Lockout state:** process-local, so restarts and independent CLI commands can retry
   rejected credentials. Do not rely on the guard across process lifetimes.
- **Restart correlation:** session and threshold windows are in memory. Pending records,
   input offsets, config comparisons, archive data and notification jobs survive restarts.
- **Per-account source restriction:** NetScaler has none, so management ACLs affect all
  administrators.
- **Bitwarden provider:** deferred. Only the local vault exists in v1.

## Collection without NITRO

| Threat | Mitigation |
|---|---|
| A rogue host answers SSH on the NSIP and harvests `sc_ssh` | The host key must equal the pinned `ssh_hostkey`; a mismatch fails the handshake before authentication and raises a critical finding |
| A code path sends a mutating CLI command over SSH | `transport/ssh.py` refuses any command outside an exact four-entry allowlist before a channel is opened; the `sc_ssh` command policy allows the same four commands |
| Repeated SSH logins lock out the account | One authentication attempt per connection; a rejected credential is blocked by the lockout guard until rotated |
| A drop-folder file is crafted to read other files or exhaust the daemon | Files are opened with `O_NOFOLLOW` relative to the folder; symlinks, hard links, non-regular, set-id and world-writable files are refused; size is capped; archives are refused, never unpacked; nothing is executed; the folder is mounted read-only |
| An attacker stops the backup job so changes go unseen | `dropfolder-stale` fires when no new file arrives within `stale_after_hours`, and the device shows as degraded |
| The drop folder is repointed at sensitive files from the web | `paths.dropfolder` and `dropfolder.path` are host-managed; the dashboard cannot change them unless `web.allow_sensitive_settings` is set in the file |

