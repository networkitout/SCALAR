# SCALAR

SCALAR monitors Citrix NetScaler ADC and Gateway appliances. It runs on a server of your own
that can reach the appliances' management addresses, and you use it through an administrative
CLI and an authenticated browser dashboard. It:

- **alerts on observed configuration changes** (running and saved, polled every 60 seconds), with a risk-scored,
  secret-redacted diff, unsaved-change ("drift") detection, and detection of an `ns.conf`
  edited on disk;
- **checks firmware builds** against the CVEs exploited in the wild (CitrixBleed,
  CitrixBleed 2, CVE-2025-6543/7775, the 2026 SAML and CVE-2026-88771 bulletins). It gates
  each CVE on whether the vulnerable feature (Gateway/AAA, SAML, IPv6 LB, ...) is configured;
- **hunts for indicators of compromise** in NetScaler logs with a tested YAML rule pack and
  session-hijack correlation;
- **stores NetScaler credentials in an encrypted local vault** (AES-256-GCM), with passphrase
  escrow for disaster recovery;
- **notifies** by email, by webhook (generic JSON or Slack) and to a SIEM (RFC 5424 over
  TLS, ECS-style JSON or CEF; built for Cribl → CrowdStrike NG-SIEM).

SCALAR is **read-only toward the NetScalers**. The NITRO client refuses anything but
GET (plus login/logout). Appliance setup is printed as commands for an admin to apply.

**Contents:** [Install](#install) · [Use the dashboard](#use-the-dashboard) ·
[Upgrade](#upgrade) · [Features and status](#features-and-status) ·
[Administer the platform](#administer-the-platform) ·
[Forensic analysis](#offline-forensic-analysis-no-service-or-appliance-access) ·
[Day-2 commands](#day-2-commands) · [Security model](#security-model-short-version) ·
[Development](#development)

## Install

### Choose an install method

| | Native | Docker on Linux | Docker Desktop (Mac, Windows) |
|---|---|---|---|
| **Use it for** | Production (recommended) | Production on hosts the native installer rejects, such as Ubuntu 22.04 | Trying SCALAR out |
| **Host needs** | Ubuntu 24.04, or any Linux with systemd 250+, Python 3.12+ and a `postgresql-16` package | Docker Engine with Compose v2 | Docker Desktop |
| **Vault key** | Sealed to this host with `systemd-creds` | Stored unsealed on a volume only the daemon can read | Same as Docker on Linux |
| **Syslog from appliances** | Yes | Yes | Not reliably ([why](#docker-desktop)) |
| **Steps** | [Install on Ubuntu 24.04](#install-on-ubuntu-2404) | [Install with Docker](#install-with-docker) | [Install with Docker](#install-with-docker), with the [Docker Desktop](#docker-desktop) changes |

The native installer checks what the host can do, not its release number. On a release
other than Ubuntu 24.04 it prints a note and continues. If something is missing, it lists
every missing item before it changes anything. Ubuntu 22.04 has systemd 249 and Python
3.10, so it can't run the native install: upgrade it to 24.04 or use Docker.

### Before you start

You need:

- **Network access:** the server must reach each NetScaler's management IP (NSIP) on HTTPS
  (TCP 443), and the NetScalers must reach the server on TCP 514 to send syslog. Without
  NITRO, see [Collecting ns.conf without NITRO](#collecting-nsconf-without-nitro): read-only
  SSH needs TCP 22 instead, and a drop folder needs no connection to the appliance at all.
- **A NetScaler administrator** to apply the commands SCALAR prints. They create read-only
  accounts for SCALAR and a syslog target; SCALAR never changes an appliance itself.
- **Notification destinations** (optional): an SMTP relay, a SIEM that accepts syslog over
  TLS, or a webhook URL.
- **A copy of this repository on the server.** Run every command in these steps from its
  folder:
  ```bash
  git clone https://github.com/networkitout/SCALAR.git
  cd SCALAR
  ```

### What goes in `config.yaml`

Both install methods use the same configuration file: `/etc/scalar/config.yaml` for a native
install, `docker-data/config/config.yaml` for Docker. The installer creates it from a template
([deploy/config.example.yaml](deploy/config.example.yaml), or
[deploy/docker/config.docker.yaml](deploy/docker/config.docker.yaml) for Docker) that has no
appliances and no notification destinations. Add yours, in the file or in the dashboard's
Settings (appliances and destinations there need `web.allow_sensitive_settings: true` in the
file):

| Section | What to set |
|---|---|
| `devices` | One entry per appliance: `name` (your label for it), `nsip` (its management IP) and `syslog_sources` (the NSIP plus any SNIPs that send syslog). Keep `mode: observe`. Set `spki_pin` from `scalar device pin` (a later step). Without NITRO, set `config_source` and `nitro: false` ([below](#collecting-nsconf-without-nitro)) |
| `ha_pairs` | One entry per HA pair, naming its two devices. Leave it empty if you have no pairs |
| `notify` | Only the destinations you use; SCALAR tries every one listed. Shapes below |
| `syslog.admin_networks`, `syslog.admin_users` | The networks your administrators work from and their user names. Left empty, the rules that flag administration from elsewhere stay off |

```yaml
devices:
  - name: ns-gw-01
    nsip: 192.0.2.10
    mode: observe
    spki_pin: "<output of scalar device pin>"
    syslog_sources: [192.0.2.10]
notify:
  smtp:
    host: smtp.example.internal
    port: 587
    starttls: true
    sender: scalar@example.com
    recipients: [netsec@example.com]
    # credential: local:smtp_relay      # only if the relay needs auth
    min_severity: medium
  siem:
    host: siem.example.internal
    port: 6514
    transport: tls                      # or tcp
    format: json                        # or cef
    min_severity: info
  webhook:
    url: https://hooks.example.com/REPLACE
    format: slack                       # or generic
    min_severity: high
```

Leave everything else at its default unless you have a reason to change it. `timezone` and
`date_format` already match the syslog settings that `scalar snippets` gives the appliances.
`scalar config validate` checks the file's structure; it doesn't check that pins or
addresses are real.

#### Collecting ns.conf without NITRO

Each device chooses where its running and saved ns.conf and its firmware build come from.
Existing entries don't change: `config_source` defaults to `nitro` and `nitro` to `true`.

| `config_source` | ns.conf from | Firmware build from (with `nitro: false`) | Appliance access |
|---|---|---|---|
| `nitro` (default) | NITRO `nsrunningconfig` / `nssavedconfig` | NITRO | HTTPS, `sc_nitro` |
| `ssh` | `show ns runningConfig`, `show ns ns.conf` over read-only SSH | `show ns version` | SSH, `sc_ssh` |
| `dropfolder` | files your backup tooling writes | the `#NS14.1 Build 47.46` header of the newest file | none |

`nitro: false` turns NITRO off for the device entirely: it then needs no `sc_nitro` account,
`spki_pin` or CA bundle. The NITRO-only features report *not available for this source* on the
Health page, in `status.json` and in `/api/v1/devices` instead of failing: file-integrity
monitoring (`fim`), appliance log pulls, and live feature detection. CVE exposure is still
assessed, with the feature gates (Gateway/AAA, SAML, IPv6, HDX) read from the collected
config. Keep `nitro: true` on an `ssh` or `dropfolder` device to take ns.conf from that source
but firmware, features, FIM and log pulls from NITRO. Changing `config_source` or `nitro` is
host-managed (like `nsip`), and turning NITRO off raises a "coverage reduced" finding.

```yaml
devices:
  - name: ns-gw-01                 # read-only SSH
    nsip: 192.0.2.10
    config_source: ssh
    nitro: false
    ssh_hostkey: "ssh-ed25519 AAAAC3Nz..."   # ssh-keyscan -t ed25519 192.0.2.10, without the host
    # ssh_credential: local:sc_ssh            # the default (defaults.ssh_credential)
    # ssh_port: 22
    syslog_sources: [192.0.2.10]
  - name: ns-gw-02                 # drop folder: /var/lib/scalar-drop/ns-gw-02/
    nsip: 192.0.2.11
    config_source: dropfolder
    nitro: false
    # dropfolder: {path: /srv/backups/ns-gw-02, stale_after_hours: 26}
    syslog_sources: [192.0.2.11]
defaults:
  ssh_interval: 300                # seconds between SSH checks (min 60)
  dropfolder: {stale_after_hours: 26, max_bytes: 33554432, settle_seconds: 60}
paths:
  dropfolder: /var/lib/scalar-drop # host-managed; one subfolder per device name
```

**Read-only SSH.** SCALAR sends only `show ns config` (change and save times), `show ns
runningConfig`, `show ns ns.conf` and `show ns version`. The allowlist is enforced in code
(`src/scalar/transport/ssh.py`), not just by the appliance's command policy, and it never asks
for a shell or PTY. The host key must match `ssh_hostkey` exactly, so a changed key fails
before any credential is sent and raises a critical finding. The `sc_ssh` vault entry logs in
with its SSH private key if it has one, otherwise with its password; either way it tries once
per connection, and a rejected credential is never retried (the same lockout guard as NITRO).
One connection per device stays open between checks, which run every `defaults.ssh_interval`
seconds, because the appliance logs every SSH command. `scalar snippets` prints the `sc_ssh`
account with a command policy that allows exactly those commands. Store its password with
`scalar cred set sc_ssh` and check it with `scalar cred test sc_ssh` and `scalar probe <device>`.

**Drop folder.** Point your existing backup job (a NetScaler Console/ADM export step, an
`scp` cron job, an Ansible `fetch` of `/nsconfig/ns.conf`) at
`<paths.dropfolder>/<device name>/`, or set `dropfolder.path` per device. SCALAR only reads
this folder: it never moves, renames or deletes files, and remembers what it has ingested.
- **Running or saved:** a file whose name contains `running` (any case) is a running config,
  for example a saved `show ns runningConfig` output named `ns-gw-02.running.20261218.txt`.
  Every other accepted name is a saved ns.conf. Accepted names end in `.conf`, `.cfg` or
  `.txt`, optionally with one more suffix (`ns.conf`, `ns.conf.0`, `ns.conf.20261218T0200`).
  Dotfiles and `*.tmp`, `*.part`, `*.partial`, `*.swp`, `*~` are ignored, so write to a
  temporary name and rename.
- **What it does with them:** each new file is diffed against the previous file of the same
  kind, risk-scored and checked by the forensic rules, like a NITRO poll. It lands in the same
  snapshot history, so the Configurations page and `/api/v1/devices/<name>/config` show it.
  Files are processed oldest first, up to 20 per pass; a file that could not be read is
  retried a few times per pass without holding up newer files. The first time a folder (or a
  kind of file) is read, only its newest running and saved files become the baseline, quietly,
  even if the device was collected from another source before; older ones are kept as history
  and not alerted on. There is no running-vs-saved drift or ns.conf tamper check, because files from separate jobs
  aren't one capture and carry no appliance save state. Changes from files are not attributed
  to ns.log commands either: a file can arrive hours after the change. A renamed file (local
  rotation) keeps its identity and is not ingested again.
- **Untrusted input:** a file is read only once it hasn't changed for `settle_seconds`, up to
  `max_bytes`, and only if it is a regular file (not a symlink, not hard-linked), without
  set-id bits, not world-writable, and group-writable only by group `scalar`. The folder must
  not be a symlink or world-writable. The content must be UTF-8 text that looks like ns.conf
  and in which every line parses (a cut-off copy is refused by line number, without echoing
  it); archives such as Console `.tgz` backups are refused, never unpacked. Refused files are listed
  on the Health page and in `status.json`.
- **Staleness:** if no new file arrives within `stale_after_hours` (default 26),
  `dropfolder-stale` is raised once and the device shows as degraded.
- **Permissions:** the systemd unit runs with `PrivateUsers=yes`, so only the `scalar` user
  and group can be granted access. Let the backup account own the folder and give group
  `scalar` read access through a setgid directory:
  ```bash
  sudo install -d -m 0755 /var/lib/scalar-drop
  sudo install -d -m 2750 -o backup -g scalar /var/lib/scalar-drop/ns-gw-02
  ```
  For Docker, the folder is `docker-data/dropfolder/` (or `$SCALAR_DROPFOLDER_DIR`), mounted
  read-only into the `scalar` container only; give group `10001` read access.

### Install on Ubuntu 24.04

Run each step from the repository folder, as a user with `sudo`.

1. **Run the installer.**
   ```bash
   sudo bash deploy/install.sh
   ```
   It installs the packages it needs (rsyslog, nftables, PostgreSQL 16, a Python virtual
   environment in `/opt/scalar`), creates the `scalar` service account, the database, the
   systemd units and `/etc/scalar/config.yaml`, then checks its own work. The last line of
   that check is:
   ```
   scalar 0.5.0: CLI, config, units, and database verified
   ```
   It doesn't start monitoring. Running it again is safe: it upgrades SCALAR and keeps
   your configuration, vault and data.

2. **Edit the configuration** as described in [What goes in `config.yaml`](#what-goes-in-configyaml),
   then check it:
   ```bash
   sudo nano /etc/scalar/config.yaml
   sudo scalar config validate
   ```
   `config validate` prints `OK: <n> device(s), <n> HA pair(s)`.

3. **Create the credential vault.** You'll choose an escrow passphrase of at least 16
   characters. Store it safely, apart from the escrow file.
   ```bash
   sudo scalar bootstrap --escrow-out /root/scalar-escrow.json
   ```
   Copy `/root/scalar-escrow.json` somewhere offline, such as a password manager or a safe,
   then delete it from the server with `sudo rm /root/scalar-escrow.json`. The file and the
   passphrase together recover the vault if this server is lost.

4. **Pin each appliance's TLS key.** For every device:
   ```bash
   sudo scalar device pin 10.0.0.10
   ```
   It prints the certificate's subject, issuer, dates and `SPKI sha256` fingerprint. Confirm
   the fingerprint with the appliance's administrator before you answer `y`. Then paste the
   printed `spki_pin: "..."` line into that device's entry in `config.yaml`, replacing the
   placeholder. Self-signed appliance certificates are fine.

5. **Let the monitoring service reach the appliances.** Its systemd unit blocks all network
   traffic except what you allow. This allows exactly the `nsip` of each configured device:
   ```bash
   sudo scalar device allow-network
   ```
   Run it again whenever you add a device or change an `nsip`; add `--restart` once
   monitoring is running.

6. **Let it reach your notification destinations.** Add one `IPAddressAllow=` line for each
   SMTP relay, SIEM or webhook address:
   ```bash
   sudo nano /etc/systemd/system/scalar.service.d/egress.conf
   ```
   ```ini
   [Service]
   IPAddressAllow=192.0.2.25/32
   ```
   DNS through systemd-resolved is already allowed. Webhook services change addresses
   often; an internal relay is easier to allow.

7. **Create SCALAR's accounts and syslog target on each NetScaler.**
   ```bash
   sudo scalar snippets ns-gw-01 --server-ip <this-server-ip>
   ```
   Give the printed commands to the NetScaler administrator. They create the read-only
   `sc_nitro` account (plus `sc_fim` if the device has `fim.enabled`) and a syslog action
   that sends to this server on TCP 514. On an HA pair, apply them on the primary only.
   For a device with `config_source: ssh` they also create `sc_ssh`, an account whose command
   policy allows only `show ns runningConfig`, `show ns ns.conf`, `show ns version` and `show
   ns config`; with `nitro: false` they leave out `sc_nitro`. A `dropfolder` device needs
   nothing on the appliance for its config.

8. **Store and test the credentials.** When prompted, enter the password the NetScaler
   administrator set for the account. Passwords are never passed as arguments.
   ```bash
   sudo scalar cred set sc_nitro
   sudo scalar cred test sc_nitro
   ```
   Do the same for `sc_fim` if you use it, and for any other `local:<name>` the
   configuration refers to, such as an SMTP relay login. Don't keep retrying a password the
   appliance rejects: the account can lock.

9. **Run the first checks**, starting with one HA secondary:
   ```bash
   sudo scalar probe ns-gw-02
   sudo scalar device test ns-gw-01
   sudo scalar exposure
   ```
   `probe` reads the device's NITRO resources and reports its version and configuration
   state; it changes nothing. `device test` checks login and version for one device.
   `exposure` compares every device's firmware build with the exploited CVEs and exits with
   code 2 if a device needs action.

10. **Turn on syslog collection.**
    ```bash
    sudo scalar rsyslog-config | sudo tee /etc/rsyslog.d/60-scalar.conf >/dev/null
    sudo rsyslogd -N1
    sudo systemctl restart rsyslog
    sudo scalar rsyslog-config --nft
    ```
    The last command prints nftables rules that accept TCP 514 only from your
    `syslog_sources`. Add them to your existing nftables configuration; don't replace your
    firewall policy. Regenerate both outputs after you change devices or syslog sources.
    rsyslog files each sender's logs in its own folder under `/var/log/scalar/syslog`;
    those folders should be owned `syslog:scalar` with mode `0770`, so SCALAR can remove
    processed files after `syslog.source_days` (default two days).

11. **Start monitoring.**
    ```bash
    sudo systemctl daemon-reload
    sudo systemctl enable --now scalar
    ```

12. **Verify.**
    ```bash
    sudo bash deploy/install.sh --verify-only
    sudo systemctl is-active scalar
    sudo -u scalar scalar status
    sudo -u scalar scalar notify test
    sudo journalctl -u scalar -n 50 --no-pager
    ```
    The installation is complete when all of these are true:
    - `--verify-only` ends with `CLI, config, units, and database verified`;
    - `is-active` prints `active`;
    - after the first poll (about a minute) and the first forwarded logs, `status` reports
      `healthy`. It exits nonzero while monitoring is stopped, stale, degraded or has
      notifications waiting;
    - every notification destination received the test. A queued test isn't proof of
      delivery.

    Review any disabled-rule warnings before you add more appliances.

13. **Open the dashboard** (optional): see [Use the dashboard](#use-the-dashboard).

New devices stay in `mode: observe`: read-only NITRO plus passive syslog. To add a device
later, add it to `config.yaml` (or in **Settings** in the dashboard), then repeat steps 4, 5
(with `--restart`), 7 and 10 for it, and run `sudo scalar cred test sc_nitro`. Give the new
appliance's `sc_nitro` the password already in the vault, or store a separate entry and set
that device's `nitro_credential: local:<name>`.

### Install with Docker

Use Docker on a Linux host that can't run the native install, such as Ubuntu 22.04. The
images bring Python 3.12, rsyslog and PostgreSQL 16; the host needs only Docker Engine with
Compose v2. Read **Docker deployment** in [docs/threat-model.md](docs/threat-model.md)
first: the vault key is protected differently than in the native install.

Run each step from the repository folder. On Docker Desktop, also read
[Docker Desktop](#docker-desktop).

1. **Start SCALAR.**
   ```bash
   sudo docker compose up -d --build
   sudo docker compose ps
   ```
   The first start builds the images and sets everything up inside the repository folder
   and Docker's own storage. Within about a minute, `ps` should show `init` and `migrate`
   as `Exited (0)`, `db`, `scalar` and `web` as `healthy`, and `rsyslog` as `Up`. Until
   you replace the example appliances, the `scalar` log shows
   `configure a valid SPKI pin before starting`; that's expected.

   | Service | What it is |
   |---|---|
   | `init` | One-time setup, as root: creates the volumes with the right owners, writes `docker-data/config/config.yaml` from the Docker example, generates the database passwords |
   | `db` | PostgreSQL 16, on an internal network with no published port. SCALAR's database role isn't a superuser |
   | `migrate` | One-time `scalar db init` |
   | `scalar` | The monitoring daemon (uid 10001), and the only container with the vault, its key, `docker-data/export` and the read-only `docker-data/dropfolder` (`SCALAR_DROPFOLDER_DIR` moves it; see [drop folder](#collecting-nsconf-without-nitro)) |
   | `web` | The dashboard, published on the host's `127.0.0.1:8080` only (`SCALAR_WEB_PORT` changes the port) |
   | `rsyslog` | The syslog listener on TCP 514. It uses the host's network so files keep each NetScaler's real address |

2. **Edit the configuration** as described in [What goes in `config.yaml`](#what-goes-in-configyaml).
   The file belongs to the container's user (uid 10001), so use `sudo` on Linux:
   ```bash
   sudo nano docker-data/config/config.yaml
   sudo docker compose exec scalar scalar config validate
   ```
   Keep the `paths` and `database_url` lines from the Docker example. Put CA bundles in
   `docker-data/config/` and refer to them as `/etc/scalar/<file>`.

3. **Create the credential vault.** You'll choose an escrow passphrase of at least 16
   characters; store it safely, apart from the escrow file.
   ```bash
   sudo docker compose exec scalar scalar bootstrap --escrow-out /export/scalar-escrow.json
   ```
   The escrow file appears on the host as `docker-data/export/scalar-escrow.json`. Copy it
   somewhere offline, then delete it from that folder.

4. **Pin each appliance's TLS key.** Confirm each fingerprint with the appliance's
   administrator, then paste the printed `spki_pin: "..."` line into that device's entry in
   `config.yaml`:
   ```bash
   sudo docker compose exec scalar scalar device pin 10.0.0.10
   ```

5. **Create SCALAR's accounts and syslog target on each NetScaler.** Use the Docker host's
   IP address as `--server-ip`, and apply the printed commands on the primary of an HA pair:
   ```bash
   sudo docker compose exec scalar scalar snippets ns-gw-01 --server-ip <docker-host-ip>
   ```

6. **Store and test the credentials** (and `sc_fim` or other `local:<name>` entries as in
   native step 8):
   ```bash
   sudo docker compose exec scalar scalar cred set sc_nitro
   sudo docker compose exec scalar scalar cred test sc_nitro
   ```

7. **Restart the daemon and rsyslog, then run the first checks.** The restart loads the vault
   and your configuration. rsyslog builds its listener from `config.yaml` when it starts, so
   restart it again whenever you change devices or `syslog_sources`.
   ```bash
   sudo docker compose restart scalar rsyslog
   sudo docker compose exec scalar scalar probe ns-gw-02
   sudo docker compose exec scalar scalar exposure
   ```

8. **Set up the host firewall.** rsyslog listens on the host's TCP 514. Print the nftables
   rules that accept it only from your `syslog_sources`, review them, and add them to your
   host's firewall configuration:
   ```bash
   sudo docker compose exec scalar scalar rsyslog-config --nft
   ```
   Docker doesn't limit SCALAR's outbound traffic (see the threat model). Generate the egress
   script, fill in your SMTP relay, SIEM and webhook addresses, and run it as root:
   ```bash
   sudo docker compose exec -T scalar scalar device allow-network --docker > scalar-egress.sh
   sudo sh scalar-egress.sh
   ```
   It puts its rules in a `SCALAR-EGRESS` chain jumped to from the top of `DOCKER-USER` for
   SCALAR's egress network (`SCALAR_EGRESS_SUBNET`, default `172.31.250.0/24`), so it works
   on every Docker version and is safe to re-run. Docker recreates `DOCKER-USER` when it
   starts: re-run the script after every Docker restart or reboot, for example from a
   systemd unit with `After=docker.service`.

9. **Verify.**
   ```bash
   sudo docker compose ps
   sudo docker compose exec scalar scalar status
   sudo docker compose exec scalar scalar notify test
   sudo docker compose logs --tail 50 scalar
   ```
   As with the native install, you're done when `status` reports `healthy` after the first
   poll and every notification destination received the test.

10. **Open the dashboard** (optional): see [Use the dashboard](#use-the-dashboard).

#### Docker Desktop

Docker Desktop on a Mac or Windows PC runs SCALAR well enough to try it out: the dashboard,
the vault, and polling appliances the computer can reach. Change the steps above like this:

- **Leave out `sudo`.** You can edit `docker-data/config/config.yaml` as yourself.
- **If port 8080 is taken**, choose another port before step 1 and keep it in a `.env`
  file in the repository folder (Git ignores that file), so every later `docker compose`
  command uses it:
  ```bash
  echo "SCALAR_WEB_PORT=18080" > .env
  ```
  Then open `http://127.0.0.1:18080` instead of port 8080.
- **Skip step 8.** Both of its scripts are for a Linux host's own firewall.

Syslog collection probably won't work. The `rsyslog` container uses Docker's host
networking, which on Docker Desktop is the network of Docker's hidden Linux VM, not your
computer's, and host networking is off unless you turn it on under **Settings → Resources →
Network**. For real monitoring with syslog, run SCALAR on a Linux host.

#### Running SCALAR in Docker

**Supervision:** every service restarts unless you stop it. `scalar` and `web` have health
checks (`scalar health` checks that the daemon wrote its status in the last minute), and
the daemon exits on its own if its event loop stalls for 180 seconds
(`SCALAR_WATCHDOG_SEC`), so Docker restarts it. A crash loop keeps restarting with
back-off; watch `docker compose ps` for a growing restart count.

**Backups:** back up the `scalar_vault` volume together with an escrow file or a
`vault backup` (written to `/export`), never together with the `scalar_key` volume: the key
in that volume decrypts the vault on any host. Also back up `docker-data/config`,
`scalar_state` (config history, archive) and `scalar_pgdata` (or `pg_dump`).

**Moving from a native install:** run `sudo scalar vault backup /root/vault.backup` on the
old host, copy the file into place readable by the container user
(`sudo install -o 10001 -g 10001 -m 0600 vault.backup docker-data/export/`), then run
`sudo docker compose exec scalar scalar vault restore /export/vault.backup` instead of
step 3 (bootstrap), and delete the copy in `docker-data/export/`.

**Stopping:** `docker compose down` stops SCALAR and keeps all data.
`docker compose down -v` also **deletes every volume, including the vault, its key and the
database.**

## Use the dashboard

The dashboard is optional and runs separately from monitoring: starting it doesn't start
appliance polling, and it can run before the monitoring daemon (it then shows the stopped or
unconfigured state).

**1. Create your account.** There is no default password. You choose the user name (`admin`
below) and are prompted for a password of at least 16 characters. These are dashboard
credentials, not NetScaler credentials.

```bash
sudo scalar web user-set admin                                # native
sudo docker compose exec scalar scalar web user-set admin     # Docker
```

Repeat `web user-set <name>` to add an administrator or reset a password; existing sessions
and personal API tokens for that user end. After the first account, manage users and roles from **Users** in the
dashboard.

**2. Start it** (native only; in Docker the `web` container is already running):

```bash
sudo systemctl enable --now scalar-web
```

**3. Open it** at **http://127.0.0.1:8080** on the server (or your `SCALAR_WEB_PORT` for
Docker). It listens only on the server's loopback address. From your workstation, use VS Code
port forwarding or an SSH tunnel, then open http://127.0.0.1:8080 locally:

```bash
ssh -N -L 8080:127.0.0.1:8080 YOUR_SSH_USER@YOUR_SERVER
```

The sun/moon button on the login page and dashboard switches light/dark mode. Your choice is
remembered in that browser; without a saved choice, the interface uses the dark theme.

### Network access through HTTPS

For shared network access, put an HTTPS reverse proxy on this host in front of
`127.0.0.1:8080`, restrict access to your management network, and configure:

```yaml
web:
  host: 127.0.0.1
  port: 8080
  public_url: https://scalar.example.internal
  allowed_hosts: [localhost, 127.0.0.1, scalar.example.internal]
  session_hours: 8
```

The proxy must preserve `Host`, set `X-Forwarded-Proto: https`, and replace (not blindly
append) `X-Forwarded-For` with the originating client address. Forwarded headers are trusted
only from loopback (in Docker, from the host side: the egress network's gateway). Saving web
access settings reloads the web service automatically; other settings refresh its data in
place. In Docker, run `sudo docker compose restart web` after editing `config.yaml` by hand.
The web service never receives the vault master key and can't read the vault or the raw
archive.

With nginx, [deploy/docker/nginx-scalar.conf](deploy/docker/nginx-scalar.conf) is a ready
site. It listens on its own port, 8443, so it doesn't interfere with other sites on the
host, and `public_url` then carries that port (`https://scalar.example.internal:8443`). If
the host already serves another site with a certificate for the same host name, the install
script reuses that certificate: it picks the first enabled site whose certificate covers the
host name (or the site you pass as a second argument). It removes the new site again if
`nginx -t` fails:

```bash
sudo sh deploy/docker/nginx-scalar-install.sh scalar.example.internal
```

### Temporary internal HTTP (native only)

For an explicitly trusted internal network, enable HTTP with a specific server IPv4 address
and an allowed client IP/CIDR (repeat `--allow-network` for additional client networks):

```bash
sudo scalar web allow-http --host 192.0.2.50 --allow-network 198.51.100.0/24 --restart
```

Replace those example addresses with your server and permitted clients. The command sets
`web.allow_http: true`, binds that address, configures the HTTP public URL, and creates
`scalar-web.service.d/20-http-access.conf` with only the specified `IPAddressAllow=`
entries. The unit's default deny and other sandbox restrictions remain in place. It backs
up the application config, does not change UFW/firewall rules, and does not change appliance
TLS settings. Permit the configured port through the host firewall for those clients as needed.
`--restart` reloads systemd and restarts both application services; omit it to stage changes.
Docker refuses this command: use an HTTPS reverse proxy instead.

**HTTP is unencrypted:** login passwords, administrative credential submissions, session
cookies, and monitoring data can be intercepted by a party able to observe that network.
Authentication, HttpOnly/SameSite cookies, CSRF, origin validation and user roles still apply.

To return to localhost-only access, set `web.host: 127.0.0.1`, `web.public_url: null`, and
`web.allow_http: false`, then apply settings. Remove the generated HTTP access drop-in and
reload/restart the web unit to restore its original network allowlist. For HTTPS, set the
HTTPS public URL and disable `allow_http` after configuring the reverse proxy. A configured
HTTPS public URL continues to use Secure cookies and HSTS even when `allow_http` is true.

### Preview with sample data

To look at the interface before any appliance or PostgreSQL setup, use the
[development environment](#development) and run:

```bash
scalar web preview --port 8081
```

Open http://127.0.0.1:8081. **Preview is anonymous, uses isolated sample data, and cannot
contact appliances or send notifications. It is not live monitoring.** Stop it with Ctrl+C.

## Programmatic API

The dashboard service also serves a stable, read-only JSON API under `/api/v1` for scripts,
SIEM/SOAR jobs and monitoring tools. It is reached the same way as the dashboard (loopback,
SSH tunnel or the HTTPS reverse proxy). Every route is `GET` and reads only data SCALAR has
already collected: no route contacts an appliance or changes anything.

**Tokens.** There are two kinds, and both are read-only:

- **Platform tokens** belong to the SCALAR installation, not to a person, so integrations keep
  working when staff change. Administrators create them under **Users > API tokens** in the
  dashboard, or with the CLI below.
- **Personal tokens** belong to one dashboard account. Anyone signed in creates their own
  under **My account > My API tokens**. They stop working as soon as the account is disabled or
  deleted (deleting it also removes them) or its password is changed or reset, and never grant
  more than the account's current role. A viewer can only create viewer tokens; there is a limit of 10 per account.

Every token expires (1-365 days, default 90), is shown once, and is stored only as a hash in
`/var/lib/scalar/api-tokens.json`. Creating one in the dashboard asks for your password again
if you signed in more than ten minutes ago. Administrators see and can revoke every token. Each
token has one of two roles:

| Role | Can read |
|---|---|
| `viewer` | daemon status and telemetry, devices, health, delivery, findings, parsed events, redacted ns.conf history and diffs |
| `operator` | everything above, plus raw syslog from the archive, pulled appliance log files and hunt runs |

There are no administrator tokens, and a token can never call a `POST` route.

```bash
sudo scalar web token-create grafana --role viewer --days 90               # platform token, native
sudo docker compose exec scalar scalar web token-create soar --role operator   # Docker
sudo scalar web token-list                                                 # platform and personal
sudo scalar web token-revoke grafana
```

**Call it** with `Authorization: Bearer <token>`. A signed-in dashboard session works too.

```bash
export SCALAR_TOKEN=scalar_...
curl -sH "Authorization: Bearer $SCALAR_TOKEN" http://127.0.0.1:8080/api/v1/status
curl -sH "Authorization: Bearer $SCALAR_TOKEN" \
  "http://127.0.0.1:8080/api/v1/devices/ns-gw-01/config/latest?format=text" > ns.conf
curl -sH "Authorization: Bearer $SCALAR_TOKEN" \
  "http://127.0.0.1:8080/api/v1/findings?minimum=high&days=1&limit=500"
```

| Route | Returns |
|---|---|
| `/api/v1` | the caller, its role, and the route list |
| `/api/v1/openapi.json` | the OpenAPI schema for these routes |
| `/api/v1/status` | the daemon's latest sample: state, warnings, per-device NITRO, syslog feed and source coverage, CVE exposure and file-integrity health, notification health, host resources, advisory-data age, archive chain heads |
| `/api/v1/overview`, `/health`, `/delivery` | the dashboard's overview, platform diagnostics and notification backlog |
| `/api/v1/devices`, `/devices/{name}` | inventory with live health, exposure posture and file-integrity state |
| `/api/v1/findings` | findings, newest first (`days`, `minimum`, `device`, `category`, `query`, `offset`, `limit` up to 500) |
| `/api/v1/events` | parsed log events (`days`, `device`, `query`, `offset`, `limit`) |
| `/api/v1/devices/{name}/config` | ns.conf snapshot history (`kind=running` or `saved`) |
| `/api/v1/devices/{name}/config/latest`, `/config/{index}` | one snapshot with its diff from the previous one, or from `compare`; `format=text` returns only the ns.conf |
| `/api/v1/devices/{name}/archive` *(operator)* | raw syslog lines from the tamper-evident archive (`days`, `query`, `limit` up to 1000) |
| `/api/v1/devices/{name}/archive/verify` *(operator)* | verifies the archive hash chain and returns its head |
| `/api/v1/devices/{name}/logs`, `/logs/{source}` *(operator)* | appliance log files already pulled (`nslog`, `bashlog`, `httpaccess`, ...); `format=text` for the raw file |
| `/api/v1/hunts`, `/hunts/{id}` *(operator)* | IOC hunt runs and their results |

ns.conf text is always redacted (passwords, keys and every vault secret are replaced), as in
the dashboard. The web service never holds vault secrets, so the daemon writes a redacted,
vault-scrubbed copy of each snapshot, labelled with the vault state it was scrubbed with. The
dashboard and API serve only copies made with the vault as it is now, and answer `503` for a
snapshot the daemon has not prepared yet. When a credential is added or changed, the daemon
notices within 15 seconds: from then on older copies are withheld (`503`) until it has
rewritten them. API tokens work only under `/api/v1`, never on the dashboard's own routes.
Raw-log routes go through the monitoring daemon, which authorizes the token the web service
verified (by its ID, not its name) and records each request in its audit log as
`api.<token name>`. After 20 invalid tokens in five minutes, requests from
that address get `429` for five minutes. `api.` is reserved, so new dashboard user names
cannot start with it. Token creation and revocation also appear in the audit log, with the
token name only.

## Upgrade

Back up first (see **Upgrades** in [docs/operations.md](docs/operations.md)).

**Native:** run the installer from your updated copy of the repository, not from
`/opt/scalar`. It upgrades the Python environment and the database schema, and keeps your
configuration, vault, data and customized units.

```bash
cd /path/to/SCALAR
git pull
sudo bash deploy/install.sh
sudo systemctl restart scalar scalar-web
sudo bash deploy/install.sh --verify-only
```

Then repeat the `status` and notification checks from step 12 of the install. If you
customized `scalar.service`, the installer keeps it and writes the new template to
`/etc/systemd/system/scalar.service.packaged` for you to compare. The one change it makes
to a kept unit is to replace an exact `ReadOnlyPaths=/etc/scalar` line with
`ReadWritePaths=/etc/scalar`, so dashboard settings can be saved. If you upgrade the package
some other way, run `sudo -u scalar scalar db init` before restarting the services.

**Docker:** your data stays in the volumes and `docker-data/`:

```bash
git pull
sudo docker compose up -d --build
```

## Features and status

The browser UI includes fleet health, searchable findings and audit events, exposure records,
device status, redacted configuration history/diffs, notification delivery status, and workspace
administration. PostgreSQL/daemon failures are displayed explicitly; an empty dashboard is not proof
that monitoring is healthy.

| Area | State |
|---|---|
| Credentials, inventory, exposure check | **Working**: vault, escrow/backup/restore/rekey, lockout guard, TLS key pinning, `exposure` |
| Config-change alerts | Poller, recoverable config alerts, snapshots, risk scoring, drift/tamper detection, audit-command candidates, and HA configuration divergence after a sync grace period |
| Syslog pipeline | Live tailer, restart checkpoints, truncation detection, rule/session evaluation, silence alerts, daily zstd archives, hash-chain verification, PostgreSQL indexing, and durable notification retries |
| File-integrity monitoring (NITRO) | Opt-in per device (`fim.enabled`): boot hooks, crontabs, SSH keys and httpd.conf on every probe; web roots, temp and crash directories every 5-15 min, over read-only `GET systemfile` with a separate `sc_fim` account. Built against the emulator; validate on your firmware first (docs/operations.md) |
| Collection without NITRO | Per device `config_source: ssh` (read-only allowlisted show commands, pinned host key) or `dropfolder` (files from backup tooling, with staleness alerts), with `nitro: false`. See [Collecting ns.conf without NITRO](#collecting-nsconf-without-nitro). The `show ns ns.conf` and `show ns config` output formats are marked VERIFY |
| SSH log pulls, SSH host sweeps, telemetry | Not included in this release. `mode: active` is rejected at startup; no SSH superuser account is needed |

The rule pack's test lines follow the documented NetScaler log formats. Add sanitized real
lines from your appliances as you collect them.

## Administer the platform

The monitoring daemon must be running for administrative actions. It serves a local,
peer-authenticated control socket; the browser process never receives the vault master key.

| Screen | Administrative functions |
|---|---|
| Settings | Add/edit/remove devices and HA pairs; edit collection intervals, syslog allowlists, notification channels, retention, database connection, and web settings |
| Users | Create accounts, assign administrator/operator/viewer roles, disable/delete accounts, and reset passwords |
| Credentials | Add, rotate, and delete vault entries; test referenced NITRO credentials; inspect blocked status. Existing passwords/private keys are never returned |
| Operations / Monitor | Pause/resume scheduled monitoring and initialize missing database schema |
| Devices | Click a device name to edit its settings; use the actions under its IP for probe, config poll, exposure assessment and TLS inspection |
| Health | Device collection diagnostics, recent action failures, host/process resource counters, database totals and notification delivery status |
| Detection | Fetch logs through read-only NITRO, run hunts, review persistent history, manage custom hunt rules, import script-derived templates, and compare config text |
| Configuration | View redacted snapshots and unified DIFFs against a selected historical snapshot |
| Operations / Archive | Search retained raw logs and verify integrity against an optional external chain head |
| Operations / Vault | Download a passphrase-encrypted backup and restore credentials under the current host key |
| Operations / Host setup | Generate appliance commands, rsyslog configuration, and firewall rules for an administrator to review/apply |
| Operations / Audit trail | Inspect requested/completed/failed administration operations without secret payloads |
| My account | Change your own password; changing it invalidates existing sessions |

**Device management:** device-name links open the matching inventory settings; the separate
configuration icon opens snapshot history. HA pair members are selected from the device
inventory, not entered as text. Row actions show progress, disable duplicate clicks for that
device, and retain the latest result. A page-level indicator stays visible while you navigate
within the dashboard. TLS inspection still requires explicit fingerprint confirmation.

**Health** has Platform and Devices tabs. Platform shows CPU count/load, free physical memory,
disk capacity, host/daemon uptime, daemon CPU and memory, database record counts and size,
notification retries, and unavailable measurements. Devices shows NITRO polling, exposure
checks and syslog ingestion, with last attempts/successes/failures, counters and error details.
Recent actions include redacted reasons, response codes, durations and request IDs. Old audit
records without diagnostics remain labeled as such. Missing/stale daemon samples are never
treated as current health. These are monitoring-host metrics, not ADC hardware telemetry.

**Device-log hunts:** open **Detection / Device logs**, select an applied device and log files,
then **Fetch selected logs** and **Hunt selected logs**. The daemon reads only the fixed
`/var/log/` files for `nslog`, `bashlog`, `shlog`, `httperror`, `httpaccess`, `httpaccess-vpn`,
`notice`, and `auth` through NITRO `GET systemfile`. This does not enable SSH, run shell commands,
or change the appliance. The account must be permitted to read those files; missing files,
unsupported downloads, and permission failures are reported, not silently treated as clean logs.
Downloads are limited to 16 MiB per file; the latest 1 MiB / 10,000 lines are retained
for each source and device. Partial captures are marked. Only current files are fetched;
rotated/compressed logs still require export and the existing CLI hunt workflow. Captures are
private local data under `state_dir/device-logs`, replaced on the next successful fetch.
Hunts run against these captures without contacting the appliance or queuing notifications.
The UI supports log search, finding details, severity filters, and result export. Uploads remain
available when NITRO file access is unavailable. No matches is not a clean-host verdict.

**Persistent hunt history:** captured-log and uploaded-log hunts are saved automatically in
PostgreSQL, including zero-match and failed runs. **Detection / History** filters by device,
source and time, reopens finding details, and exports the complete run. Each run records its
operator, timestamps, input fingerprint, capture metadata, exact rule definitions and rule-set
fingerprint. Replacing a capture or editing/deleting a rule does not alter previous results.
History follows `retention.findings_days`; manual hunt findings do not enter the notification
queue or the live Findings page. Older, unsaved hunts cannot be recovered automatically.

**Custom hunt rules:** administrators use **Detection / Rules** to create, test, edit, enable,
disable, delete, import and export YAML/JSON rules. Positive and negative test vectors must pass
before save. Custom rule IDs start with `custom-`; bundled rules are read-only. Changes affect
the next manual hunt, not continuous syslog rules, and require no service restart. Definitions
are kept in private `state_dir/hunt-rules.json` with an atomic backup, outside the installed
package. Operators can review rules and run hunts but cannot modify definitions.

**Templates** offers 17 opt-in log-only adaptations of the supplied `ctx697096_check.sh` v1.13
by Thomas Poppelgaard. They cover selected poisoning, request, shell-history and crash signals,
with negative tests and source attribution. They do not execute the script, implement its full
IOC lists, perform filesystem/process/memory sweeps, or make build/patch-time compromise
verdicts. Community indicators and advisory mappings are not independently verified; review
templates and local false positives before enabling them. These templates do not modify
Exposure's firmware advisory data.

An upgrade through `deploy/install.sh` creates the new `hunt_runs` table via `db init`, preserving
existing data. Manual package upgrades also require `sudo -u scalar scalar db init`
before restarting both services.

**Local-auth device setup:** the device editor shows name, management IP, a stored-credential
dropdown, TLS verification settings, and the optional CA bundle. Choose a vault entry by its name and username, or keep
the configured default. The plus button creates a credential without discarding an unfinished
device. SSH-key-only entries are not offered for NITRO password login. Uncommon overrides are
under **Advanced**; inactive SSH/mode settings are hidden without deleting existing values.
Local appliance authentication still uses verified HTTPS; it does not remove TLS verification.

**Disable SPKI pinning:** in **Settings / Devices**, uncheck **Use TLS key fingerprint (SPKI)**,
then save. The saved fingerprint is retained but ignored until pinning is
re-enabled. HTTPS then validates the certificate against the device's CA bundle, the default
CA bundle, or the server's system CA trust store. A custom bundle is a PEM file on the monitoring
server readable by the service user. The certificate must be trusted, unexpired, and valid for
the configured management IP (NSIP). For YAML configuration, set `spki_pinning: false` on that
device. This is not an insecure/skip-verification mode; untrusted self-signed certificates still
need a verified pin or suitable CA trust. Pinning is enabled by default and requires no special
appliance feature or NITRO permission.

**Self-signed ADC certificates are supported.** An HTTPS portal with a browser certificate
warning still presents a certificate whose public key can be pinned. No publicly trusted
certificate is required. Polling uses NITRO HTTPS, not SSH; SSH host keys are unrelated to
SPKI. The internal HTTP option for this dashboard does not enable HTTP polling of appliances.
An ADC exposing only plain HTTP needs a working management HTTPS endpoint before this client
can poll it; certificate verification is not silently disabled.

The monitoring service and dashboard have separate systemd network allowlists. After adding
or changing appliance management IPs, grant only the configured ADC addresses with:

```bash
sudo scalar device allow-network --restart
```

This writes a managed drop-in for `scalar.service`, retaining its default deny and all
existing custom drop-ins. It allows only each configured management IP (`/32` or `/128`),
not syslog source addresses or an entire subnet, and does not change UFW or ADC configuration.
Then use **Devices / Inspect TLS key**, verify the fingerprint independently,
then save it. Poll failures now distinguish missing/mismatched pins,
certificate checks, TLS handshake errors, connectivity/allowlist issues, and command-policy denial.

**Empty inventory is supported.** Removing a device that belongs to an HA pair asks for
confirmation and removes that pair definition, not its peer device. Removing all devices then
saving leaves the daemon in an **idle** state with no appliance requests. Stored
credentials and historical records are retained; invalid HA references are still rejected.

**Save settings** validates the complete configuration, rejects stale edits, and atomically
writes a backup plus the new configuration, then activates it in the same request. There is
no separate Apply step. Retention, credential-age policy, digest time and syslog silence
thresholds update in place without resetting workers or health counters. Inventory, TLS,
collection-engine and notification-transport changes still refresh monitoring workers, but
the web app and browser session remain running. The browser stays on the settings form.

Web access/session settings or a database connection change rebuild the web app and trigger
a reconnect; web security changes still require a fresh sign-in. PostgreSQL and host firewall
rules are not restarted or changed. A new public URL/port may require reopening that address.
Invalid pins or unavailable dependencies remain visible as setup errors. If activation fails
after the file is saved, the error is shown and Save can retry using the current revision.

Administrators manage settings/users/credentials and maintenance. Operators view monitoring
data and run read-only appliance/investigation tools. Viewers have read-only dashboard access.
Mutating administrative operations require a login/password verification within ten minutes.
The last enabled administrator cannot be deleted, disabled, or demoted. A legacy `admin`
account becomes the bootstrap administrator; if absent, the first legacy account does.
Other legacy accounts become operators. Review roles after upgrading.

**Host-managed boundaries:** storage paths and the OS administrator group are visible but
require a coordinated migration outside the UI. Initial vault bootstrap, sealed master-key
rekey, OS package installation, systemd egress policy, firewall application, and TLS proxy setup
still require a host administrator. The UI does not expose a root shell. Backup restore pauses
monitoring, verifies every entry, preserves the current host key, and leaves monitoring paused
for review. Backups missing referenced credentials are rejected.

## Offline forensic analysis (no service or appliance access)

```bash
scalar config diff ns.conf.old ns.conf.new        # risk-scored, redacted diff
scalar config diff ns.conf.old ns.conf.new --json > config-diff.json
scalar hunt ns.log ns.log.0.gz --device ns-gw-01 --admin-networks 10.20.0.0/16
scalar hunt ns.log --device ns-gw-01 --json > hunt.jsonl
scalar hunt bash.log --source bashlog
scalar exposure --version-string "NetScaler NS14.1: Build 47.46.nc"
scalar exposure --version-string "NetScaler NS14.1: Build 47.46.nc" --json > exposure.json
scalar rules list
```

Expect `config diff` to report a count, highest severity, risk-rule reasons, and a redacted
before/after view; no output object changes means `No configuration changes.` Its JSON is one
array. `hunt` prints matched rule/session findings and a final count; its JSON is one
ECS-aligned object per line, suitable for `jq -s`. Pass the correct `--source`, `--date-format`,
admin networks, and admin users or format/allowlist-dependent rules may not match and disabled
rules are reported on stderr. A zero-finding result means no bundled rule matched the supplied
lines, not that the appliance is uncompromised.

`exposure` exits with code 2 when a device needs action and code 1 when a device could not
be assessed. The bundled advisory table is not a live vulnerability feed; review its
verification/staleness warnings and check vendor bulletins before making patch decisions.
Offline version assessment has no live feature detection, so feature-gated results may be less
specific than a deployed assessment.

## Deployed forensic analysis

Run database and archive reads as the service account:

```bash
sudo -u scalar scalar findings --days 7 --min-severity medium --json > findings.json
sudo -u scalar scalar config history ns-gw-01
sudo -u scalar scalar config history ns-gw-01 --show 3
sudo -u scalar scalar search CMD_EXECUTED ns-gw-01 --days 7 > archive-hits.jsonl
sudo -u scalar scalar archive verify ns-gw-01 --days 30
```

`findings --json` emits one JSON array. `search` emits JSON Lines containing a scrubbed raw
line and archive reference; no output means no retained line matched. `config history` lists
recorded snapshots, and `--show N` compares entry N with its predecessor. `archive verify`
checks retained bytes and the local hash chain; use `--expected-head` with a separately
preserved digest to detect local history rewriting. Local verification alone cannot defeat a
privileged attacker who can rewrite both archives and manifests.

Findings are detections, not proof of compromise or attribution. Snapshot polling can miss
changes reverted between polls, retained searches cover only ingested/non-expired data, parser
coverage depends on the actual appliance log format, and redaction reduces accidental exposure
but does not make exports non-sensitive. Preserve originals, timestamps, the external chain
head, and command output under your incident-handling procedure.

## Day-2 commands

```bash
sudo -u scalar scalar status --json
sudo -u scalar scalar findings --days 7 --min-severity medium
sudo -u scalar scalar config history ns-gw-01
sudo -u scalar scalar config history ns-gw-01 --show 3
sudo -u scalar scalar search CMD_EXECUTED ns-gw-01 --days 7
sudo -u scalar scalar archive verify ns-gw-01
sudo scalar config show ns-gw-01 --drift   # live unsaved changes
sudo scalar cred list                      # names, usernames, age, users; never passwords
sudo scalar cred rotate sc_nitro           # store the new password and test it everywhere
sudo scalar vault backup /root/scalar-vault.bak
```

Local PostgreSQL uses peer authentication: database commands run as `scalar`, while
vault administration and live credential checks run as root. Raw archives and config
snapshots contain sensitive appliance data and are protected by service-user permissions.
Back up PostgreSQL, state, configuration, and vault escrow; see [docs/operations.md](docs/operations.md).

## Remaining Limitations

- No SSH log pulls, SSH host sweeps (processes, setuid files, content grep), telemetry
  thresholds, or raw-event forwarding to SIEM. SSH is used only for read-only config
  collection (`config_source: ssh`). NITRO file-integrity monitoring is opt-in, and its command
  policy and path coverage are marked VERIFY until the feasibility probe has run on 13.1 and 14.1.
- Session and threshold correlation windows are in memory and restart with the daemon.
  Raw logs, pending findings, notification jobs, and input checkpoints are durable.
- Audit attribution identifies recent successful command candidates; it is not proof of who
  caused a change. HA checks compare normalized configurations, not post-failover history.
- Polling can miss a change that is reversed between polls. Forwarded audit events provide
  complementary coverage. Validate actual appliance response/log formats during the pilot.
- PostgreSQL uses indexed tables with retention deletion, not the roadmap's partitioned/COPY
  ingestion. Size disk for the actual estate and benchmark sustained throughput before broad rollout.
- Root-only CLI vault bootstrap/rekey remains direct. Web administration uses the daemon's
  bounded local control socket. Active collection (`mode: active`) is not implemented.

## Security model (short version)

The full version is in [docs/threat-model.md](docs/threat-model.md).

- **Vault protection:** natively, the vault key is sealed with `systemd-creds`. Without a TPM
  the seal uses the host key (`/var/lib/systemd/credential.secret`, root-only); see
  docs/operations.md to add a TPM. In Docker the key is stored unsealed on a volume only the
  daemon mounts. **Either way, root on this server, or a full disk image, can recover every
  NetScaler credential.** Limit the
  blast radius with the least-privilege `sc_nitro` account (custom `scalar_ro` command
  policy) and management ACLs. Do not provision an SSH superuser for this release.
- **Credential handling:** secrets never appear in logs, notifications or CLI arguments.
  Every outbound payload is checked against the decrypted secret values before sending.
- **Lockout guard:** within a daemon lifetime, a rejected credential is blocked until its
  value changes. Re-saving the same password does not unblock it. A restart or separate CLI
  process has a fresh guard; do not repeatedly restart or test a known-rejected credential.
- **Pinning:** TLS connections are key-pinned. A changed key stops polling and raises a
  critical finding.

## Development

Development needs Python 3.12 or later. No root, systemd or NetScaler is needed: the tests
run against an emulator.

```bash
python3 -m venv .venv && . .venv/bin/activate    # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest                       # emulator-backed tests; no NetScaler needed
mypy                         # strict
ruff check src tests
scalar exposure --version-string "NetScaler NS14.1: Build 47.46.nc"
```

The release lock is included. To regenerate it on Python 3.12/Ubuntu 24.04 after dependency
changes:

```bash
pip-compile --generate-hashes --allow-unsafe --all-build-deps --strip-extras \
  --no-emit-index-url --no-emit-trusted-host -o requirements.lock pyproject.toml
```

CI also runs storage tests against PostgreSQL 16. Set `SCALAR_TEST_DATABASE_URL` to a
disposable PostgreSQL database to run those tests locally; tests create and remove isolated
schemas. Never point that variable at production.

Design and roadmap: [docs/design.md](docs/design.md).
