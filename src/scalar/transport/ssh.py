"""Read-only SSH client for NetScaler config collection (config_source: ssh).

* Only the commands in ALLOWED_COMMANDS can be sent. They are matched exactly in ``_run``,
  the one place that opens a channel, so a coding mistake elsewhere cannot run anything else.
  No PTY, shell, port forwarding, agent forwarding, X11 or SFTP is ever requested.
* The server's host key must equal the pinned ``ssh_hostkey`` (no TOFU, no known_hosts file,
  no CA); a mismatch fails the handshake before any credential is sent.
* One authentication attempt per connection, with the vault credential only: its SSH private
  key if it has one (publickey only), otherwise its password (keyboard-interactive or password,
  whichever the appliance offers first, answered once). No ~/.ssh/config, default keys or agent.
  A rejected login is reported to the lockout guard and never retried.
* One long-lived connection per device; every command runs on its own exec channel. If the
  appliance closed the idle connection, the client reconnects once.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import logging
import re
import warnings
from collections.abc import Callable
from dataclasses import dataclass
from types import TracebackType
from typing import Any

with warnings.catch_warnings():  # asyncssh imports DSA support, which cryptography deprecates
    warnings.filterwarnings("ignore", message="DSA is deprecated")
    import asyncssh

from scalar.parse.nsconf import check_config
from scalar.secrets.base import Credential

log = logging.getLogger(__name__)

RUNNING_CONFIG = "show ns runningConfig"
# VERIFY: `show ns ns.conf` prints the saved ns.conf on 13.1 and 14.1.
SAVED_CONFIG = "show ns ns.conf"
VERSION = "show ns version"
# Change/save times for the cheap change probe (like NITRO nsconfig).
NS_CONFIG = "show ns config"
ALLOWED_COMMANDS = frozenset({RUNNING_CONFIG, SAVED_CONFIG, VERSION, NS_CONFIG})

MAX_OUTPUT_BYTES = 64 * 1024 * 1024
_ERROR_RE = re.compile(r"^ERROR:\s*(?P<message>.*)$")
_NOT_PERMITTED = ("not authorized", "not permitted", "permission denied")
_TIME_RE = re.compile(r"^\s*Last Config (?P<what>Changed|Saved) Time:\s*(?P<value>.+?)\s*$",
                      re.IGNORECASE | re.MULTILINE)
# Lines of `show ns config` that change on every call (clock, uptime, counters).
_VOLATILE_RE = re.compile(r"^\s*(?:System Time|Up ?since|.*uptime|.*Time Since)\b.*$",
                          re.IGNORECASE | re.MULTILINE)


class SshError(Exception):
    pass


class ReadOnlyViolation(SshError):
    """A command outside ALLOWED_COMMANDS was about to be sent."""


class SshAuthRejected(SshError):
    """The appliance rejected the credential. Do not retry with the same credential."""


class HostKeyMismatch(SshError):
    """The appliance presented a host key other than the pinned one."""


class SshPermissionDenied(SshError):
    """Logged in, but the account's command policy refused the command."""


def parse_hostkey(line: str) -> asyncssh.SSHKey:
    try:
        return asyncssh.import_public_key(" ".join(line.split()[:2]))
    except (asyncssh.KeyImportError, ValueError) as exc:
        raise SshError(f"invalid ssh_hostkey: {exc}") from None


def hostkey_fingerprint(line: str) -> str:
    """SHA256 fingerprint in OpenSSH format, for display."""
    return str(parse_hostkey(line).get_fingerprint("sha256"))


@dataclass(frozen=True, slots=True)
class SshTarget:
    name: str
    host: str
    hostkey: str
    port: int = 22
    timeout: float = 60.0
    max_output_bytes: int = MAX_OUTPUT_BYTES

    def __post_init__(self) -> None:
        if not self.hostkey:
            raise ValueError(f"{self.name}: SSH collection requires a pinned ssh_hostkey")


def _enforce_read_only(command: str) -> None:
    if command not in ALLOWED_COMMANDS:
        raise ReadOnlyViolation(f"refusing SSH command {command!r}: scalar is read-only")


def clean_output(text: str) -> str:
    """CLI output to config text: LF line ends, without the trailing ``Done``."""
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    while lines and not lines[-1].strip():
        lines.pop()
    if lines and lines[-1].strip() == "Done":
        lines.pop()
    while lines and not lines[0].strip():
        lines.pop(0)
    return "\n".join(lines) + "\n" if lines else ""


def config_state_from(text: str) -> dict[str, str]:
    """The poller's change marker from `show ns config`: the last-changed and last-saved times
    when the output has them; otherwise a hash of the stable lines (any change refetches).
    ``configchanged`` is not available over the CLI, so it stays empty."""
    times = {match["what"].lower(): match["value"] for match in _TIME_RE.finditer(text)}
    state = {"lastconfigchangedtime": times.get("changed", ""),
             "lastconfigsavetime": times.get("saved", ""), "configchanged": ""}
    if not times:
        stable = _VOLATILE_RE.sub("", text.replace("\r\n", "\n"))
        state["probe_sha256"] = hashlib.sha256(stable.encode("utf-8", "replace")).hexdigest()
    return state


class SshClient:
    """Implements collect.config_poller.ConfigReader over SSH."""

    def __init__(
        self,
        target: SshTarget,
        credential_source: Callable[[], Credential],
        *,
        on_auth_rejected: Callable[[], None] | None = None,
        username: str | None = None,
    ) -> None:
        self.target = target
        self._credential_source = credential_source
        self._on_auth_rejected = on_auth_rejected
        self._hostkey = parse_hostkey(target.hostkey)
        self._username = username
        self._conn: asyncssh.SSHClientConnection | None = None

    async def __aenter__(self) -> SshClient:
        return self

    async def __aexit__(self, exc_type: type[BaseException] | None, exc: BaseException | None,
                        tb: TracebackType | None) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        conn, self._conn = self._conn, None
        if conn is not None:
            conn.close()
            with contextlib.suppress(TimeoutError, OSError, asyncssh.Error):
                await asyncio.wait_for(conn.wait_closed(), timeout=5)

    # ---- connection ---------------------------------------------------------------------

    async def connect(self) -> None:
        cred = self._credential_source()
        key_text = cred.reveal_ssh_private_key()
        options: dict[str, Any] = {}
        if key_text:
            try:
                options["client_keys"] = [asyncssh.import_private_key(key_text)]
            except (asyncssh.KeyImportError, ValueError):
                raise SshError(f"{self.target.name}: the stored SSH private key for "
                               f"{cred.username!r} cannot be read (unencrypted OpenSSH or "
                               "PEM keys only)") from None
            options["preferred_auth"] = "publickey"
        else:
            options["client_keys"] = None
            options["password"] = cred.reveal_password()
            options["preferred_auth"] = "keyboard-interactive,password"
        try:
            self._conn = await asyncio.wait_for(asyncssh.connect(
                self.target.host, self.target.port,
                username=cred.username,
                # Only the pinned key is trusted. asyncssh then offers only its algorithm, so an
                # appliance whose key changed type fails key exchange: mapped below to
                # HostKeyMismatch, like a replaced key of the same type.
                known_hosts=([self._hostkey], [], []),
                config=[], agent_path=None, agent_identities=None, agent_forwarding=False,
                x11_forwarding=False, gss_host=None, host_based_auth=False,
                connect_timeout=self.target.timeout, login_timeout=self.target.timeout,
                keepalive_interval=60, keepalive_count_max=3,
                **options,
            ), timeout=self.target.timeout + 5)
        except asyncssh.HostKeyNotVerifiable as exc:
            raise HostKeyMismatch(f"{self.target.name}: the SSH host key does not match the "
                                  f"pinned ssh_hostkey ({exc.reason})") from None
        except asyncssh.KeyExchangeFailed as exc:
            if "host key" not in exc.reason.lower():
                raise SshError(f"{self.target.name}: SSH key exchange failed: "
                               f"{exc.reason}") from None
            pinned = self._hostkey.get_algorithm()
            raise HostKeyMismatch(f"{self.target.name}: the appliance offers no {pinned} host "
                                  "key, so its SSH host key no longer matches the pinned "
                                  "ssh_hostkey") from None
        except asyncssh.PermissionDenied:
            if self._on_auth_rejected:
                self._on_auth_rejected()
            raise SshAuthRejected(f"{self.target.name}: SSH login rejected for "
                                  f"{cred.username!r}") from None
        except asyncssh.Error as exc:
            raise SshError(f"{self.target.name}: SSH connection failed: {exc.reason}") from None
        except (TimeoutError, OSError) as exc:
            detail = "timed out" if isinstance(exc, TimeoutError) else (exc.strerror or str(exc))
            raise SshError(f"{self.target.name}: cannot reach SSH on {self.target.host}:"
                           f"{self.target.port} ({detail}). Check the management IP, ssh_port, "
                           "routing and the scalar.service IPAddressAllow") from None

    async def _run(self, command: str) -> str:
        _enforce_read_only(command)
        for attempt in (1, 2):
            if self._conn is None:
                await self.connect()
            assert self._conn is not None
            try:
                return await self._exec(self._conn, command)
            except (asyncssh.ConnectionLost, asyncssh.ChannelOpenError, BrokenPipeError,
                    ConnectionResetError) as exc:
                await self.aclose()
                if attempt == 2:
                    raise SshError(f"{self.target.name}: SSH connection lost: {exc}") from None
                log.info("%s: SSH connection closed by the appliance; reconnecting",
                         self.target.name)
        raise AssertionError("unreachable")

    async def _exec(self, conn: asyncssh.SSHClientConnection, command: str) -> str:
        _enforce_read_only(command)
        limit = self.target.max_output_bytes
        chunks: list[bytes] = []
        total = 0
        try:
            # One deadline for opening the channel, starting the command and reading its
            # output: an appliance that accepts the connection but never answers must not hold
            # the device lock.
            async with asyncio.timeout(self.target.timeout * 5):
                async with conn.create_process(command, term_type=None, encoding=None,
                                               stdin=asyncssh.DEVNULL,
                                               stderr=asyncssh.DEVNULL) as process:
                    while True:
                        chunk = await process.stdout.read(1 << 16)
                        if not chunk:
                            break
                        total += len(chunk)
                        if total > limit:
                            process.terminate()
                            raise SshError(f"{self.target.name}: output of {command!r} "
                                           f"exceeds {limit} bytes")
                        chunks.append(chunk)
                    await process.wait_closed()
                    status = process.exit_status
        except TimeoutError:
            await self.aclose()  # the connection may be wedged: start over next time
            raise SshError(f"{self.target.name}: {command} timed out after "
                           f"{self.target.timeout * 5:.0f} s") from None
        text = b"".join(chunks).decode("utf-8", "surrogateescape")
        first = text.lstrip().split("\n", 1)[0].strip()
        if error := _ERROR_RE.match(first):
            message = error["message"].strip()
            if any(marker in message.lower() for marker in _NOT_PERMITTED):
                raise SshPermissionDenied(f"{self.target.name}: not permitted: {command}: "
                                          f"{message}")
            raise SshError(f"{self.target.name}: {command} failed: {message}")
        if status not in (0, None):
            # stderr is not read: its text could echo anything. Output from a failed command
            # is never treated as a configuration.
            raise SshError(f"{self.target.name}: {command} failed (exit status {status})")
        return text

    # ---- ConfigReader -------------------------------------------------------------------

    async def config_state(self) -> dict[str, Any]:
        return config_state_from(await self._run(NS_CONFIG))

    async def running_config(self) -> str:
        return self._config(RUNNING_CONFIG, await self._run(RUNNING_CONFIG))

    async def saved_config(self) -> str:
        return self._config(SAVED_CONFIG, await self._run(SAVED_CONFIG))

    def _config(self, command: str, output: str) -> str:
        """Only a whole, parseable config is returned: the poller stores what it gets, so a
        cut-off or garbled transfer must fail here (and be fetched again next time)."""
        text = clean_output(output)
        try:
            check_config(text)
        except ValueError as exc:
            raise SshError(f"{self.target.name}: {command} did not return a usable "
                           f"configuration: {exc}") from None
        return text

    async def version_string(self) -> str:
        return clean_output(await self._run(VERSION)).strip()
