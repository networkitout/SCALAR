"""A small stateful NetScaler SSH CLI emulator: a real asyncssh server on 127.0.0.1.

It mirrors what transport/ssh.py relies on: exec channels that print CLI output followed by
" Done", "ERROR: Not authorized to execute this command" for a command the account's command
policy refuses, password, keyboard-interactive and public-key logins, and an ed25519 host key.
It records every command, PTY/shell request and authentication attempt, so tests can assert
that SCALAR stays inside its allowlist and never retries a rejected credential.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import asyncssh

COMMAND_POLICY_DENIED = "ERROR: Not authorized to execute this command"


@dataclass
class FakeSsh:
    users: dict[str, str] = field(default_factory=lambda: {"sc_ssh": "ssh-password"})
    authorized_keys: dict[str, list[asyncssh.SSHKey]] = field(default_factory=dict)
    version: str = "NetScaler NS14.1: Build 73.37.nc, Date: Sep 20 2026, 10:00:00   (64-bit)"
    running: str = "#NS14.1 Build 73.37\nset ns hostName ns-gw-01\n"
    saved: str = "#NS14.1 Build 73.37\nset ns hostName ns-gw-01\n"
    lastconfigchangedtime: str = "Mon Oct  5 10:00:00 2026"
    lastconfigsavetime: str = "Mon Oct  5 10:00:00 2026"
    show_times: bool = True  # `show ns config` prints the change/save times
    keyboard_interactive: bool = False  # offer keyboard-interactive as well as password
    denied: set[str] = field(default_factory=set)  # commands the cmdPolicy refuses
    failing: set[str] = field(default_factory=set)  # commands that fail: stderr, exit 2
    commands: list[str] = field(default_factory=list)
    shells: int = 0  # shell or PTY requests (SCALAR must never make one)
    auth_attempts: list[tuple[str, str]] = field(default_factory=list)  # (user, method)
    logins: int = 0
    host_key: asyncssh.SSHKey = field(
        default_factory=lambda: asyncssh.generate_private_key("ssh-ed25519"))
    port: int = 0
    _server: Any = None
    _connections: list[asyncssh.SSHServerConnection] = field(default_factory=list)

    @property
    def hostkey_line(self) -> str:
        return self.host_key.export_public_key().decode().strip()

    async def start(self) -> FakeSsh:
        self._server = await asyncssh.listen(
            "127.0.0.1", 0, server_host_keys=[self.host_key],
            server_factory=lambda: _Server(self), process_factory=self._handle,
            allow_scp=False, sftp_factory=None, agent_forwarding=False,
            x11_forwarding=False, line_editor=False)
        self.port = self._server.sockets[0].getsockname()[1]
        return self

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()

    def drop_connections(self) -> None:
        """Close every client connection (an appliance timing out an idle session)."""
        for connection in self._connections:
            connection.close()
        self._connections.clear()

    def output(self, command: str) -> str:
        if command == "show ns runningConfig":
            return self.running
        if command == "show ns ns.conf":
            return self.saved
        if command == "show ns version":
            return f"\t{self.version}\n"
        if command == "show ns config":
            lines = ["\tNetScaler IP: 10.0.0.10\t(mask: 255.255.255.0)",
                     "\tSystem Time: Thu Dec 18 12:00:00 2026"]
            if self.show_times:
                lines += [f"\tLast Config Changed Time: {self.lastconfigchangedtime}",
                          f"\tLast Config Saved Time: {self.lastconfigsavetime}"]
            return "\n".join(lines) + "\n"
        return ""

    async def _handle(self, process: asyncssh.SSHServerProcess[str]) -> None:
        command = process.command
        if command is None or process.get_terminal_type():
            self.shells += 1
            process.stdout.write("ERROR: interactive sessions are not emulated\n")
            process.exit(1)
            return
        self.commands.append(command)
        known = {"show ns runningConfig", "show ns ns.conf", "show ns version", "show ns config"}
        if command in self.failing:
            process.stderr.write("internal error\n")
            process.exit(2)
            return
        if command in self.denied or command not in known:
            process.stdout.write(COMMAND_POLICY_DENIED + "\n")
            process.exit(1)
            return
        text = self.output(command).replace("\n", "\r\n")
        process.stdout.write(text + " Done\r\n")
        process.exit(0)


class _Server(asyncssh.SSHServer):
    def __init__(self, fake: FakeSsh) -> None:
        self.fake = fake
        self.user = ""

    def connection_made(self, conn: asyncssh.SSHServerConnection) -> None:
        self.fake._connections.append(conn)

    def begin_auth(self, username: str) -> bool:
        self.user = username
        return True

    def password_auth_supported(self) -> bool:
        return True

    def validate_password(self, username: str, password: str) -> bool:
        self.fake.auth_attempts.append((username, "password"))
        return self._login(self.fake.users.get(username) == password)

    def kbdint_auth_supported(self) -> bool:
        return self.fake.keyboard_interactive

    def get_kbdint_challenge(self, username: str, lang: str,
                             submethods: str) -> tuple[str, str, str, list[tuple[str, bool]]]:
        return "", "", "", [("Password: ", False)]

    def validate_kbdint_response(self, username: str, responses: list[str]) -> bool:
        self.fake.auth_attempts.append((username, "keyboard-interactive"))
        return self._login(len(responses) == 1
                           and self.fake.users.get(username) == responses[0])

    def public_key_auth_supported(self) -> bool:
        return True

    def validate_public_key(self, username: str, key: asyncssh.SSHKey) -> bool:
        self.fake.auth_attempts.append((username, "publickey"))
        allowed = self.fake.authorized_keys.get(username, [])
        return self._login(any(key == candidate for candidate in allowed))

    def _login(self, ok: bool) -> bool:
        if ok:
            self.fake.logins += 1
        return ok
