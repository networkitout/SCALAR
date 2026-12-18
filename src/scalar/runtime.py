"""Wiring shared by the daemon and the CLI: vault access, credential resolution, clients."""

from __future__ import annotations

import asyncio
import contextlib
import os
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass, field
from pathlib import Path

import httpx

from scalar.config import DEFAULT_CONFIG_PATH, Config, Device
from scalar.parse.nsconf import redact_config
from scalar.redact import registry
from scalar.secrets.base import Credential
from scalar.secrets.key_file import key_file_path, read_key_file
from scalar.secrets.resolver import CredentialRef, LockoutGuard, Resolver
from scalar.secrets.systemd_creds import (
    VAULT_KEY_CRED_NAME,
    load_key_from_credentials_directory,
    unseal_key,
)
from scalar.secrets.vault import Vault
from scalar.transport.nitro import NitroClient, NitroTarget
from scalar.transport.ssh import SshClient, SshTarget

KeyLoader = Callable[[], bytes]


def default_key_loader(cfg: Config) -> KeyLoader:
    """Docker: $SCALAR_VAULT_KEY_FILE. Inside the systemd unit: $CREDENTIALS_DIRECTORY.
    Otherwise (root CLI): systemd-creds."""

    def load() -> bytes:
        path = key_file_path()
        if path is not None:
            return read_key_file(path)
        if os.environ.get("CREDENTIALS_DIRECTORY"):
            return load_key_from_credentials_directory(VAULT_KEY_CRED_NAME)
        return unseal_key(cfg.paths.sealed_vault_key)

    return load


@dataclass
class ReloadingVaultProvider:
    """Local vault provider that re-reads the file when it changes on disk.

    Writes are atomic renames, so a changed (mtime, size, inode) means a complete new file.
    """

    path: Path
    key: bytes
    scheme: str = "local"
    _vault: Vault | None = field(default=None, init=False)
    _stamp: tuple[int, int, int] | None = field(default=None, init=False)

    def _stat(self) -> tuple[int, int, int]:
        st = self.path.stat()
        return (st.st_mtime_ns, st.st_size, st.st_ino)

    @property
    def vault(self) -> Vault:
        stamp = self._stat()
        if self._vault is None or stamp != self._stamp:
            self._vault = Vault.open(self.path, self.key)
            self._stamp = stamp
        return self._vault

    def get(self, name: str) -> Credential:
        return self.vault.get(name)

    def state(self) -> str:
        """The vault file's current state, in register_all()'s format (stat only)."""
        return ":".join(str(part) for part in self._stat())

    def register_all(self) -> str:
        """Register every vault secret with the redaction registry (creating a Credential
        does) and return an identifier of this vault state, for re-scrubbing on change."""
        vault = self.vault
        for name in vault.names():
            vault.get(name)
        return ":".join(str(part) for part in self._stamp or ())


@dataclass
class Runtime:
    cfg: Config
    key_loader: KeyLoader
    guard: LockoutGuard = field(default_factory=LockoutGuard)
    # Tests (and the emulator) inject a transport; production builds a pinned one.
    nitro_transport: Callable[[Device], httpx.AsyncBaseTransport] | None = None
    config_path: Path = DEFAULT_CONFIG_PATH
    _provider: ReloadingVaultProvider | None = field(default=None, init=False)
    _resolver: Resolver | None = field(default=None, init=False)
    _device_locks: dict[str, asyncio.Lock] = field(default_factory=dict, init=False)
    # The daemon's open SSH connection per device (its config poller's), reused under the
    # device lock by other checks so an appliance sees one SSH session per device.
    live_ssh: dict[str, SshClient] = field(default_factory=dict, init=False)

    def config_scrubber(self, text: str) -> tuple[str, str]:
        """Redact a config and remove every vault secret (daemon side: it holds the vault).
        Returns the text and the vault state whose secrets were registered."""
        vault_state = self.provider.register_all()
        return registry.scrub(redact_config(text)), vault_state

    def device_lock(self, name: str) -> asyncio.Lock:
        return self._device_locks.setdefault(name, asyncio.Lock())

    @property
    def provider(self) -> ReloadingVaultProvider:
        if self._provider is None:
            self._provider = ReloadingVaultProvider(self.cfg.paths.vault, self.key_loader())
        return self._provider

    @property
    def resolver(self) -> Resolver:
        if self._resolver is None:
            self._resolver = Resolver([self.provider], self.guard)
        return self._resolver

    def nitro_target(self, d: Device) -> NitroTarget:
        return NitroTarget(
            name=d.name,
            host=d.nsip,
            port=d.nitro_port or self.cfg.defaults.nitro_port,
            spki_pin=d.spki_pin,
            spki_pinning=d.spki_pinning,
            ca_bundle=d.ca_bundle or self.cfg.defaults.ca_bundle,
        )

    def nitro_client(self, d: Device, credential: str | None = None) -> NitroClient:
        """A read-only NITRO client for ``d``; ``credential`` overrides its NITRO account
        (e.g. the FIM account). Login rejections lock out only that device and credential."""
        ref = CredentialRef.parse(credential or self.cfg.nitro_ref(d))
        return NitroClient(
            self.nitro_target(d),
            lambda: self.resolver.resolve(ref, device=d.name),
            on_auth_rejected=lambda: self.guard.record_rejection(d.name, ref),
            transport=self.nitro_transport(d) if self.nitro_transport else None,
        )

    def ssh_target(self, d: Device) -> SshTarget:
        return SshTarget(
            name=d.name,
            host=d.nsip,
            hostkey=d.ssh_hostkey or "",
            port=d.ssh_port or self.cfg.defaults.ssh_port,
        )

    @contextlib.asynccontextmanager
    async def ssh_session(self, d: Device) -> AsyncIterator[SshClient]:
        """The daemon poller's open SSH connection to ``d`` (left open), or else a new one
        closed afterwards. Use under the device lock. Not for credential tests: those must
        log in afresh."""
        live = self.live_ssh.get(d.name)
        if live is not None:
            yield live
            return
        async with self.ssh_client(d) as client:
            yield client

    def ssh_client(self, d: Device) -> SshClient:
        """A read-only SSH client for ``d`` (config_source: ssh) with its SSH account. A login
        rejection locks out only that device and credential, as for NITRO."""
        ref = CredentialRef.parse(self.cfg.ssh_ref(d))
        return SshClient(
            self.ssh_target(d),
            lambda: self.resolver.resolve(ref, device=d.name),
            on_auth_rejected=lambda: self.guard.record_rejection(d.name, ref),
        )
