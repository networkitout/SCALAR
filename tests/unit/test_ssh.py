from collections.abc import AsyncIterator

import asyncssh
import pytest

from scalar.secrets.base import Credential
from scalar.secrets.resolver import CredentialBlocked, CredentialRef, LockoutGuard
from scalar.transport.ssh import (
    ALLOWED_COMMANDS,
    HostKeyMismatch,
    ReadOnlyViolation,
    SshAuthRejected,
    SshClient,
    SshError,
    SshPermissionDenied,
    SshTarget,
    clean_output,
    config_state_from,
)
from tests.emulator.ssh import FakeSsh


@pytest.fixture
async def fake() -> AsyncIterator[FakeSsh]:
    server = await FakeSsh().start()
    yield server
    await server.stop()


def client(fake: FakeSsh, password: str = "ssh-password", *, key: str | None = None,
           hostkey: str | None = None, rejected: list[int] | None = None) -> SshClient:
    return SshClient(
        SshTarget("ns-gw-01", "127.0.0.1", hostkey or fake.hostkey_line, fake.port, timeout=10),
        lambda: Credential("sc_ssh", password, key),
        on_auth_rejected=(lambda: rejected.append(1)) if rejected is not None else None)


async def test_reads_configs_and_version_over_one_connection(fake: FakeSsh) -> None:
    fake.running = "#NS14.1 Build 73.37\nset ns hostName ns-gw-01\nadd lb vserver a HTTP 1.1.1.1 80\n"
    async with client(fake) as c:
        assert await c.running_config() == fake.running
        assert await c.saved_config() == fake.saved
        assert await c.version_string() == fake.version
        state = await c.config_state()
    assert state == {"lastconfigchangedtime": "Mon Oct  5 10:00:00 2026",
                     "lastconfigsavetime": "Mon Oct  5 10:00:00 2026", "configchanged": ""}
    assert fake.logins == 1
    assert fake.shells == 0
    assert set(fake.commands) <= ALLOWED_COMMANDS


async def test_commands_outside_the_allowlist_are_never_sent(fake: FakeSsh) -> None:
    async with client(fake) as c:
        for command in ("show ns runningconfig", "shell", "rm ns.conf", "save ns config",
                        "show ns runningConfig; shell", "show ns runningConfig\nshell"):
            with pytest.raises(ReadOnlyViolation):
                await c._run(command)
    assert fake.commands == []
    assert fake.logins == 0


@pytest.mark.parametrize("pinned_type", ["ssh-ed25519", "ecdsa-sha2-nistp256", "ssh-rsa"])
async def test_pinned_host_key_mismatch_fails_before_authentication(fake: FakeSsh, pinned_type: str) -> None:
    # The same key type replaced, or a rotation to another type: both are a mismatch.
    other = asyncssh.generate_private_key(pinned_type).export_public_key().decode()
    with pytest.raises(HostKeyMismatch):
        async with client(fake, hostkey=other) as c:
            await c.running_config()
    assert fake.auth_attempts == []


async def test_failed_command_output_is_never_a_config(fake: FakeSsh) -> None:
    fake.failing.add("show ns runningConfig")
    async with client(fake) as c:
        with pytest.raises(SshError, match="exit status 2"):
            await c.running_config()


@pytest.mark.parametrize("kbdint", [False, True])
async def test_rejected_password_is_tried_once_and_reported(fake: FakeSsh, kbdint: bool) -> None:
    fake.keyboard_interactive = kbdint
    rejected: list[int] = []
    with pytest.raises(SshAuthRejected):
        async with client(fake, "wrong", rejected=rejected) as c:
            await c.running_config()
    assert len(fake.auth_attempts) == 1
    assert rejected == [1]


async def test_lockout_guard_blocks_a_rejected_credential(fake: FakeSsh) -> None:
    guard = LockoutGuard()
    ref = CredentialRef.parse("local:sc_ssh")
    calls = []

    def source() -> Credential:
        credential = Credential("sc_ssh", "wrong")
        calls.append(1)
        guard.check("ns-gw-01", ref, credential)
        return credential

    target = SshTarget("ns-gw-01", "127.0.0.1", fake.hostkey_line, fake.port, timeout=10)
    c = SshClient(target, source, on_auth_rejected=lambda: guard.record_rejection("ns-gw-01", ref))
    with pytest.raises(SshAuthRejected):
        await c.running_config()
    with pytest.raises(CredentialBlocked):
        await c.running_config()
    assert len(fake.auth_attempts) == 1


async def test_private_key_login_uses_publickey_only(fake: FakeSsh) -> None:
    key = asyncssh.generate_private_key("ssh-ed25519")
    fake.authorized_keys["sc_ssh"] = [key.convert_to_public()]
    async with client(fake, "", key=key.export_private_key().decode()) as c:
        assert await c.saved_config() == fake.saved
    assert {method for _user, method in fake.auth_attempts} == {"publickey"}


async def test_command_policy_denial_is_reported(fake: FakeSsh) -> None:
    fake.denied.add("show ns ns.conf")
    async with client(fake) as c:
        with pytest.raises(SshPermissionDenied, match=r"show ns ns\.conf"):
            await c.saved_config()


async def test_reconnects_once_after_the_appliance_drops_the_session(fake: FakeSsh) -> None:
    async with client(fake) as c:
        await c.running_config()
        fake.drop_connections()
        assert await c.running_config() == fake.running
    assert fake.logins == 2


async def test_output_limit(fake: FakeSsh) -> None:
    fake.running = "#NS14.1 Build 1.1\n" + "set ns hostName x\n" * 1000
    target = SshTarget("ns-gw-01", "127.0.0.1", fake.hostkey_line, fake.port, timeout=10,
                       max_output_bytes=1024)
    async with SshClient(target, lambda: Credential("sc_ssh", "ssh-password")) as c:
        with pytest.raises(Exception, match="exceeds 1024 bytes"):
            await c.running_config()


def test_probe_without_times_hashes_stable_lines() -> None:
    first = config_state_from("\tNetScaler IP: 10.0.0.10\n\tSystem Time: Thu Dec 18 12:00:00 2026\n")
    second = config_state_from("\tNetScaler IP: 10.0.0.10\n\tSystem Time: Thu Dec 18 12:05:00 2026\n")
    assert first == second and first["probe_sha256"] and first["lastconfigsavetime"] == ""
    assert config_state_from("\tNetScaler IP: 10.0.0.11\n") != first


def test_clean_output() -> None:
    assert clean_output("\r\n#NS14.1 Build 1.1\r\nset a b\r\n Done\r\n") == "#NS14.1 Build 1.1\nset a b\n"


async def test_partial_config_output_is_refused_without_echoing_it(fake: FakeSsh) -> None:
    fake.running = '#NS14.1 Build 73.37\nset ns hostName gw\nadd authentication ldapAction ad -ldapBindDnPassword "secr'
    fake.saved = "Connection to the configuration database lost\n"
    async with client(fake) as c:
        with pytest.raises(SshError, match="line 3 cannot be parsed") as running:
            await c.running_config()
        assert "secr" not in str(running.value)
        with pytest.raises(SshError, match=r"does not look like an ns\.conf"):
            await c.saved_config()


async def test_a_channel_that_never_opens_times_out(fake: FakeSsh) -> None:
    import asyncio

    class Stuck:
        async def __aenter__(self) -> None:
            await asyncio.sleep(3600)

        async def __aexit__(self, *exc: object) -> None:
            return None

    class Connection:
        def create_process(self, *args: object, **kwargs: object) -> Stuck:
            return Stuck()

        def close(self) -> None:
            pass

        async def wait_closed(self) -> None:
            return None

    c = SshClient(SshTarget("ns-gw-01", "127.0.0.1", fake.hostkey_line, fake.port, timeout=0.05),
                  lambda: Credential("sc_ssh", "ssh-password"))
    c._conn = Connection()  # type: ignore[assignment]
    with pytest.raises(SshError, match="timed out"):
        await asyncio.wait_for(c.running_config(), timeout=5)
    assert c._conn is None  # the wedged connection is dropped
