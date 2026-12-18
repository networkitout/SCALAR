"""Per-device collection sources (config_source: nitro | ssh | dropfolder, nitro on/off) in
the config model, the daemon, administration, snippets, the web data and /api/v1."""

import json
import os
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml
from pydantic import ValidationError
from sqlalchemy import create_engine

from scalar.administration import Administration, sensitive_changes
from scalar.appliance import device_snippet, docker_egress_rules
from scalar.config import Config, ConfigSource
from scalar.control import ControlError, ControlRequest
from scalar.daemon.service import Service, coverage_reductions
from scalar.detect.findings import Finding
from scalar.detect.severity import Severity
from scalar.runtime import Runtime
from scalar.secrets.base import Credential
from scalar.secrets.vault import Vault, generate_key
from scalar.store.database import Database
from scalar.web.auth import set_password
from scalar.web.data import WebData
from tests.emulator.nitro import FakeNitro
from tests.emulator.ssh import FakeSsh

BASE = "#NS13.1 Build 58.21\nset ns hostName ns-gw-01\nadd vpn vserver gw SSL 10.0.0.5 443\n"
HOSTKEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"


class CollectSink:
    name = "collect"
    min_severity = Severity.INFO

    def __init__(self) -> None:
        self.sent: list[Finding] = []

    async def send(self, f: Finding) -> None:
        self.sent.append(f)


def stop_after(svc: Service, n: int, between=None):  # type: ignore[no-untyped-def]
    calls = {"n": 0}

    async def fake_sleep(seconds: float) -> bool:
        calls["n"] += 1
        if between:
            between(calls["n"])
        if calls["n"] > n:
            svc.stop()
            return False
        return True

    svc._sleep = fake_sleep  # type: ignore[method-assign]


def config(tmp_path: Path, *devices: dict[str, Any]) -> Config:
    return Config.model_validate({
        "paths": {"state_dir": str(tmp_path / "state"), "vault": str(tmp_path / "vault"),
                  "log_dir": str(tmp_path / "logs"), "control_socket": str(tmp_path / "c.sock"),
                  "dropfolder": str(tmp_path / "drop")},
        "devices": list(devices),
    })


def build(tmp_path: Path, cfg: Config, nitro: FakeNitro | None = None
          ) -> tuple[Service, CollectSink, Administration]:
    config_path = tmp_path / "config.yaml"
    config_path.write_text(yaml.safe_dump(cfg.model_dump(mode="json")))
    key = generate_key()
    vault = Vault.create(cfg.paths.vault, key)
    vault.set("sc_nitro", Credential("sc_nitro", "nitro-password"), actor="t")
    vault.set("sc_ssh", Credential("sc_ssh", "ssh-password"), actor="t")
    fake = nitro or FakeNitro()
    rt = Runtime(cfg, lambda: key, nitro_transport=lambda d: fake.transport(),
                 config_path=config_path)
    sink = CollectSink()
    database = Database(create_engine(f"sqlite:///{tmp_path / 'index.db'}"))
    database.initialize()
    set_password(cfg.paths.state_dir / "web-users.json", "admin", "a-long-test-password")
    return Service(rt, sinks=[sink], database=database), sink, Administration(rt, database)


def drop(folder: Path, name: str, text: str, *, age: float = 3600) -> None:
    folder.mkdir(parents=True, exist_ok=True, mode=0o750)
    path = folder / name
    path.write_text(text)
    path.chmod(0o640)
    stamp = datetime.now(UTC).timestamp() - age
    os.utime(path, (stamp, stamp))


@pytest.fixture
async def ssh() -> AsyncIterator[FakeSsh]:
    server = await FakeSsh(running=BASE, saved=BASE).start()
    yield server
    await server.stop()


def ssh_device(fake: FakeSsh, **extra: Any) -> dict[str, Any]:
    return {"name": "ns-gw-01", "nsip": "127.0.0.1", "config_source": "ssh", "nitro": False,
            "ssh_port": fake.port, "ssh_hostkey": fake.hostkey_line, **extra}


# ---- config model --------------------------------------------------------------------------

def test_existing_device_configs_still_use_nitro(tmp_path: Path) -> None:
    cfg = config(tmp_path, {"name": "a", "nsip": "192.0.2.1", "spki_pin": "p"})
    device = cfg.devices[0]
    assert device.config_source is ConfigSource.NITRO and device.nitro is True
    assert cfg.credential_users() == {"local:sc_nitro": ["a"]}
    assert device.source_summary()["firmware"] == "nitro"


def test_nitro_off_needs_no_nitro_credential_or_pin(tmp_path: Path) -> None:
    cfg = config(tmp_path,
                 {"name": "a", "nsip": "192.0.2.1", "config_source": "dropfolder",
                  "nitro": False, "fim": {"enabled": True}},
                 {"name": "b", "nsip": "192.0.2.2", "config_source": "ssh", "nitro": False,
                  "ssh_hostkey": HOSTKEY})
    assert cfg.credential_users() == {"local:sc_ssh": ["b"]}
    assert cfg.dropfolder_path(cfg.devices[0]) == tmp_path / "drop" / "a"
    assert cfg.devices[0].source_summary() == {
        "config": "dropfolder", "nitro": False, "firmware": "config header",
        "features": "config", "fim": False, "log_pulls": False}


@pytest.mark.parametrize(("device", "message"), [
    ({"config_source": "ssh"}, "requires a pinned ssh_hostkey"),
    ({"config_source": "ssh", "ssh_hostkey": "SHA256:abc"}, "requires a pinned ssh_hostkey"),
    # Looks like Base64, but is not an ed25519 key (a damaged paste).
    ({"config_source": "ssh", "ssh_hostkey": "ssh-ed25519 " + "A" * 68}, "not a valid public key"),
    ({"config_source": "nitro", "nitro": False}, "requires nitro: true"),
    ({"config_source": "dropfolder", "dropfolder": {"path": "relative/dir"}}, "absolute"),
    ({"config_source": "dropfolder", "dropfolder": {"path": "/srv/../etc"}}, "absolute"),
    ({"config_source": "ftp"}, "config_source"),
])
def test_invalid_source_settings(tmp_path: Path, device: dict[str, Any], message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        config(tmp_path, {"name": "a", "nsip": "192.0.2.1", **device})


def test_source_and_nitro_changes_are_host_managed_and_reduce_coverage(tmp_path: Path) -> None:
    before = config(tmp_path, {"name": "a", "nsip": "192.0.2.1", "spki_pin": "p"})
    after = config(tmp_path, {"name": "a", "nsip": "192.0.2.1", "config_source": "dropfolder",
                              "nitro": False, "spki_pin": "p"})
    assert {"devices.a.config_source", "devices.a.nitro"} <= set(sensitive_changes(before, after))
    changes = coverage_reductions(before, after)
    assert "changed a config_source" in changes
    assert any(change.startswith("turned NITRO off for a") for change in changes)
    assert coverage_reductions(after, before) == ["changed a config_source"]


# ---- snippets and egress -------------------------------------------------------------------

def test_snippets_print_the_read_only_ssh_account_and_skip_nitro(tmp_path: Path) -> None:
    cfg = config(tmp_path, {"name": "a", "nsip": "192.0.2.1", "config_source": "ssh",
                            "nitro": False, "ssh_hostkey": HOSTKEY, "ssh_port": 2222},
                 {"name": "b", "nsip": "192.0.2.2", "config_source": "dropfolder",
                  "nitro": False})
    text = device_snippet(cfg, cfg.devices[0], "192.0.2.99")
    assert "add system user sc_ssh" in text and "-allowedManagementInterface CLI" in text
    assert "add system user sc_nitro" not in text
    assert 'ALLOW "^show\\s+ns\\s+(runningConfig|ns\\.conf|version|config)\\s*$"' in text
    dropped = device_snippet(cfg, cfg.devices[1], "192.0.2.99")
    assert "sc_ssh" not in dropped and str(tmp_path / "drop" / "b") in dropped
    rules = docker_egress_rules(cfg, "172.31.250.0/24")
    assert "-d 192.0.2.1/32 -p tcp --dport 2222 -j RETURN" in rules
    assert "-d 192.0.2.1/32 -p tcp --dport 443 " not in rules and "-d 192.0.2.2/32" not in rules


# ---- daemon: SSH source ----------------------------------------------------------------------

async def test_ssh_device_is_polled_over_one_connection(tmp_path: Path, ssh: FakeSsh) -> None:
    nitro = FakeNitro()
    svc, sink, _admin = build(tmp_path, config(tmp_path, ssh_device(ssh)), nitro)
    await svc._readiness()  # no TLS pin needed with NITRO off

    def mutate(i: int) -> None:
        if i == 2:
            ssh.running = BASE + "add system user evil 0123456789abcdef0123 -encrypted\n"
            ssh.lastconfigchangedtime = "Mon Oct  5 11:00:00 2026"

    stop_after(svc, 4, mutate)
    await svc.config_loop(svc.cfg.devices[0])
    await svc.deliver_pending()
    rules = {finding.rule_id for finding in sink.sent}
    assert {"config-running", "config-drift", "management-user-added"} <= rules
    assert ssh.logins == 1 and ssh.shells == 0
    assert set(ssh.commands) <= {"show ns config", "show ns runningConfig", "show ns ns.conf"}
    assert ssh.commands.count("show ns runningConfig") == 2  # baseline and the change
    assert nitro.requests == []
    status = svc.status()["devices"]["ns-gw-01"]
    assert status["source"]["config"] == "ssh" and status["source"]["health"] == "ok"
    assert status["config"]["successes"] == 4
    assert status["nitro"]["enabled"] is False


async def test_ssh_host_key_change_is_critical_and_sends_no_credential(tmp_path: Path, ssh: FakeSsh) -> None:
    svc, sink, _admin = build(tmp_path, config(tmp_path, ssh_device(ssh, ssh_hostkey=HOSTKEY)))
    stop_after(svc, 1)
    await svc.config_loop(svc.cfg.devices[0])
    await svc.deliver_pending()
    blocked = [finding for finding in sink.sent if finding.category == "health"]
    assert blocked and blocked[0].severity is Severity.CRITICAL
    assert "SSH host key changed" in blocked[0].summary
    assert ssh.auth_attempts == []


async def test_ssh_exposure_uses_show_version_and_config_features(tmp_path: Path, ssh: FakeSsh) -> None:
    ssh.version = "NetScaler NS13.1: Build 58.21.nc, Date: Sep 20 2026, 10:00:00   (64-bit)"
    svc, sink, _admin = build(tmp_path, config(tmp_path, ssh_device(ssh)))
    stop_after(svc, 1)
    await svc.config_loop(svc.cfg.devices[0])
    svc._stop.clear()
    stop_after(svc, 1)
    await svc.exposure_loop()
    await svc.deliver_pending()
    posture = svc.status()["devices"]["ns-gw-01"]["exposure"]["posture"]
    assert posture["version"] == "13.1 58.21" and posture["worst"] == "vulnerable"
    assert (posture["version_source"], posture["features_source"]) == ("ssh", "config")
    assert "show ns version" in ssh.commands
    assert any(finding.rule_id.startswith("exposure-CVE-") for finding in sink.sent)


# ---- daemon: drop folder -------------------------------------------------------------------

async def test_dropfolder_device_ingests_files_and_assesses_the_header(tmp_path: Path) -> None:
    cfg = config(tmp_path, {"name": "ns-gw-01", "nsip": "192.0.2.10",
                            "config_source": "dropfolder", "nitro": False,
                            "fim": {"enabled": True}})
    nitro = FakeNitro()
    svc, sink, _admin = build(tmp_path, cfg, nitro)
    await svc._readiness()
    folder = tmp_path / "drop" / "ns-gw-01"
    drop(folder, "ns.conf", BASE)

    def mutate(i: int) -> None:
        if i == 2:
            drop(folder, "ns.conf.1", BASE + "add system user evil 0123456789abcdef0123 "
                 "-encrypted\n", age=120)

    stop_after(svc, 3, mutate)
    await svc.config_loop(svc.cfg.devices[0])
    svc._stop.clear()
    stop_after(svc, 1)
    await svc.exposure_loop()
    await svc.deliver_pending()
    rules = {finding.rule_id for finding in sink.sent}
    assert {"config-saved", "management-user-added"} <= rules
    assert "config-drift" not in rules
    assert nitro.requests == []
    status = svc.status()
    device = status["devices"]["ns-gw-01"]
    assert device["config"]["dropfolder"]["last_file"] == "ns.conf.1"
    assert device["fim"] == {"enabled": False, "available": False, "reason": (
        "File-integrity monitoring uses NITRO and is not available for this source "
        "(dropfolder with NITRO off)")}
    posture = device["exposure"]["posture"]
    assert posture["version"] == "13.1 58.21" and posture["version_source"] == "config header"
    assert device["exposure"]["failures"] == 0
    assert "fim:" not in json.dumps(status["warnings"])
    assert svc.fim_monitors == {}


async def test_stale_drop_folder_alerts_once(tmp_path: Path) -> None:
    cfg = config(tmp_path, {"name": "ns-gw-01", "nsip": "192.0.2.10",
                            "config_source": "dropfolder", "nitro": False,
                            "dropfolder": {"stale_after_hours": 1}})
    svc, sink, _admin = build(tmp_path, cfg)
    drop(tmp_path / "drop" / "ns-gw-01", "ns.conf", BASE)
    svc.dropfolders["ns-gw-01"].started_at = datetime.now(UTC) - timedelta(hours=3)
    stop_after(svc, 3)
    await svc.config_loop(svc.cfg.devices[0])
    await svc.deliver_pending()
    assert not [finding for finding in sink.sent if finding.rule_id == "dropfolder-stale"]
    state = svc.store.get_state("ns-gw-01")
    state["last_ingest"] = (datetime.now(UTC) - timedelta(hours=2)).isoformat()
    svc.store.set_state("ns-gw-01", state)
    svc._stop.clear()
    stop_after(svc, 3)
    await svc.config_loop(svc.cfg.devices[0])
    await svc.deliver_pending()
    stale = [finding for finding in sink.sent if finding.rule_id == "dropfolder-stale"]
    assert len(stale) == 1 and stale[0].severity is Severity.MEDIUM
    status = svc.status()
    assert status["state"] == "degraded"
    assert any("no new file in the drop folder" in warning for warning in status["warnings"])
    assert "DROP FOLDER STALE: ns-gw-01" in svc.digest(datetime.now(UTC)).summary


async def test_missing_drop_folder_fails_health_with_a_clear_reason(tmp_path: Path) -> None:
    cfg = config(tmp_path, {"name": "ns-gw-01", "nsip": "192.0.2.10",
                            "config_source": "dropfolder", "nitro": False})
    svc, sink, _admin = build(tmp_path, cfg)
    stop_after(svc, 1)
    await svc.config_loop(svc.cfg.devices[0])
    await svc.deliver_pending()
    health = [finding for finding in sink.sent if finding.category == "health"]
    assert health and "does not exist" in health[0].summary
    assert svc.status()["devices"]["ns-gw-01"]["source"]["health"] == "failed"


# ---- administration ------------------------------------------------------------------------

async def call(admin: Administration, action: str, parameters: dict[str, Any] | None = None
               ) -> dict[str, Any]:
    return await admin.execute(ControlRequest(actor="admin", action=action,
                                              parameters=parameters or {}))


async def test_nitro_only_actions_report_not_available(tmp_path: Path) -> None:
    cfg = config(tmp_path, {"name": "gw", "nsip": "192.0.2.10", "config_source": "dropfolder",
                            "nitro": False, "fim": {"enabled": True}})
    _svc, _sink, admin = build(tmp_path, cfg)
    with pytest.raises(ControlError, match="not available for this source") as caught:
        await call(admin, "logs.fetch", {"device": "gw"})
    assert caught.value.status == 409
    warnings = (await call(admin, "platform.status"))["warnings"]
    assert any("not available with NITRO off (gw)" in warning for warning in warnings)
    assert not any("TLS pin" in warning for warning in warnings)


async def test_admin_probe_poll_and_exposure_use_the_drop_folder(tmp_path: Path) -> None:
    cfg = config(tmp_path, {"name": "gw", "nsip": "192.0.2.10", "config_source": "dropfolder",
                            "nitro": False})
    _svc, _sink, admin = build(tmp_path, cfg)
    drop(tmp_path / "drop" / "gw", "ns.conf", BASE)
    probe = await call(admin, "device.probe", {"device": "gw"})
    assert probe["ready_files"] == ["ns.conf"] and probe["source"]["config"] == "dropfolder"
    assert (await call(admin, "device.poll", {"device": "gw"}))["findings"] == []
    exposure = await call(admin, "device.exposure", {"device": "gw"})
    assert exposure["version_source"] == "config header" and exposure["results"]


async def test_admin_probe_over_ssh_and_credential_test(tmp_path: Path, ssh: FakeSsh) -> None:
    _svc, _sink, admin = build(tmp_path, config(tmp_path, ssh_device(ssh)))
    probe = await call(admin, "device.probe", {"device": "ns-gw-01"})
    assert probe["version"] == ssh.version and probe["running_bytes"] == len(BASE)
    tested = await call(admin, "credentials.test", {"name": "sc_ssh"})
    assert tested["items"][0]["ok"] is True
    with pytest.raises(ControlError, match="No active appliance"):
        await call(admin, "credentials.test", {"name": "sc_nitro"})


def test_active_mode_warning_points_to_ssh_source(tmp_path: Path) -> None:
    cfg = config(tmp_path, {"name": "a", "nsip": "192.0.2.1", "mode": "active",
                            "ssh_hostkey": HOSTKEY})
    warnings = Administration._settings_warnings(cfg)
    assert any("config_source: ssh" in warning for warning in warnings)
    assert not any("Active SSH collection is not implemented" in warning for warning in warnings)


# ---- web -----------------------------------------------------------------------------------

def test_web_devices_report_source_and_collection_health(tmp_path: Path) -> None:
    cfg = config(tmp_path, {"name": "gw", "nsip": "192.0.2.10", "config_source": "dropfolder",
                            "nitro": False})
    (tmp_path / "state").mkdir()
    now = datetime.now(UTC).isoformat()
    (tmp_path / "state" / "status.json").write_text(json.dumps({
        "state": "healthy", "updated_at": now, "devices": {"gw": {
            "source": {"config": "dropfolder", "nitro": False, "health": "ok"},
            "config": {"last_ok": now, "failures": 0},
            "nitro": {"enabled": False, "reason": "off"}, "syslog": {}}}}))
    database = Database(create_engine(f"sqlite:///{tmp_path / 'web.db'}"))
    device = WebData(cfg, database).devices()[0]
    assert device["state"] == "online"
    assert device["source"]["config"] == "dropfolder" and device["source"]["health"] == "ok"
    assert device["pinned"] is False and device["config"]["last_ok"] == now


async def test_attribution_window_follows_the_source(tmp_path: Path, ssh: FakeSsh) -> None:
    cfg = config(tmp_path, ssh_device(ssh),
                 {"name": "dropped", "nsip": "192.0.2.20", "config_source": "dropfolder",
                  "nitro": False})
    svc, _sink, _admin = build(tmp_path, cfg)
    asked: list[datetime] = []
    svc.db.audit_since = lambda device, since: asked.append(since) or []  # type: ignore[method-assign]
    long_ago = datetime.now(UTC) - timedelta(hours=1)
    svc.attribution("ns-gw-01", long_ago)
    assert datetime.now(UTC) - asked[0] >= timedelta(seconds=svc.cfg.defaults.ssh_interval)
    # A dropped file can arrive hours after the change: no attribution, so no escalation.
    poller = svc.dropfolders["dropped"].poller
    assert poller.attribution is None and poller.audit_status is None


def test_api_devices_carry_source_and_collection_health(tmp_path: Path) -> None:
    from fastapi.testclient import TestClient

    from scalar.web.app import create_app
    from scalar.web.tokens import create_token

    cfg = Config.model_validate({
        "paths": {"state_dir": str(tmp_path)},
        "devices": [{"name": "gw", "nsip": "192.0.2.10", "config_source": "dropfolder",
                     "nitro": False, "fim": {"enabled": True}}],
        "web": {"allowed_hosts": ["testserver"]}})
    now = datetime.now(UTC).isoformat()
    (tmp_path / "status.json").write_text(json.dumps({
        "state": "healthy", "updated_at": now, "devices": {"gw": {
            "source": {"config": "dropfolder", "nitro": False, "health": "ok"},
            "config": {"last_ok": now, "failures": 0, "dropfolder": {"last_file": "ns.conf"}},
            "nitro": {"enabled": False, "reason": "off"}, "syslog": {},
            "fim": {"enabled": False, "available": False, "reason": "not available"}}}}))
    database = Database(create_engine(f"sqlite:///{tmp_path / 'web.db'}"))
    database.initialize()
    token, _ = create_token(tmp_path / "api-tokens.json", "grafana", "viewer", 30)
    with TestClient(create_app(cfg, database, control=None)) as client:
        response = client.get("/api/v1/devices", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 200
    item = response.json()["items"][0]
    assert item["source"]["config"] == "dropfolder" and item["source"]["nitro"] is False
    assert item["source"]["health"] == "ok" and item["state"] == "online"
    assert item["config"]["dropfolder"]["last_file"] == "ns.conf"
    assert item["fim"]["available"] is False


async def test_credential_test_checks_each_transport_on_its_own(tmp_path: Path, ssh: FakeSsh) -> None:
    # sc_ssh is fine; NITRO has no usable TLS trust: only the NITRO check may fail.
    cfg = config(tmp_path, ssh_device(ssh, nitro=True, nitro_credential="local:sc_ssh"))
    _svc, _sink, admin = build(tmp_path, cfg)
    items = (await call(admin, "credentials.test", {"name": "sc_ssh"}))["items"]
    assert {item["transport"]: item["ok"] for item in items} == {"ssh": True, "nitro": False}
    # Polling an SSH-sourced device does not need NITRO's TLS settings.
    assert (await call(admin, "device.poll", {"device": "ns-gw-01"}))["findings"] == []


async def test_stale_drop_folder_is_not_reported_online(tmp_path: Path) -> None:
    cfg = config(tmp_path, {"name": "ns-gw-01", "nsip": "192.0.2.10",
                            "config_source": "dropfolder", "nitro": False,
                            "dropfolder": {"stale_after_hours": 1}})
    svc, _sink, _admin = build(tmp_path, cfg)
    (tmp_path / "drop" / "ns-gw-01").mkdir(parents=True, mode=0o750)
    svc.dropfolders["ns-gw-01"].started_at = datetime.now(UTC) - timedelta(hours=3)
    stop_after(svc, 1)
    await svc.config_loop(svc.cfg.devices[0])
    status = svc.status()
    assert status["devices"]["ns-gw-01"]["source"]["health"] == "stale"
    (tmp_path / "state" / "status.json").write_text(json.dumps(status, default=str))
    database = Database(create_engine(f"sqlite:///{tmp_path / 'web.db'}"))
    assert WebData(svc.cfg, database).devices()[0]["state"] == "stale"


async def test_exposure_is_retried_soon_for_a_device_awaiting_its_first_file(tmp_path: Path) -> None:
    cfg = config(tmp_path, {"name": "ns-gw-01", "nsip": "192.0.2.10",
                            "config_source": "dropfolder", "nitro": False})
    svc, _sink, _admin = build(tmp_path, cfg)
    folder = tmp_path / "drop" / "ns-gw-01"
    waits: list[float] = []

    async def sleep(seconds: float) -> bool:
        waits.append(seconds)
        if len(waits) == 2:  # after the first run found nothing to assess
            drop(folder, "ns.conf", BASE)
            await svc.dropfolders["ns-gw-01"].collect(svc.emit)
        if len(waits) > 3:
            svc.stop()
            return False
        return True

    svc._sleep = sleep  # type: ignore[method-assign]
    await svc.exposure_loop()
    assert waits[1] == 600 and waits[2] > 23 * 3600
    assert svc.status()["devices"]["ns-gw-01"]["exposure"]["posture"]["version"] == "13.1 58.21"


async def test_ha_role_is_read_over_nitro_for_an_ssh_sourced_device(tmp_path: Path, ssh: FakeSsh) -> None:
    from scalar.detect.findings import AuditStatus

    nitro = FakeNitro(resources={"hanode": [{"id": "0", "hacurmasterstate": "Secondary"}]})
    cfg = Config.model_validate({
        **config(tmp_path).model_dump(mode="json"),
        "devices": [ssh_device(ssh, nitro=True, spki_pin="p"),
                    {"name": "ns-gw-02", "nsip": "192.0.2.11", "spki_pin": "p"}],
        "ha_pairs": [{"name": "pair", "nodes": ["ns-gw-01", "ns-gw-02"]}]})
    svc, _sink, _admin = build(tmp_path, cfg, nitro)
    svc.audit_status = lambda device, now=None: (AuditStatus.UNAVAILABLE, None)  # type: ignore[method-assign]
    assert await svc.config_audit_status("ns-gw-01", None) == (None, None)


def test_latest_config_prefers_the_newer_drop_folder_file(tmp_path: Path) -> None:
    from scalar.collect.sources import latest_config
    from scalar.store.snapshots import FileSnapshotStore

    store = FileSnapshotStore(tmp_path / "configs")
    at = datetime(2026, 12, 18, tzinfo=UTC)
    store.put("gw", "running", "#NS14.1 Build 73.37\n", {"file_modified": "2026-12-01T00:00:00"}, at)
    store.put("gw", "saved", "#NS14.1 Build 73.46\n", {"file_modified": "2026-12-17T00:00:00"}, at)
    assert latest_config(store, "gw") == "#NS14.1 Build 73.46\n"


async def test_daemon_writes_vault_scrubbed_copies_for_the_web(tmp_path: Path) -> None:
    from scalar.store.snapshots import FileSnapshotStore

    cfg = config(tmp_path, {"name": "gw", "nsip": "192.0.2.10", "config_source": "dropfolder",
                            "nitro": False})
    svc, _sink, _admin = build(tmp_path, cfg)
    # A snapshot recorded before scrubbing existed (or by another process) is backfilled.
    FileSnapshotStore(cfg.paths.state_dir / "configs").put(
        "gw", "saved", "#NS14.1 Build 1.1\nset ns param -comment ssh-password-in-config\n")
    vault = svc.rt.provider.vault
    vault.set("sc_ssh", Credential("sc_ssh", "ssh-password-in-config"), actor="t")
    await svc.scrub_snapshots()
    sha = svc.store.latest("gw", "saved").sha256  # type: ignore[union-attr]
    scrubbed = svc.store.scrubbed(sha) or ""
    assert "ssh-password-in-config" not in scrubbed and "set ns param" in scrubbed
    # A secret added to the vault later is removed from copies already written.
    vault.set("extra", Credential("extra", "Build 1.1"), actor="t")
    await svc.scrub_snapshots()
    assert "Build 1.1" not in (svc.store.scrubbed(sha) or "")


def test_late_older_drop_folder_file_does_not_hide_a_newer_one(tmp_path: Path) -> None:
    from scalar.collect.sources import latest_config
    from scalar.store.snapshots import FileSnapshotStore

    store = FileSnapshotStore(tmp_path / "configs")
    at = datetime(2026, 12, 18, tzinfo=UTC)
    store.put("gw", "running", "#NS14.1 Build 73.46\n", {"file_modified": "2026-12-17T00:00:00"}, at)
    # A saved backup from before the upgrade arrives an hour later.
    store.put("gw", "saved", "#NS14.1 Build 73.37\n", {"file_modified": "2026-12-01T00:00:00"},
              at + timedelta(hours=1))
    assert latest_config(store, "gw") == "#NS14.1 Build 73.46\n"


async def test_ssh_feature_gates_come_from_the_running_config(tmp_path: Path, ssh: FakeSsh) -> None:
    from scalar.collect.features import features_from_config
    from scalar.collect.sources import firmware

    svc, _sink, _admin = build(tmp_path, config(tmp_path, ssh_device(ssh)))
    d = svc.cfg.devices[0]
    found = await firmware(svc.rt, svc.store, d)
    assert found.complete is False  # no running config yet: gates unknown
    at = datetime(2026, 12, 18, tzinfo=UTC)
    svc.store.put(d.name, "running", BASE, at=at)
    # A newer saved config without the gateway vserver that is still running.
    svc.store.put(d.name, "saved", "#NS13.1 Build 58.21\nset ns hostName ns-gw-01\n",
                  at=at + timedelta(hours=1))
    found = await firmware(svc.rt, svc.store, d)
    assert found.complete and found.features == features_from_config(BASE)
    assert found.features.gateway_or_aaa is True


async def test_exposure_reuses_the_pollers_ssh_connection(tmp_path: Path, ssh: FakeSsh) -> None:
    from scalar.collect.sources import firmware

    svc, _sink, _admin = build(tmp_path, config(tmp_path, ssh_device(ssh)))
    d = svc.cfg.devices[0]
    registered: list[bool] = []
    stop_after(svc, 2, lambda _n: registered.append(d.name in svc.rt.live_ssh))
    await svc.config_loop(d)
    # registered while polling (the first sleep is the start-up jitter), removed at the end
    assert registered[1:] == [True, True] and d.name not in svc.rt.live_ssh
    live = svc.rt.ssh_client(d)
    svc.rt.live_ssh[d.name] = live
    try:
        await live.running_config()
        logins = ssh.logins
        await firmware(svc.rt, svc.store, d)
        assert ssh.logins == logins and "show ns version" in ssh.commands
    finally:
        await live.aclose()


def _scrubber(state: dict[str, Any]):  # type: ignore[no-untyped-def]
    def scrub(text: str) -> tuple[str, str]:
        if state.get("fail"):
            raise RuntimeError("vault entry cannot be decrypted")
        for secret in state["secrets"]:
            text = text.replace(secret, "[redacted]")
        return text, state["vault"]
    return scrub


def test_scrubbed_copies_made_before_a_vault_change_are_withheld(tmp_path: Path) -> None:
    from scalar.store.snapshots import FileSnapshotStore

    state: dict[str, Any] = {"vault": "v1", "secrets": []}
    store = FileSnapshotStore(tmp_path / "configs", scrubber=_scrubber(state))
    snap, _ = store.put("gw", "running", "set ns param -comment new-secret\n")
    assert "new-secret" in (store.scrubbed(snap.sha256) or "")
    # A credential holding that value is added: the old copy is never served again.
    state.update(vault="v2", secrets=["new-secret"])
    store._publish("v2")
    assert store.scrubbed(snap.sha256) is None
    assert store.scrub_all("v2") == 1
    assert store.scrubbed(snap.sha256) == "set ns param -comment [redacted]\n"
    assert len(list((tmp_path / "configs" / "scrubbed").glob("*/*.zst"))) == 1


def test_scrubbing_failure_does_not_stop_recording(tmp_path: Path) -> None:
    from scalar.store.snapshots import FileSnapshotStore

    state: dict[str, Any] = {"vault": "v1", "secrets": [], "fail": True}
    store = FileSnapshotStore(tmp_path / "configs", scrubber=_scrubber(state))
    snap, changed = store.put("gw", "running", "set ns hostName gw\n")
    assert changed and store.latest("gw", "running") == snap
    assert store.scrubbed(snap.sha256) is None
    state["fail"] = False
    assert store.scrub_all("v1") == 1 and store.scrubbed(snap.sha256) == "set ns hostName gw\n"


def test_bad_history_entries_are_skipped_by_the_backfill(tmp_path: Path) -> None:
    from scalar.store.snapshots import FileSnapshotStore

    state: dict[str, Any] = {"vault": "v1", "secrets": []}
    raw = FileSnapshotStore(tmp_path / "configs")
    good, _ = raw.put("gw", "running", "set ns hostName gw\n")
    corrupt, _ = raw.put("gw", "saved", "set ns hostName saved\n")
    raw._blob(corrupt.sha256).write_bytes(b"not zstd")
    with (tmp_path / "configs" / "index" / "gw.running.jsonl").open("a") as index:
        index.write('{"at": "2026-12-18T00:00:00+00:00"}\nnot json\n')
    store = FileSnapshotStore(tmp_path / "configs", scrubber=_scrubber(state))
    assert store.scrub_all("v1") == 1
    assert store.scrubbed(good.sha256) == "set ns hostName gw\n"
    assert store.scrubbed(corrupt.sha256) is None


async def test_vault_change_switches_the_web_to_new_copies_quickly(tmp_path: Path) -> None:
    cfg = config(tmp_path, {"name": "gw", "nsip": "192.0.2.10", "config_source": "dropfolder",
                            "nitro": False})
    svc, _sink, _admin = build(tmp_path, cfg)
    snap, _ = svc.store.put("gw", "saved", "#NS14.1 Build 1.1\nset ns param -comment rotated-value\n")
    assert "rotated-value" in (svc.store.scrubbed(snap.sha256) or "")
    await svc.scrub_snapshots()
    svc.rt.provider.vault.set("extra", Credential("extra", "rotated-value"), actor="t")
    # A capture recorded right after the change publishes the new vault state for its copy.
    newer, _ = svc.store.put("gw", "saved", "#NS14.1 Build 1.2\n")
    assert svc.store.vault_state() == svc.rt.provider.state()
    assert svc.store.scrubbed(snap.sha256) is None  # withheld, never served stale
    stop_after(svc, 1)
    await svc.vault_watch_loop()
    rewritten = svc.store.scrubbed(snap.sha256)
    assert rewritten is not None and "set ns param" in rewritten and "rotated-value" not in rewritten
    assert (svc.store.scrubbed(newer.sha256) or "").startswith("#NS14.1 Build 1.2")
