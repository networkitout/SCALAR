import os
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from scalar.collect.config_poller import ConfigPoller
from scalar.collect.dropfolder import (
    DropFolder,
    DropFolderCollector,
    DropFolderError,
    accepted_name,
    kind_of,
    normalize,
)
from scalar.collect.features import features_from_config
from scalar.detect.config_risk import load_risk_rules
from scalar.detect.findings import Finding
from scalar.parse.version import VersionParseError, version_from_config
from scalar.store.snapshots import FileSnapshotStore

BASE = ("#NS14.1 Build 73.37\n# Last modified by `save config`, Mon Oct  5 10:00:00 2026\n"
        "set ns hostName ns-gw-01\nadd lb vserver web HTTP 10.0.1.10 80\n")
NOW = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)


def drop(folder: Path, name: str, text: str | bytes, *, age: float = 3600, mode: int = 0o640,
         now: datetime = NOW) -> Path:
    path = folder / name
    path.write_bytes(text.encode() if isinstance(text, str) else text)
    path.chmod(mode)
    stamp = now.timestamp() - age
    os.utime(path, (stamp, stamp))
    return path


@pytest.fixture
def folder(tmp_path: Path) -> Path:
    path = tmp_path / "drop" / "ns-gw-01"
    path.mkdir(parents=True, mode=0o750)
    return path


def collector(tmp_path: Path, folder: Path, stale_hours: int = 26) -> DropFolderCollector:
    store = FileSnapshotStore(tmp_path / "configs")
    return DropFolderCollector(
        "ns-gw-01", DropFolder(folder, max_bytes=1 << 20, settle_seconds=60),
        ConfigPoller("ns-gw-01", store, load_risk_rules()), timedelta(hours=stale_hours),
        started_at=NOW - timedelta(hours=1))


class Sink:
    def __init__(self) -> None:
        self.findings: list[Finding] = []

    async def __call__(self, finding: Finding) -> None:
        self.findings.append(finding)


def test_names_and_kinds() -> None:
    assert accepted_name("ns.conf") and kind_of("ns.conf") == "saved"
    assert accepted_name("ns.conf.0") and accepted_name("ns-gw-01.ns.conf.20261218T0200")
    assert accepted_name("ns-gw-01.running.txt") and kind_of("ns-gw-01.running.txt") == "running"
    assert kind_of("RunningConfig.cfg") == "running"
    for ignored in (".ns.conf", "ns.conf.tmp", "ns.conf.part", "ns.conf~", "backup.tgz",
                    "ns.conf.swp", "../ns.conf", "ns conf.conf"):
        assert not accepted_name(ignored), ignored


def test_normalize_strips_cli_done_and_crlf() -> None:
    assert normalize("#NS14.1 Build 1.1\r\nset ns hostName a\r\n Done\r\n\r\n") == (
        "#NS14.1 Build 1.1\nset ns hostName a\n")


def test_version_from_header() -> None:
    assert str(version_from_config(BASE)) == "14.1 73.37"
    assert version_from_config("#NS13.1 Build 37.241\n").train == "13.1-fips"
    assert version_from_config("#NS13.1 Build 58.21\n", "ndcpp").train == "13.1-ndcpp"
    with pytest.raises(VersionParseError):
        version_from_config("set ns hostName a\n" + "#NS14.1 Build 1.1\n")
    with pytest.raises(VersionParseError):
        version_from_config("\n" * 25 + "#NS14.1 Build 1.1\n")


def test_features_from_config_text_determines_absence() -> None:
    assert features_from_config(BASE).gateway_or_aaa is False
    text = BASE + ("add vpn vserver gw SSL 10.0.0.5 443\n"
                   "add authentication samlIdPProfile idp -samlSPCertName c\n"
                   "add server s6 app.example -IPv6Address YES\n"
                   "add cr vserver cr1 HDX 10.0.0.9 80\n")
    features = features_from_config(text)
    assert (features.gateway_or_aaa, features.saml_idp, features.saml, features.ipv6_lb,
            features.hdx_content_routing) == (True, True, True, True, True)
    assert features_from_config("") == features_from_config("# nothing\n")


def test_scan_refuses_unsafe_files(folder: Path) -> None:
    drop(folder, "ns.conf", BASE)
    drop(folder, "world.conf", BASE, mode=0o646)
    drop(folder, "setgid.conf", BASE, mode=0o2640)
    drop(folder, "fresh.conf", BASE, age=5)
    target = drop(folder.parent, "secret.txt", "root:x:0:0\n")
    (folder / "link.conf").symlink_to(target)
    os.link(drop(folder, "a.conf", BASE), folder / "b.conf")
    (folder / "dir.conf").mkdir()
    big = drop(folder, "big.conf", "#NS14.1 Build 1.1\n" + "x" * (1 << 20))
    scan = DropFolder(folder, max_bytes=1 << 20, settle_seconds=60).scan(NOW.timestamp())
    assert [item.name for item in scan.ready] == ["ns.conf"]
    assert scan.waiting == ["fresh.conf"]
    reasons = {item.name: item.reason for item in scan.rejected}
    assert reasons == {"world.conf": "world-writable", "setgid.conf": "set-id or sticky bit set",
                       "link.conf": "symlink", "a.conf": "hard-linked", "b.conf": "hard-linked",
                       "dir.conf": "not a regular file",
                       big.name: f"larger than {1 << 20} bytes"}


def test_folder_must_be_a_real_private_directory(tmp_path: Path, folder: Path) -> None:
    with pytest.raises(DropFolderError, match="does not exist"):
        DropFolder(tmp_path / "missing", max_bytes=1024, settle_seconds=5).scan()
    (tmp_path / "alias").symlink_to(folder)
    with pytest.raises(DropFolderError, match="symlink"):
        DropFolder(tmp_path / "alias", max_bytes=1024, settle_seconds=5).scan()
    folder.chmod(0o777)
    with pytest.raises(DropFolderError, match="world-writable"):
        DropFolder(folder, max_bytes=1024, settle_seconds=5).scan()


def test_read_refuses_archives_and_non_config_text(folder: Path) -> None:
    source = DropFolder(folder, max_bytes=1 << 20, settle_seconds=60)
    drop(folder, "backup.conf", b"\x1f\x8b\x08\x00\x00\x00binary")
    drop(folder, "notes.txt", "hello world\nthis is not a config\n")
    items = {item.name: item for item in source.scan(NOW.timestamp()).ready}
    with pytest.raises(ValueError, match="binary"):
        source.read(items["backup.conf"])
    with pytest.raises(ValueError, match="does not look like an ns"):
        source.read(items["notes.txt"])


async def test_first_pass_baselines_newest_then_ingests_changes(tmp_path: Path, folder: Path) -> None:
    drop(folder, "ns.conf.1", BASE.replace("ns-gw-01", "old-name"), age=7200)
    drop(folder, "ns.conf", BASE)
    c, sink = collector(tmp_path, folder), Sink()
    assert await c.collect(sink, NOW) == 1
    assert sink.findings == []
    history = c.poller.store.history("ns-gw-01", "saved")
    assert len(history) == 1 and history[0].meta["file_name"] == "ns.conf"
    assert c.poller.store.latest("ns-gw-01", "running") is None
    assert await c.collect(sink, NOW) == 0  # nothing new: never read twice

    evil = BASE + "add system user backdoor 0123456789abcdef0123 -encrypted\n"
    later = NOW + timedelta(hours=1)
    drop(folder, "ns.conf.20261218", evil, now=later)
    assert await c.collect(sink, later) == 1
    rules = {finding.rule_id for finding in sink.findings}
    assert {"config-saved", "management-user-added"} <= rules
    assert not rules & {"config-drift", "config-saved-tamper"}
    assert c.status["last_file"] == "ns.conf.20261218"
    assert c.status["stale"] is False


async def test_running_and_saved_files_are_kept_apart(tmp_path: Path, folder: Path) -> None:
    drop(folder, "ns.conf", BASE)
    drop(folder, "ns-gw-01.running.txt", BASE + "add lb vserver extra HTTP 10.0.1.11 80\n Done\n")
    c, sink = collector(tmp_path, folder), Sink()
    assert await c.collect(sink, NOW) == 2
    running = c.poller.store.latest("ns-gw-01", "running")
    saved = c.poller.store.latest("ns-gw-01", "saved")
    assert running is not None and saved is not None and running.sha256 != saved.sha256
    assert not c.poller.store.content(running.sha256).rstrip().endswith("Done")
    assert sink.findings == []  # no drift between files from different backup jobs


async def test_rejected_file_is_reported_once_and_others_continue(tmp_path: Path, folder: Path) -> None:
    drop(folder, "ns.conf", BASE)
    drop(folder, "zzz.conf", b"PK\x03\x04\x00zip", age=100)  # newest, but refused
    c, sink = collector(tmp_path, folder), Sink()
    await c.collect(sink, NOW)
    assert [entry["name"] for entry in c.status["rejected"]] == ["zzz.conf"]  # type: ignore[index]
    assert c.poller.store.latest("ns-gw-01", "saved") is not None


async def test_staleness_uses_last_ingest_and_survives_restart(tmp_path: Path, folder: Path) -> None:
    c, sink = collector(tmp_path, folder, stale_hours=2), Sink()
    await c.collect(sink, NOW)
    assert c.status["stale"] is False  # started an hour ago
    await c.collect(sink, NOW + timedelta(hours=2))
    assert c.status["stale"] is True
    later = NOW + timedelta(hours=3)
    drop(folder, "ns.conf", BASE, now=later)
    await c.collect(sink, later)
    assert c.status["stale"] is False
    restarted = collector(tmp_path, folder, stale_hours=2)
    restarted.started_at = later + timedelta(hours=10)
    await restarted.collect(sink, later + timedelta(hours=2, minutes=1))
    assert restarted.status["stale"] is True  # from the persisted last ingest, not the start


async def test_findings_survive_a_failing_emit(tmp_path: Path, folder: Path) -> None:
    drop(folder, "ns.conf", BASE)
    c, sink = collector(tmp_path, folder), Sink()
    await c.collect(sink, NOW)
    later = NOW + timedelta(hours=1)
    drop(folder, "ns.conf", BASE + "add system user x 0123456789abcdef0123 -encrypted\n",
         now=later)

    async def broken(_finding: Finding) -> None:
        raise OSError("database down")

    with pytest.raises(OSError):
        await c.collect(broken, later)
    await c.collect(sink, later)
    assert "management-user-added" in {finding.rule_id for finding in sink.findings}
    sink.findings.clear()
    await c.collect(sink, later)
    assert sink.findings == []


async def test_large_folders_and_rotation_never_replay_history(tmp_path: Path, folder: Path) -> None:
    for number in range(6):
        drop(folder, f"ns.conf.2026121{number}", BASE + f"set ns param -timezone T{number}\n",
             age=7200 - number * 60)
    c, sink = collector(tmp_path, folder), Sink()
    for _ in range(4):
        await c.collect(sink, NOW)
    assert len(c.poller.store.history("ns-gw-01", "saved")) == 1
    assert sink.findings == []
    # A local rotation renames files: same inode, size and mtime, so nothing is new.
    for number in range(6):
        (folder / f"ns.conf.2026121{number}").rename(folder / f"ns.conf.{number}.old.conf")
    assert await c.collect(sink, NOW) == 0
    assert sink.findings == []
    # Removed files are forgotten, so the state stays bounded by the folder.
    for path in folder.iterdir():
        path.unlink()
    await c.collect(sink, NOW)
    assert c.poller.store.get_state("ns-gw-01")["ingested"] == []


async def test_a_kind_seen_for_the_first_time_starts_from_its_newest_file(tmp_path: Path, folder: Path) -> None:
    drop(folder, "ns.conf", BASE)
    c, sink = collector(tmp_path, folder), Sink()
    await c.collect(sink, NOW)
    for number in range(3):
        drop(folder, f"running.{number}.txt", BASE + f"add lb vserver v{number} HTTP 10.0.0.{number} 80\n",
             age=3000 - number * 60)
    assert await c.collect(sink, NOW) == 1
    history = c.poller.store.history("ns-gw-01", "running")
    assert [snapshot.meta["file_name"] for snapshot in history] == ["running.2.txt"]


async def test_truncated_file_is_refused_and_a_replacement_is_collected(tmp_path: Path, folder: Path) -> None:
    drop(folder, "ns.conf", BASE)
    c, sink = collector(tmp_path, folder), Sink()
    await c.collect(sink, NOW)
    later = NOW + timedelta(hours=1)
    drop(folder, "ns.conf.1", BASE + 'add authentication ldapAction ad -ldapBindDnPassword "secr',
         now=later)
    await c.collect(sink, later)
    refused = c.status["rejected"]
    assert refused and "line 5 cannot be parsed" in refused[0]["reason"]
    assert "secr" not in str(refused)
    drop(folder, "ns.conf.2", BASE + "add system user evil 0123456789abcdef0123 -encrypted\n",
         now=later + timedelta(minutes=5))
    await c.collect(sink, later + timedelta(minutes=5))
    assert "management-user-added" in {finding.rule_id for finding in sink.findings}


async def test_every_file_is_evaluated_when_a_job_replaces_all_files(tmp_path: Path, folder: Path) -> None:
    drop(folder, "ns.conf", BASE)
    c, sink = collector(tmp_path, folder), Sink()
    await c.collect(sink, NOW)
    (folder / "ns.conf").unlink()
    later = NOW + timedelta(hours=1)
    drop(folder, "a.conf", BASE + "add system user evil 0123456789abcdef0123 -encrypted\n",
         now=later, age=3700)
    drop(folder, "b.conf", BASE, now=later)
    await c.collect(sink, later)
    assert "management-user-added" in {finding.rule_id for finding in sink.findings}
    assert len(c.poller.store.history("ns-gw-01", "saved")) == 3


async def test_unreadable_file_is_retried_once_readable(tmp_path: Path, folder: Path) -> None:
    drop(folder, "ns.conf", BASE)
    c, sink = collector(tmp_path, folder), Sink()
    await c.collect(sink, NOW)
    later = NOW + timedelta(hours=1)
    path = folder / "ns.conf.1"
    drop(folder, path.name, BASE + "set ns hostName renamed\n", now=later)
    real_read = c.folder.read
    broken = {"on": True}

    def read(item):  # type: ignore[no-untyped-def]
        if broken["on"]:
            raise PermissionError(13, "Permission denied")
        return real_read(item)

    c.folder.read = read  # type: ignore[method-assign]
    await c.collect(sink, later)
    assert "cannot be read" in c.status["rejected"][0]["reason"]
    broken["on"] = False
    assert await c.collect(sink, later) == 1
    assert c.status["rejected"] == []


async def test_firmware_only_upgrade_is_stored_without_a_change_finding(tmp_path: Path, folder: Path) -> None:
    drop(folder, "ns.conf", BASE)
    c, sink = collector(tmp_path, folder), Sink()
    await c.collect(sink, NOW)
    later = NOW + timedelta(hours=1)
    drop(folder, "ns.conf.1", BASE.replace("Build 73.37", "Build 73.46"), now=later)
    await c.collect(sink, later)
    from scalar.collect.sources import latest_config
    assert str(version_from_config(latest_config(c.poller.store, "ns-gw-01") or "")) == "14.1 73.46"
    assert not [f for f in sink.findings if f.rule_id.startswith("config-")]


def test_ipv6_lb_vserver_address_is_a_feature_gate() -> None:
    assert features_from_config(BASE + "add lb vserver v6 HTTP 2001:db8::5 80\n").ipv6_lb is True


async def test_non_utf8_file_is_refused_before_ingest(tmp_path: Path, folder: Path) -> None:
    drop(folder, "ns.conf", BASE.encode() + b'set ns param -comment "caf\xe9 secret"\n')
    c, sink = collector(tmp_path, folder), Sink()
    assert await c.collect(sink, NOW) == 0
    reason = c.status["rejected"][0]["reason"]
    assert "not UTF-8: line 5" in reason and "secret" not in reason
    assert c.poller.store.get_state("ns-gw-01").get("inflight") is None


async def test_switching_to_a_drop_folder_baselines_quietly(tmp_path: Path, folder: Path) -> None:
    c, sink = collector(tmp_path, folder), Sink()
    # Snapshots from the device's previous source (say NITRO).
    c.poller.store.put("ns-gw-01", "saved", BASE, {"norm": "earlier-source"})
    drop(folder, "ns.conf", BASE + "add system user evil 0123456789abcdef0123 -encrypted\n")
    assert await c.collect(sink, NOW) == 1
    assert sink.findings == []
    assert len(c.poller.store.history("ns-gw-01", "saved")) == 2


async def test_restart_during_a_baseline_keeps_the_history_decision(tmp_path: Path, folder: Path) -> None:
    for number in range(3):
        drop(folder, f"ns.conf.{number}", BASE + f"set ns hostName gw{number}\n", age=3600 - number * 60)
    c, sink = collector(tmp_path, folder), Sink()
    poller = c.poller
    real_complete = poller._complete

    async def crash(*args, **kwargs):  # type: ignore[no-untyped-def]
        raise RuntimeError("power cut")

    poller._complete = crash  # type: ignore[method-assign]
    with pytest.raises(RuntimeError):
        await c.collect(sink, NOW)
    state = poller.store.get_state("ns-gw-01")
    assert state["inflight"]["baseline"]["skip"] and "baselined_kinds" not in state
    poller._complete = real_complete  # type: ignore[method-assign]
    restarted = DropFolderCollector("ns-gw-01", c.folder, poller, c.stale_after, started_at=NOW)
    assert await restarted.collect(sink, NOW) == 0
    assert sink.findings == []
    assert poller.baselined_kinds(str(folder)) == {"saved"}
    assert [snapshot.meta["file_name"] for snapshot in poller.store.history("ns-gw-01", "saved")] \
        == ["ns.conf.2"]
    later = NOW + timedelta(hours=1)
    drop(folder, "ns.conf.3", BASE + "add system user evil 0123456789abcdef0123 -encrypted\n", now=later)
    assert await restarted.collect(sink, later) == 1
    assert "management-user-added" in {finding.rule_id for finding in sink.findings}


async def test_unreadable_files_cannot_block_newer_backups(tmp_path: Path, folder: Path) -> None:
    drop(folder, "ns.conf", BASE)
    c, sink = collector(tmp_path, folder), Sink()
    c.batch = 2
    await c.collect(sink, NOW)
    later = NOW + timedelta(hours=1)
    for number in range(5):  # older, and unreadable by the service
        drop(folder, f"locked.{number}.conf", BASE + f"set ns hostName locked{number}\n",
             now=later, age=3000 - number)
    real_read = c.folder.read

    def read(item):  # type: ignore[no-untyped-def]
        if item.name.startswith("locked"):
            raise PermissionError(13, "Permission denied")
        return real_read(item)

    c.folder.read = read  # type: ignore[method-assign]
    await c.collect(sink, later)
    drop(folder, "ns.conf.new", BASE + "add system user evil 0123456789abcdef0123 -encrypted\n",
         now=later, age=120)
    assert await c.collect(sink, later) == 1
    assert "management-user-added" in {finding.rule_id for finding in sink.findings}


async def test_firmware_upgrade_is_seen_against_a_snapshot_without_header_metadata(tmp_path: Path, folder: Path) -> None:
    from scalar.collect.config_poller import _norm

    c = collector(tmp_path, folder)
    # Recorded by an earlier SCALAR release: no "header" in its metadata.
    norm = _norm(BASE)[1]
    c.poller.store.put("ns-gw-01", "saved", BASE, {"norm": norm})
    upgraded = BASE.replace("Build 73.37", "Build 73.46")
    await c.poller.ingest("saved", upgraded, {"file": "k1", "file_modified": NOW.isoformat()}, NOW)
    from scalar.collect.sources import latest_config
    assert str(version_from_config(latest_config(c.poller.store, "ns-gw-01") or "")) == "14.1 73.46"
