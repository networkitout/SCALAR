"""FileSnapshotStore turns device names and state keys into file names: prove it can't escape."""

from pathlib import Path

import pytest

from scalar.config import Device, HaPair
from scalar.store.snapshots import DEVICE_NAME, FileSnapshotStore, sha256_text

TRAVERSAL = [
    "../x",
    "../../etc/passwd",
    "a/b",
    "/etc/passwd",
    "a\\b",
    "..",
    ".",
    "",
    "a\x00b",
    "\x00",
    "ns1\n",
    "ns1/../ns2",
]
BAD_DEVICE_NAMES = [*TRAVERSAL, ".hidden", "-ns1", "_fim-ns1", "a" * 64, "ns 1"]


def _files(root: Path) -> set[Path]:
    return {p for p in root.rglob("*") if p.is_file()}


@pytest.fixture
def store(tmp_path: Path) -> FileSnapshotStore:
    return FileSnapshotStore(tmp_path / "state" / "configs")


@pytest.mark.parametrize("device", BAD_DEVICE_NAMES)
def test_bad_device_names_are_rejected_everywhere(store: FileSnapshotStore, tmp_path: Path,
                                                  device: str) -> None:
    before = _files(tmp_path)
    with pytest.raises(ValueError, match="invalid device name"):
        store.history(device, "running")
    with pytest.raises(ValueError, match="invalid device name"):
        store.latest(device, "saved")
    with pytest.raises(ValueError, match="invalid device name"):
        store.put(device, "running", "set ns config -IPAddress 192.0.2.1\n")
    assert _files(tmp_path) == before  # nothing written, not even the blob


@pytest.mark.parametrize("key", TRAVERSAL)
def test_bad_state_keys_are_rejected(store: FileSnapshotStore, tmp_path: Path, key: str) -> None:
    before = _files(tmp_path)
    with pytest.raises(ValueError, match="invalid state key"):
        store.get_state(key)
    with pytest.raises(ValueError, match="invalid state key"):
        store.set_state(key, {"x": 1})
    assert _files(tmp_path) == before


def test_traversal_cannot_read_a_planted_index(store: FileSnapshotStore, tmp_path: Path) -> None:
    # A file that '../x' would have reached before the fix.
    (store.root / "x.running.jsonl").write_text(
        '{"sha":"' + "0" * 64 + '","at":"2026-01-01T00:00:00+00:00"}\n')
    with pytest.raises(ValueError):
        store.history("../x", "running")


@pytest.mark.parametrize("sha", ["", "../../x", "ab/cd", "A" * 64, "0" * 63, "0" * 64 + "\n"])
def test_content_rejects_non_hash_names(store: FileSnapshotStore, sha: str) -> None:
    with pytest.raises(ValueError, match="invalid snapshot hash"):
        store.content(sha)


def test_valid_names_round_trip(store: FileSnapshotStore) -> None:
    device = "ns-gw-01.dc_2"
    snap, changed = store.put(device, "running", "add server web1 192.0.2.10\n")
    assert changed
    assert store.latest(device, "running") == snap
    assert [s.sha256 for s in store.history(device, "running")] == [snap.sha256]
    assert store.content(snap.sha256) == "add server web1 192.0.2.10\n"
    assert snap.sha256 == sha256_text("add server web1 192.0.2.10\n")
    assert (store.root / "index" / f"{device}.running.jsonl").is_file()
    assert store.history("never-seen", "saved") == []

    # Derived state keys used by the FIM monitor and the HA pair check.
    for key in (device, "_fim-" + device, "ha-pair-1"):
        store.set_state(key, {"identity": key})
        assert store.get_state(key) == {"identity": key}
        assert (store.root / "state" / f"{key}.json").is_file()


def test_device_name_rule_matches_config() -> None:
    # The store must accept every name the config accepts, and nothing broader.
    for model in (Device, HaPair):
        pattern = next(m.pattern for m in model.model_fields["name"].metadata
                       if hasattr(m, "pattern"))
        assert pattern == f"^{DEVICE_NAME.pattern}$"
