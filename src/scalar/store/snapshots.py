"""Content-addressed config snapshot store on the local filesystem.

Layout under <state_dir>/configs/:
    blobs/<sha[:2]>/<sha>.zst           raw config text, zstd-compressed, written once
    index/<device>.<kind>.jsonl         one line per observed change: {sha, at, meta}
    state/<device>.json                 poller bookkeeping (last nsconfig timestamps, ...)
    state/_approved-<device>.json       who reviewed which running config (Review); a file of
                                        its own, so the CLI never races the poller's state

Raw text is kept (not redacted) because it is the forensic record. Every directory is
0700 and every file 0600, owned by the service user. Redaction happens when diffs leave
the process.

Device names and state keys become file names, so every one is checked here, at the point
of use, whatever the caller: they must be a single plain file-name component.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

import zstandard

from scalar.secrets.vault import atomic_write

KINDS = frozenset({"running", "saved"})
# Same rule as config.Device.name, so no configured device is ever refused.
DEVICE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}")
# State keys are device names or derived keys such as "_fim-<device>" and "ha-<pair>".
STATE_KEY = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,127}")
SHA256_HEX = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True, slots=True)
class Snapshot:
    device: str
    kind: str
    sha256: str
    at: datetime
    meta: dict[str, Any]


class SnapshotStore(Protocol):
    def latest(self, device: str, kind: str) -> Snapshot | None: ...
    def history(self, device: str, kind: str) -> list[Snapshot]: ...
    def put(self, device: str, kind: str, content: str, meta: dict[str, Any] | None = None,
            at: datetime | None = None) -> tuple[Snapshot, bool]: ...
    def content(self, sha256: str) -> str: ...
    def get_state(self, device: str) -> dict[str, Any]: ...
    def set_state(self, device: str, state: dict[str, Any]) -> None: ...


@dataclass(frozen=True, slots=True)
class Review:
    """The latest approval of a device's running configuration."""

    sha256: str
    at: datetime
    by: str
    note: str | None
    changes_since: int  # snapshots recorded after the approved configuration was last current


def _approval_key(device: str) -> str:
    return f"_approved-{device}"


def _same_config(snapshot: Snapshot) -> str:
    """Equal for snapshots that differ only in comments, when the poller recorded that."""
    return str(snapshot.meta.get("norm") or snapshot.sha256)


def approve_config(store: SnapshotStore, device: str, snapshot: str, actor: str,
                   note: str | None = None, now: datetime | None = None) -> Review:
    """Record that ``actor`` reviewed a running-config snapshot, named by at least 12
    characters of its hash, so nobody approves a configuration they have not looked at."""
    if not re.fullmatch(r"[0-9a-f]{12,64}", snapshot):
        raise ValueError("give the snapshot id: at least 12 hexadecimal characters")
    match = next((s for s in reversed(store.history(device, "running"))
                  if s.sha256.startswith(snapshot)), None)
    if match is None:
        raise ValueError(f"{device} has no running-config snapshot {snapshot}")
    state = store.get_state(_approval_key(device))
    approvals = [*state.get("approvals", []), {
        "sha256": match.sha256, "at": (now or datetime.now(UTC)).isoformat(), "by": actor,
        "note": note}]
    store.set_state(_approval_key(device), {"approvals": approvals})
    review = config_review(store, device)
    assert review is not None
    return review


def config_review(store: SnapshotStore, device: str) -> Review | None:
    approvals = store.get_state(_approval_key(device)).get("approvals")
    if not approvals:
        return None
    last = approvals[-1]
    history = store.history(device, "running")
    approved = next((_same_config(s) for s in history if s.sha256 == last["sha256"]),
                    last["sha256"])
    since = 0
    for snapshot in reversed(history):
        if _same_config(snapshot) == approved:
            break
        since += 1
    return Review(last["sha256"], datetime.fromisoformat(last["at"]), last["by"],
                  last.get("note"), since)


def sha256_text(content: str) -> str:
    return hashlib.sha256(content.encode("utf-8", "surrogateescape")).hexdigest()


class FileSnapshotStore:
    def __init__(self, root: Path) -> None:
        self.root = root
        for sub in ("blobs", "index", "state"):
            (root / sub).mkdir(parents=True, exist_ok=True, mode=0o700)

    def _child(self, sub: str, name: str, suffix: str) -> Path:
        """``root/sub/name+suffix``, refusing anything that would land outside ``root/sub``.

        ``name`` has already passed a strict pattern; the normalise-and-prefix check below
        keeps the guarantee even if a pattern is ever loosened.
        """
        base = os.path.normpath(os.path.join(self.root, sub))
        full = os.path.normpath(os.path.join(base, name + suffix))
        if not full.startswith(base + os.sep) or os.path.dirname(full) != base:
            raise ValueError(f"{name!r} is not a plain file name")
        return Path(full)

    def _index(self, device: str, kind: str) -> Path:
        if kind not in KINDS:
            raise ValueError(f"unknown snapshot kind {kind!r}")
        if not isinstance(device, str) or not DEVICE_NAME.fullmatch(device):
            raise ValueError(f"invalid device name {device!r}")
        return self._child("index", device, f".{kind}.jsonl")

    def _state(self, key: str) -> Path:
        if not isinstance(key, str) or not STATE_KEY.fullmatch(key):
            raise ValueError(f"invalid state key {key!r}")
        return self._child("state", key, ".json")

    def _blob(self, sha: str) -> Path:
        if not isinstance(sha, str) or not SHA256_HEX.fullmatch(sha):
            raise ValueError(f"invalid snapshot hash {sha!r}")
        return self._child(os.path.join("blobs", sha[:2]), sha, ".zst")

    def history(self, device: str, kind: str) -> list[Snapshot]:
        path = self._index(device, kind)
        if not path.exists():
            return []
        out = []
        for line in path.read_text("utf-8").splitlines():
            if line.strip():
                d = json.loads(line)
                out.append(Snapshot(device, kind, d["sha"], datetime.fromisoformat(d["at"]),
                                    d.get("meta", {})))
        return out

    def latest(self, device: str, kind: str) -> Snapshot | None:
        h = self.history(device, kind)
        return h[-1] if h else None

    def put(self, device: str, kind: str, content: str, meta: dict[str, Any] | None = None,
            at: datetime | None = None) -> tuple[Snapshot, bool]:
        """Record content; returns (snapshot, changed). Unchanged content is not re-indexed."""
        sha = sha256_text(content)
        prev = self.latest(device, kind)
        if prev is not None and prev.sha256 == sha:
            return prev, False
        blob = self._blob(sha)
        if not blob.exists():
            blob.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            data = zstandard.ZstdCompressor(level=10).compress(
                content.encode("utf-8", "surrogateescape"))
            atomic_write(blob, data)
        snap = Snapshot(device, kind, sha, at or datetime.now(UTC), meta or {})
        line = json.dumps({"sha": sha, "at": snap.at.isoformat(), "meta": snap.meta},
                          separators=(",", ":"))
        idx = self._index(device, kind)
        fd = os.open(idx, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, (line + "\n").encode())
            os.fsync(fd)
        finally:
            os.close(fd)
        return snap, True

    def content(self, sha256: str) -> str:
        data = zstandard.ZstdDecompressor().decompress(self._blob(sha256).read_bytes())
        text = data.decode("utf-8", "surrogateescape")
        if sha256_text(text) != sha256:
            raise ValueError(f"snapshot blob {sha256} is corrupt")
        return text

    def get_state(self, device: str) -> dict[str, Any]:
        p = self._state(device)
        if not p.exists():
            return {}
        state: dict[str, Any] = json.loads(p.read_text("utf-8"))
        return state

    def set_state(self, device: str, state: dict[str, Any]) -> None:
        atomic_write(self._state(device),
                     json.dumps(state, indent=2, sort_keys=True).encode())
