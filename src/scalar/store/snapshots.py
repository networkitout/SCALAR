"""Content-addressed config snapshot store on the local filesystem.

Layout under <state_dir>/configs/:
    blobs/<sha[:2]>/<sha>.zst           raw config text, zstd-compressed, written once
    scrubbed/<sha[:2]>/<sha>.<tag>.zst  the same text redacted and scrubbed of every vault
                                        secret, written by the daemon (which alone holds the
                                        vault) for the dashboard and /api/v1; <tag> names the
                                        vault state it was scrubbed with
    scrubbed/.vault-state               the vault state the daemon last saw: only copies made
                                        with it are served
    index/<device>.<kind>.jsonl         one line per observed change: {sha, at, meta}
    state/<device>.json                 poller bookkeeping (last nsconfig timestamps, ...)

Raw text is kept (not redacted) because it is the forensic record. Every directory is
0700 and every file 0600, owned by the service user. The web service never sees vault
secrets, so it serves only scrubbed copies (``scrubbed()``), never raw text.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

import zstandard

from scalar.secrets.vault import atomic_write

log = logging.getLogger(__name__)

KINDS = frozenset({"running", "saved"})
_MARKER = ".vault-state"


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


def sha256_text(content: str) -> str:
    return hashlib.sha256(content.encode("utf-8", "surrogateescape")).hexdigest()


# Redacts a config and removes every vault secret; returns the text and the vault state it
# was scrubbed with (read together, so a copy is never labelled with a newer vault).
Scrubber = Callable[[str], tuple[str, str]]


def _tag(vault_state: str) -> str:
    return hashlib.sha256(vault_state.encode()).hexdigest()[:16]


class FileSnapshotStore:
    def __init__(self, root: Path, scrubber: Scrubber | None = None) -> None:
        """``scrubber`` (daemon only): redacts a config and removes every vault secret; each
        new snapshot then also gets its scrubbed copy."""
        self.root = root
        self.scrubber = scrubber
        for sub in ("blobs", "index", "state", *(("scrubbed",) if scrubber else ())):
            (root / sub).mkdir(parents=True, exist_ok=True, mode=0o700)

    def _index(self, device: str, kind: str) -> Path:
        if kind not in KINDS:
            raise ValueError(f"unknown snapshot kind {kind!r}")
        return self.root / "index" / f"{device}.{kind}.jsonl"

    def _blob(self, sha: str) -> Path:
        return self.root / "blobs" / sha[:2] / f"{sha}.zst"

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
        if self.scrubber is not None:
            # After the raw capture is indexed: a scrubbing failure (say an unreadable vault
            # entry) must not stop collection. The web serves no copy until one exists, and
            # the daemon's scrub_all() retries.
            try:
                self._write_scrubbed(sha, content, publish=True)
            except Exception as exc:  # noqa: BLE001 - any scrubber failure; retried later
                log.warning("%s: snapshot %s recorded, but its scrubbed copy for the web was "
                            "not written: %s", device, sha[:12], type(exc).__name__)
        return snap, True

    def content(self, sha256: str) -> str:
        data = zstandard.ZstdDecompressor().decompress(self._blob(sha256).read_bytes())
        text = data.decode("utf-8", "surrogateescape")
        if sha256_text(text) != sha256:
            raise ValueError(f"snapshot blob {sha256} is corrupt")
        return text

    # ---- scrubbed copies ---------------------------------------------------------------------

    def _scrubbed_path(self, sha: str, vault_state: str) -> Path:
        return self.root / "scrubbed" / sha[:2] / f"{sha}.{_tag(vault_state)}.zst"

    def vault_state(self) -> str | None:
        """The vault state whose scrubbed copies are served (set by the daemon)."""
        try:
            return (self.root / "scrubbed" / _MARKER).read_text("utf-8")
        except FileNotFoundError:
            return None

    def _publish(self, vault_state: str) -> None:
        """Serve only copies made with ``vault_state`` from now on. Older copies may lack a
        secret added since, so they stop being served at once, before any is rewritten."""
        if self.vault_state() != vault_state:
            atomic_write(self.root / "scrubbed" / _MARKER, vault_state.encode())

    def _write_scrubbed(self, sha: str, content: str, *, publish: bool = False) -> None:
        assert self.scrubber is not None
        text, vault_state = self.scrubber(content)
        path = self._scrubbed_path(sha, vault_state)
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        atomic_write(path, zstandard.ZstdCompressor(level=10).compress(
            text.encode("utf-8", "surrogateescape")))
        if publish:
            self._publish(vault_state)

    def scrubbed(self, sha256: str) -> str | None:
        """The redacted, vault-scrubbed text of a snapshot, or None until the daemon has
        written it for the current vault state."""
        vault_state = self.vault_state()
        if vault_state is None:
            return None
        try:
            data = self._scrubbed_path(sha256, vault_state).read_bytes()
        except FileNotFoundError:
            return None
        return zstandard.ZstdDecompressor().decompress(data).decode("utf-8", "surrogateescape")

    def scrub_all(self, vault_state: str) -> int:
        """Serve copies made with ``vault_state`` only, and write each one that is missing
        (all of them after the vault changed). An unreadable index line or blob is logged and
        skipped: that snapshot stays unavailable to the web, the rest are scrubbed. Returns
        how many copies were written."""
        if self.scrubber is None:
            raise ValueError("this store has no scrubber")
        self._publish(vault_state)
        written = skipped = 0
        for index in sorted((self.root / "index").glob("*.jsonl")):
            try:
                lines = index.read_text("utf-8").splitlines()
            except (OSError, UnicodeDecodeError) as exc:
                log.warning("snapshot index %s unreadable: %s", index.name, type(exc).__name__)
                skipped += 1
                continue
            for number, line in enumerate(lines, 1):
                if not line.strip():
                    continue
                try:
                    sha = json.loads(line)["sha"]
                    if self._scrubbed_path(sha, vault_state).exists():
                        continue
                    self._write_scrubbed(sha, self.content(sha))
                    written += 1
                except (KeyError, TypeError, ValueError, OSError, zstandard.ZstdError) as exc:
                    if skipped < 20:
                        log.warning("snapshot %s line %d not scrubbed for the web: %s",
                                    index.name, number, type(exc).__name__)
                    skipped += 1
        if skipped:
            log.warning("%d snapshot(s) left without a scrubbed copy for the web", skipped)
        self._remove_stale({vault_state, self.vault_state() or vault_state})
        return written

    def _remove_stale(self, states: set[str]) -> None:
        """Delete copies made with any other vault state: they are never served again. The
        published state is kept too: a capture may have published a newer one meanwhile."""
        keep = tuple(f".{_tag(state)}.zst" for state in states)
        root = self.root / "scrubbed"
        for path in root.glob("*/*.zst"):
            if not path.name.endswith(keep):
                path.unlink(missing_ok=True)
        (root / ".vault").unlink(missing_ok=True)  # marker of the previous layout

    def get_state(self, device: str) -> dict[str, Any]:
        p = self.root / "state" / f"{device}.json"
        if not p.exists():
            return {}
        state: dict[str, Any] = json.loads(p.read_text("utf-8"))
        return state

    def set_state(self, device: str, state: dict[str, Any]) -> None:
        atomic_write(self.root / "state" / f"{device}.json",
                     json.dumps(state, indent=2, sort_keys=True).encode())
