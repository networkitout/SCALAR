"""Read ns.conf files that existing backup tooling drops into a folder (config_source: dropfolder).

SCALAR never writes, moves or deletes anything here. Every file is untrusted input:

* the folder itself must be a real directory (not a symlink) and not world-writable;
* a file must be a regular file opened with O_NOFOLLOW relative to the folder, with one link,
  no set-id/sticky bits, not world-writable, and group-writable only by SCALAR's own group;
* it is read only after it has not changed for ``settle_seconds`` (no half-written copies),
  at most ``max_bytes``, and must still be the same file, unchanged, after the read;
* the content must be text that looks like ns.conf (a ``#NS<release> Build`` header or CLI
  commands); archives such as Console/ADM ``.tgz`` backups are refused, never unpacked.

Names. Hidden files and temporary names (``.*``, ``*.tmp``, ``*.part``, ``*.partial``, ``*~``,
``*.swp``) are ignored. Accepted names end in ``.conf``, ``.cfg`` or ``.txt``, optionally
followed by one more suffix (``ns.conf.0``, ``ns.conf.20261218T0200``). A name containing
``running`` (any case) is a running config (for example the output of
``show ns runningConfig``); every other accepted name is a saved config (``/nsconfig/ns.conf``).
"""

from __future__ import annotations

import asyncio
import errno
import logging
import os
import re
import stat
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

from scalar.collect.config_poller import ConfigPoller
from scalar.detect.findings import Finding
from scalar.parse.nsconf import VERBS, NsConfParseError, parse_command

log = logging.getLogger(__name__)

_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@+-]{0,200}\.(?:conf|cfg|txt)"
                      r"(?:\.[A-Za-z0-9_-]{1,40})?$", re.IGNORECASE)
_IGNORED_SUFFIXES = (".tmp", ".part", ".partial", "~", ".swp", ".swx")
_HEADER_LINES = 20
REJECTED_LIMIT = 20


class DropFolderError(Exception):
    """The folder as a whole cannot be used (missing, a symlink, unsafe permissions)."""


@dataclass(frozen=True, slots=True)
class DropFile:
    name: str
    kind: str  # "running" | "saved"
    size: int
    mtime_ns: int
    inode: int
    device: int

    @property
    def key(self) -> str:
        """Identity of this version of the file. A rewrite is new; a rename (rotation such as
        ns.conf -> ns.conf.1) keeps inode, size and mtime, so it is not ingested again."""
        return f"{self.kind}|{self.device}:{self.inode}|{self.size}|{self.mtime_ns}"

    @property
    def modified(self) -> datetime:
        return datetime.fromtimestamp(self.mtime_ns / 1e9, UTC)


@dataclass(frozen=True, slots=True)
class Rejected:
    name: str
    reason: str


@dataclass
class Scan:
    ready: list[DropFile] = field(default_factory=list)  # settled, oldest first
    waiting: list[str] = field(default_factory=list)  # still being written (not settled)
    rejected: list[Rejected] = field(default_factory=list)


def kind_of(name: str) -> str:
    return "running" if "running" in name.lower() else "saved"


def accepted_name(name: str) -> bool:
    lowered = name.lower()
    return (not name.startswith(".") and not lowered.endswith(_IGNORED_SUFFIXES)
            and bool(_NAME_RE.match(name)))


def _unsafe_mode(st: os.stat_result) -> str | None:
    if st.st_mode & (stat.S_ISUID | stat.S_ISGID | stat.S_ISVTX):
        return "set-id or sticky bit set"
    if st.st_mode & stat.S_IWOTH:
        return "world-writable"
    if st.st_mode & stat.S_IWGRP and st.st_gid != os.getegid():
        return "writable by a group other than SCALAR's"
    if st.st_nlink != 1:
        return "hard-linked"
    return None


def looks_like_nsconf(text: str) -> bool:
    lines = [line.strip() for line in text.splitlines()[:_HEADER_LINES * 10]]
    lines = [line for line in lines if line]
    if not lines:
        return False
    if any(line.startswith("#NS") for line in lines[:_HEADER_LINES]):
        return True
    return any(line.split(None, 1)[0].lower() in VERBS for line in lines
               if not line.startswith("#"))


def normalize(text: str) -> str:
    """CRLF to LF, and drop the CLI's trailing ``Done`` (saved `show ns runningConfig`)."""
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    while lines and not lines[-1].strip():
        lines.pop()
    if lines and lines[-1].strip() == "Done":
        lines.pop()
    return "\n".join(lines) + "\n" if lines else ""


class DropFolder:
    def __init__(self, path: Path, *, max_bytes: int, settle_seconds: int) -> None:
        self.path = path
        self.max_bytes = max_bytes
        self.settle_seconds = settle_seconds

    def _open_dir(self) -> int:
        try:
            fd = os.open(self.path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except FileNotFoundError:
            raise DropFolderError(f"drop folder {self.path} does not exist") from None
        except NotADirectoryError:
            if self.path.is_symlink():
                raise DropFolderError(f"drop folder {self.path} is a symlink; "
                                      "configure the real path") from None
            raise DropFolderError(f"drop folder {self.path} is not a directory") from None
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise DropFolderError(f"drop folder {self.path} is a symlink; "
                                      "configure the real path") from None
            raise DropFolderError(f"drop folder {self.path} cannot be opened: "
                                  f"{exc.strerror}") from None
        st = os.fstat(fd)
        if st.st_mode & stat.S_IWOTH:
            os.close(fd)
            raise DropFolderError(f"drop folder {self.path} is world-writable; "
                                  "restrict it to the backup account and group scalar")
        return fd

    def scan(self, now: float | None = None) -> Scan:
        now = time.time() if now is None else now
        result = Scan()
        fd = self._open_dir()
        try:
            with os.scandir(fd) as entries:
                names = sorted(entry.name for entry in entries)
            for name in names:
                if not accepted_name(name):
                    continue
                try:
                    st = os.stat(name, dir_fd=fd, follow_symlinks=False)
                except FileNotFoundError:
                    continue
                if stat.S_ISLNK(st.st_mode):
                    result.rejected.append(Rejected(name, "symlink"))
                    continue
                if not stat.S_ISREG(st.st_mode):
                    result.rejected.append(Rejected(name, "not a regular file"))
                    continue
                if reason := _unsafe_mode(st):
                    result.rejected.append(Rejected(name, reason))
                    continue
                if st.st_size > self.max_bytes:
                    result.rejected.append(Rejected(name, f"larger than {self.max_bytes} bytes"))
                    continue
                if st.st_size == 0 or now - st.st_mtime < self.settle_seconds:
                    result.waiting.append(name)
                    continue
                result.ready.append(DropFile(name, kind_of(name), st.st_size, st.st_mtime_ns,
                                             st.st_ino, st.st_dev))
        finally:
            os.close(fd)
        result.ready.sort(key=lambda item: (item.mtime_ns, item.name))
        return result

    def read(self, item: DropFile) -> str:
        """The file's text, or ValueError when it is unsafe, changed, or not an ns.conf.
        A file that changed since scan() raises FileChangedError (try again later)."""
        fd = self._open_dir()
        try:
            try:
                handle = os.open(item.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                                 | os.O_NOCTTY | os.O_CLOEXEC, dir_fd=fd)
            except FileNotFoundError:
                raise FileChangedError(f"{item.name} disappeared") from None
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise ValueError("symlink") from None
                raise
        finally:
            os.close(fd)
        try:
            before = os.fstat(handle)
            if not stat.S_ISREG(before.st_mode):
                raise ValueError("not a regular file")
            if reason := _unsafe_mode(before):
                raise ValueError(reason)
            if (before.st_ino, before.st_dev, before.st_size, before.st_mtime_ns) != (
                    item.inode, item.device, item.size, item.mtime_ns):
                raise FileChangedError(f"{item.name} changed since it was listed")
            chunks, total = [], 0
            while total <= self.max_bytes:
                chunk = os.read(handle, min(1 << 20, self.max_bytes + 1 - total))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
            if total > self.max_bytes:
                raise ValueError(f"larger than {self.max_bytes} bytes")
            after = os.fstat(handle)
            if (after.st_size, after.st_mtime_ns) != (before.st_size, before.st_mtime_ns):
                raise FileChangedError(f"{item.name} changed while it was read")
        finally:
            os.close(handle)
        data = b"".join(chunks)
        if b"\0" in data:
            raise ValueError("binary content (an archive or a Console/ADM backup?); "
                             "drop the ns.conf text instead")
        text = normalize(data.decode("utf-8", "surrogateescape"))
        if not looks_like_nsconf(text):
            raise ValueError("does not look like an ns.conf (no '#NS' header or CLI commands)")
        for number, line in enumerate(text.splitlines(), 1):
            try:
                parse_command(line)
            except NsConfParseError:
                # A truncated copy often ends inside a quoted string. The line itself is not
                # echoed: it may hold a secret.
                raise ValueError(f"malformed ns.conf: line {number} cannot be parsed "
                                 "(truncated copy?)") from None
        return text


class FileChangedError(Exception):
    """The file changed between listing and reading; it is picked up on a later pass."""


# ---- collector ----------------------------------------------------------------------------

Emit = Callable[[Finding], Awaitable[None]]


@dataclass
class DropFolderCollector:
    """Feed new drop-folder files through the config poller, oldest first, and report when
    no new file has arrived within ``stale_after``.

    The first pass on a folder with history ingests only the newest running and saved file as
    the baseline (older files are marked seen), so years of backups do not become findings.
    A file that was ingested is never read again; a rewrite under the same name is new.
    """

    device: str
    folder: DropFolder
    poller: ConfigPoller
    stale_after: timedelta
    batch: int = 20
    started_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    rejected: dict[str, Rejected] = field(default_factory=dict)  # file key -> why
    _unreadable: dict[str, Rejected] = field(default_factory=dict)  # I/O errors, retried
    status: dict[str, Any] = field(default_factory=dict)

    async def collect(self, emit: Emit, now: datetime | None = None) -> int:
        """One pass: re-emit unacknowledged findings, then ingest up to ``batch`` new files.
        Returns how many files were ingested. Raises DropFolderError for an unusable folder;
        a failing ``emit`` leaves the findings pending for the next pass."""
        now = now or datetime.now(UTC)
        await self._deliver(await self.poller.resume(), emit)
        scan = await asyncio.to_thread(self.folder.scan, now.timestamp())
        # Remember only files still in the folder, so the list is bounded by the folder.
        await asyncio.to_thread(self.poller.prune_ingested, {item.key for item in scan.ready})
        seen = await asyncio.to_thread(self.poller.ingested)
        new = [item for item in scan.ready if item.key not in seen
               and item.key not in self.rejected]
        count = 0
        folder = str(self.folder.path)
        seen_kinds = await asyncio.to_thread(self.poller.baselined_kinds, folder)
        if first := [item for item in new if item.kind not in seen_kinds]:
            # First sight of this kind of file in this folder (a new folder, a switch from
            # another source, running dumps added later): only the newest readable file is
            # ingested and older ones are marked seen, so history is not replayed as findings.
            # Which kinds have a baseline is kept apart from the pruned file keys, so a job
            # that replaces every file still has each new file evaluated.
            newest_first: dict[str, list[DropFile]] = {}
            for item in reversed(first):
                newest_first.setdefault(item.kind, []).append(item)
            for items in newest_first.values():
                for index, item in enumerate(items):
                    text = await self._read(item)
                    if text is False:
                        break  # changed while listed: try again on the next pass
                    if text is None:
                        continue
                    if older := [other.key for other in items[index + 1:]]:
                        log.info("%s: drop folder baseline from %s; %d older file(s) marked "
                                 "seen", self.device, item.name, len(older))
                        await asyncio.to_thread(self.poller.mark_ingested, older)
                    await self._ingest(item, text, emit, now)
                    await asyncio.to_thread(self.poller.mark_baselined, item.kind, folder)
                    count += 1
                    break
            new = [item for item in new if item.kind in seen_kinds]
        for item in new[:self.batch]:
            text = await self._read(item)
            if isinstance(text, str):
                await self._ingest(item, text, emit, now)
                count += 1
        for cache in (self.rejected, self._unreadable):
            while len(cache) > REJECTED_LIMIT:
                cache.pop(next(iter(cache)))
        state = await asyncio.to_thread(self.poller.store.get_state, self.device)
        last = state.get("last_ingest")
        last_at = datetime.fromisoformat(last) if last else None
        seen = await asyncio.to_thread(self.poller.ingested) if count else seen
        newest_file = max((item for item in scan.ready if item.key in seen),
                          key=lambda item: item.mtime_ns, default=None)
        self.status = {
            "path": str(self.folder.path),
            "last_ingest": last,
            "last_file": newest_file.name if newest_file else None,
            "last_file_modified": newest_file.modified.isoformat() if newest_file else None,
            "stale": self.is_stale(now, last_at),
            "stale_after_hours": self.stale_after.total_seconds() / 3600,
            "waiting": scan.waiting,
            "backlog": max(0, len(new) - self.batch),
            "rejected": [{"name": item.name, "reason": item.reason}
                         for item in [*scan.rejected, *self.rejected.values(),
                                      *self._unreadable.values()]][-REJECTED_LIMIT:],
        }
        return count

    async def _read(self, item: DropFile) -> str | Literal[False] | None:
        """The text; None when refused (remembered, reported once); False when the file
        changed since it was listed."""
        try:
            text = await asyncio.to_thread(self.folder.read, item)
        except FileChangedError:
            return False
        except OSError as exc:
            # Possibly temporary (permissions being fixed): retried on every pass, logged once.
            reason = exc.strerror or type(exc).__name__
            if item.key not in self._unreadable:
                log.warning("%s: cannot read drop-folder file %s: %s", self.device, item.name,
                            reason)
            self._unreadable[item.key] = Rejected(item.name, f"cannot be read: {reason}")
            return None
        except ValueError as exc:
            log.warning("%s: refusing drop-folder file %s: %s", self.device, item.name, exc)
            self.rejected[item.key] = Rejected(item.name, str(exc))
            return None
        self._unreadable.pop(item.key, None)
        return text

    async def _ingest(self, item: DropFile, text: str, emit: Emit, now: datetime) -> None:
        meta = {"file": item.key, "file_name": item.name,
                "file_modified": item.modified.isoformat(), "source": "dropfolder"}
        await self._deliver(await self.poller.ingest(item.kind, text, meta, now), emit)

    def is_stale(self, now: datetime, last_ingest: datetime | None) -> bool:
        return now - (last_ingest or self.started_at) > self.stale_after

    async def _deliver(self, findings: list[Finding], emit: Emit) -> None:
        for finding in findings:
            await emit(finding)
        await asyncio.to_thread(self.poller.acknowledge)
