"""Keep the traffic-trace index in step with the configuration snapshot history.

Every running-config snapshot of a device is read once, oldest first. Objects whose redacted
content is unchanged keep their row; changed or removed ones get ``valid_to`` set to the new
snapshot's time and changed or new ones get a fresh row from that time. Progress is stored as a
position in the device's history (a configuration can return to an earlier hash), one
transaction per snapshot, so an interrupted backfill resumes where it stopped.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import and_, insert, or_, select, update
from sqlalchemy.engine import Connection

from scalar.store.database import Database, trace_objects, trace_progress
from scalar.store.snapshots import Snapshot, SnapshotStore
from scalar.trace.model import TraceObject, extract_objects

KIND = "running"


@dataclass(frozen=True, slots=True)
class IndexProgress:
    position: int
    last_sha256: str
    last_at: datetime
    indexed_at: datetime
    skipped_lines: int


def _utc(value: datetime) -> datetime:
    """SQLite returns naive UTC datetimes; snapshot times may carry any offset."""
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


class ConfigIndexer:
    def __init__(self, store: SnapshotStore, database: Database) -> None:
        self.store = store
        self.database = database

    def sync(self, device: str) -> int:
        """Index the device's snapshots not yet indexed; returns how many were indexed."""
        history = self.store.history(device, KIND)
        position = self._position(device)
        for number, snapshot in enumerate(history[position:], start=position + 1):
            self._index(device, snapshot, number)
        return max(0, len(history) - position)

    def _position(self, device: str) -> int:
        with self.database.engine.connect() as connection:
            value = connection.scalar(select(trace_progress.c.position)
                                      .where(trace_progress.c.device == device))
        return int(value or 0)

    def _index(self, device: str, snapshot: Snapshot, position: int) -> None:
        extraction = extract_objects(self.store.content(snapshot.sha256))
        at = _utc(snapshot.at)
        wanted = {(o.kind, o.name): o for o in extraction.objects}
        with self.database.engine.begin() as connection:
            current = {(row.kind, row.name): (row.id, row.digest) for row in connection.execute(
                select(trace_objects.c.id, trace_objects.c.kind, trace_objects.c.name,
                       trace_objects.c.digest)
                .where(trace_objects.c.device == device, trace_objects.c.valid_to.is_(None)))}
            closed = [row_id for key, (row_id, digest) in current.items()
                      if key not in wanted or wanted[key].digest != digest]
            if closed:
                connection.execute(update(trace_objects).where(trace_objects.c.id.in_(closed))
                                   .values(valid_to=at))
            added = [{"device": device, "kind": o.kind, "name": o.name, "digest": o.digest,
                      "ip": o.ip, "port": o.port, "host": o.host, "document": o.document,
                      "valid_from": at, "valid_to": None}
                     for key, o in wanted.items()
                     if key not in current or current[key][1] != o.digest]
            if added:
                connection.execute(insert(trace_objects), added)
            self._progress(connection, device, IndexProgress(
                position, snapshot.sha256, at, datetime.now(UTC), extraction.skipped))

    @staticmethod
    def _progress(connection: Connection, device: str, progress: IndexProgress) -> None:
        values = {"position": progress.position, "last_sha256": progress.last_sha256,
                  "last_at": progress.last_at, "indexed_at": progress.indexed_at,
                  "skipped_lines": progress.skipped_lines}
        changed = connection.execute(update(trace_progress)
                                     .where(trace_progress.c.device == device).values(values))
        if not changed.rowcount:
            connection.execute(insert(trace_progress).values(device=device, **values))


def load_objects(database: Database, devices: Sequence[str],
                 as_of: datetime | None = None) -> dict[str, list[TraceObject]]:
    """The objects of each device as they stood at ``as_of`` (default and future: now)."""
    result: dict[str, list[TraceObject]] = {device: [] for device in devices}
    if not devices:
        return result
    query = select(trace_objects).where(trace_objects.c.device.in_(list(devices)))
    if as_of is None or _utc(as_of) >= datetime.now(UTC):
        query = query.where(trace_objects.c.valid_to.is_(None))
    else:
        moment = _utc(as_of)
        query = query.where(trace_objects.c.valid_from <= moment,
                            or_(trace_objects.c.valid_to.is_(None),
                                and_(trace_objects.c.valid_to > moment)))
    with database.engine.connect() as connection:
        for row in connection.execute(query.order_by(trace_objects.c.device,
                                                     trace_objects.c.kind,
                                                     trace_objects.c.name)):
            result[row.device].append(TraceObject(row.kind, row.name, row.document, row.ip,
                                                  row.port, row.host))
    return result


def index_progress(database: Database) -> dict[str, IndexProgress]:
    with database.engine.connect() as connection:
        rows = connection.execute(select(trace_progress)).all()
    return {row.device: IndexProgress(row.position, row.last_sha256, _utc(row.last_at),
                                      _utc(row.indexed_at), row.skipped_lines) for row in rows}
