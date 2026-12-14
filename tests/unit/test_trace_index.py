from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import create_engine, func, select

import scalar.trace.index as index_module
from scalar.store.database import Database, trace_objects
from scalar.store.snapshots import FileSnapshotStore
from scalar.trace.index import ConfigIndexer, index_progress, load_objects
from tests.unit.trace_fixtures import ESTATE_LON

T1 = datetime(2026, 12, 1, 9, 0, tzinfo=UTC)
T2 = T1 + timedelta(days=1)
T3 = T2 + timedelta(days=1)
ONE = ESTATE_LON.replace("bind serviceGroup sg_app web02 8080 -state DISABLED\n", "")
TWO = ESTATE_LON
THREE = ESTATE_LON.replace("web01 8080", "web01 9090")


@pytest.fixture
def env(tmp_path: Path) -> tuple[FileSnapshotStore, Database, ConfigIndexer]:
    store = FileSnapshotStore(tmp_path / "configs")
    database = Database(create_engine(f"sqlite:///{tmp_path / 'trace.db'}"))
    database.initialize()
    return store, database, ConfigIndexer(store, database)


def members(database: Database, at: datetime | None) -> set[str]:
    objects = load_objects(database, ["adc"], at)["adc"]
    group = next(o for o in objects if (o.kind, o.name) == ("service_group", "sg_app"))
    return {f"{m['server']}:{m['port']}" for m in group.document["members"]}


def current_rows(database: Database) -> int:
    with database.engine.connect() as connection:
        return connection.scalar(select(func.count()).select_from(trace_objects).where(
            trace_objects.c.valid_to.is_(None))) or 0


def all_rows(database: Database) -> int:
    with database.engine.connect() as connection:
        return connection.scalar(select(func.count()).select_from(trace_objects)) or 0


def test_backfill_indexes_every_snapshot_and_keeps_history(env: Any) -> None:
    store, database, indexer = env
    for text, at in ((ONE, T1), (TWO, T2), (THREE, T3)):
        store.put("adc", "running", text, at=at)
    assert indexer.sync("adc") == 3
    assert indexer.sync("adc") == 0
    assert members(database, T1) == {"web01:8080"}
    assert members(database, T2 + timedelta(hours=1)) == {"web01:8080", "web02:8080"}
    assert members(database, T3) == {"web01:9090", "web02:8080"}
    assert members(database, None) == members(database, T3)


def test_unchanged_objects_are_not_rewritten(env: Any) -> None:
    store, database, indexer = env
    store.put("adc", "running", TWO, at=T1)
    indexer.sync("adc")
    first = all_rows(database)
    store.put("adc", "running", THREE, at=T2)
    indexer.sync("adc")
    assert all_rows(database) == first + 1  # only sg_app changed
    assert current_rows(database) == first


def test_removed_objects_are_closed(env: Any) -> None:
    store, database, indexer = env
    store.put("adc", "running", TWO, at=T1)
    store.put("adc", "running", TWO.replace("add server sf02 10.20.8.12\n", ""), at=T2)
    indexer.sync("adc")
    names = {o.name for o in load_objects(database, ["adc"])["adc"] if o.kind == "server"}
    assert "sf02" not in names
    before = {o.name for o in load_objects(database, ["adc"], T1)["adc"] if o.kind == "server"}
    assert "sf02" in before


def test_revert_to_an_earlier_hash_is_indexed(env: Any) -> None:
    store, database, indexer = env
    store.put("adc", "running", TWO, at=T1)
    store.put("adc", "running", THREE, at=T2)
    store.put("adc", "running", TWO, at=T3)
    assert indexer.sync("adc") == 3
    assert index_progress(database)["adc"].position == 3
    assert members(database, None) == {"web01:8080", "web02:8080"}
    assert members(database, T2) == {"web01:9090", "web02:8080"}


def test_resume_after_interruption(env: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    store, database, indexer = env
    for text, at in ((ONE, T1), (TWO, T2), (THREE, T3)):
        store.put("adc", "running", text, at=at)
    real = index_module.extract_objects
    calls = {"n": 0}

    def flaky(text: str) -> Any:
        calls["n"] += 1
        if calls["n"] == 2:
            raise RuntimeError("interrupted")
        return real(text)

    monkeypatch.setattr(index_module, "extract_objects", flaky)
    with pytest.raises(RuntimeError):
        indexer.sync("adc")
    assert index_progress(database)["adc"].position == 1
    assert indexer.sync("adc") == 2
    assert index_progress(database)["adc"].position == 3
    with database.engine.connect() as connection:
        duplicates = connection.execute(
            select(trace_objects.c.kind, trace_objects.c.name, func.count())
            .where(trace_objects.c.valid_to.is_(None))
            .group_by(trace_objects.c.kind, trace_objects.c.name)
            .having(func.count() > 1)).all()
    assert duplicates == []


def test_as_of_before_first_snapshot_is_empty_and_future_is_now(env: Any) -> None:
    store, database, indexer = env
    store.put("adc", "running", TWO, at=T1)
    indexer.sync("adc")
    assert load_objects(database, ["adc"], T1 - timedelta(days=1)) == {"adc": []}
    future = load_objects(database, ["adc"], datetime.now(UTC) + timedelta(days=9))
    assert future == load_objects(database, ["adc"])
    assert load_objects(database, ["other"]) == {"other": []}


def test_progress_records_skipped_lines(env: Any) -> None:
    store, database, indexer = env
    store.put("adc", "running", TWO, at=T1)
    indexer.sync("adc")
    progress = index_progress(database)["adc"]
    assert progress.skipped_lines == 1
    assert progress.last_at == T1
    assert progress.last_sha256 == store.latest("adc", "running").sha256


def test_ensure_trace_tables_is_idempotent_and_keeps_schema_version(env: Any) -> None:
    _store, database, _indexer = env
    database.ensure_trace_tables()
    database.ensure_trace_tables()
    database.check()


def test_saved_snapshots_are_ignored(env: Any) -> None:
    store, database, indexer = env
    store.put("adc", "saved", TWO, at=T1)
    assert indexer.sync("adc") == 0
    assert load_objects(database, ["adc"]) == {"adc": []}
