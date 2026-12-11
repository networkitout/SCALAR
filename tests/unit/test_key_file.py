"""Plain key-file storage for the vault master key (Docker deployment)."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from scalar import runtime
from scalar.config import Config
from scalar.secrets import key_file
from scalar.secrets.key_file import KeyFileError, read_key_file, write_key_file
from scalar.secrets.vault import generate_key


def test_round_trip(tmp_path: Path) -> None:
    key = generate_key()
    path = tmp_path / "scalar.vault-key"
    write_key_file(key, path)
    assert read_key_file(path) == key
    assert path.stat().st_mode & 0o777 == 0o600


def test_refuses_group_readable(tmp_path: Path) -> None:
    path = tmp_path / "scalar.vault-key"
    write_key_file(generate_key(), path)
    os.chmod(path, 0o640)
    with pytest.raises(KeyFileError, match=str(path)):
        read_key_file(path)


def test_refuses_wrong_length(tmp_path: Path) -> None:
    path = tmp_path / "scalar.vault-key"
    path.write_bytes(b"c2hvcnQ=\n")
    os.chmod(path, 0o600)
    with pytest.raises(KeyFileError, match="wrong length"):
        read_key_file(path)


def test_refuses_missing(tmp_path: Path) -> None:
    with pytest.raises(KeyFileError, match="not found"):
        read_key_file(tmp_path / "absent")


def test_refuses_overwrite_without_replace(tmp_path: Path) -> None:
    path = tmp_path / "scalar.vault-key"
    first = generate_key()
    write_key_file(first, path)
    with pytest.raises(KeyFileError, match="exists"):
        write_key_file(generate_key(), path)
    assert read_key_file(path) == first


def test_replace_overwrites(tmp_path: Path) -> None:
    path = tmp_path / "scalar.vault-key"
    write_key_file(generate_key(), path)
    second = generate_key()
    write_key_file(second, path, replace=True)
    assert read_key_file(path) == second


def test_key_file_path_from_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(key_file.KEY_FILE_ENV, raising=False)
    assert key_file.key_file_path() is None
    monkeypatch.setenv(key_file.KEY_FILE_ENV, str(tmp_path / "k"))
    assert key_file.key_file_path() == tmp_path / "k"


def test_loader_prefers_key_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    key = generate_key()
    path = tmp_path / "scalar.vault-key"
    write_key_file(key, path)
    monkeypatch.setenv(key_file.KEY_FILE_ENV, str(path))
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", str(tmp_path / "creds"))
    assert runtime.default_key_loader(Config())() == key


def test_loader_native_unchanged(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(key_file.KEY_FILE_ENV, raising=False)
    monkeypatch.delenv("CREDENTIALS_DIRECTORY", raising=False)
    calls: list[Path] = []
    monkeypatch.setattr(runtime, "unseal_key", lambda path: calls.append(path) or b"k" * 32)
    cfg = Config()
    assert runtime.default_key_loader(cfg)() == b"k" * 32
    assert calls == [cfg.paths.sealed_vault_key]
