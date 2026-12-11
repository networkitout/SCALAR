"""Store the vault master key as a plain file (Docker deployment, no systemd-creds).

Containers have neither systemd-creds nor a host key to seal with. When
``SCALAR_VAULT_KEY_FILE`` is set, the key is kept base64-encoded in that file (mode 0600)
on a volume that only the monitoring daemon mounts. See docs/threat-model.md, "Docker
deployment", for what this gives up compared with a sealed credential.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path

from scalar.secrets.systemd_creds import SystemdCredsError, _decode_key, _encode_key
from scalar.secrets.vault import VaultError, atomic_write

KEY_FILE_ENV = "SCALAR_VAULT_KEY_FILE"


class KeyFileError(VaultError):
    pass


def key_file_path() -> Path | None:
    value = os.environ.get(KEY_FILE_ENV)
    return Path(value) if value else None


def write_key_file(key: bytes, path: Path, *, replace: bool = False) -> None:
    if path.exists() and not replace:
        raise KeyFileError(f"vault key file {path} already exists")
    atomic_write(path, _encode_key(key), mode=0o600)


def read_key_file(path: Path) -> bytes:
    try:
        st = path.stat()
        if st.st_mode & 0o077 or not stat.S_ISREG(st.st_mode):
            raise KeyFileError(
                f"vault key file {path} must be a regular file readable only by its owner "
                f"(mode 0600); found {stat.filemode(st.st_mode)}")
        data = path.read_bytes()
    except FileNotFoundError as exc:
        raise KeyFileError(f"vault key file {path} not found; run `scalar bootstrap` "
                           "or `scalar vault restore`") from exc
    try:
        return _decode_key(data)
    except SystemdCredsError as exc:
        raise KeyFileError(f"vault key file {path}: {exc}".replace("credential ", "")) from exc
