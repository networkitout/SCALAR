"""Authenticator-app codes (RFC 6238) and recovery codes for dashboard accounts.

Only the daemon opens stored secrets: they are encrypted under the vault master key, which
the web process does not have.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import time
from pathlib import Path

import segno
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hashes import SHA1, SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.twofactor.totp import TOTP

from scalar.web.auth import AuthenticationError, change_accounts

ISSUER = "SCALAR"
INTERVAL = 30
RECOVERY_CODES = 10


def new_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode()


def _totp(secret: str) -> TOTP:
    # SHA-1 is what authenticator apps implement; HMAC does not depend on collision resistance.
    return TOTP(base64.b32decode(secret), 6, SHA1(), INTERVAL)  # noqa: S303  # nosec B303


def setup_image(secret: str, username: str) -> str:
    """The provisioning URI as an SVG data URI, on white so that it scans in dark mode."""
    uri = _totp(secret).get_provisioning_uri(username, ISSUER)
    return str(segno.make(uri, micro=False).svg_data_uri(scale=5, border=4, light="#fff"))


def match_step(secret: str, code: str, last_step: int, now: float | None = None) -> int | None:
    """The time step ``code`` belongs to, within one step of now, or None. A step that is not
    newer than ``last_step`` is refused, so an observed code cannot be used again."""
    current = int((time.time() if now is None else now) // INTERVAL)
    totp = _totp(secret)
    matched = None
    for step in (current - 1, current, current + 1):
        same = hmac.compare_digest(totp.generate(step * INTERVAL), code.encode())
        if same and step > last_step:
            matched = step
    return matched


def _cipher(vault_key: bytes) -> AESGCM:
    return AESGCM(HKDF(SHA256(), 32, None, b"scalar-web-totp-v1").derive(vault_key))


def seal(vault_key: bytes, username: str, secret: str) -> str:
    nonce = secrets.token_bytes(12)
    sealed = _cipher(vault_key).encrypt(nonce, secret.encode(), username.encode())
    return base64.b64encode(nonce + sealed).decode()


def unseal(vault_key: bytes, username: str, sealed: str) -> str:
    try:
        raw = base64.b64decode(sealed, validate=True)
        return _cipher(vault_key).decrypt(raw[:12], raw[12:], username.encode()).decode()
    except (InvalidTag, ValueError):
        raise AuthenticationError("the stored authenticator secret cannot be opened") from None


def reseal_accounts(path: Path, old_key: bytes, new_key: bytes) -> None:
    """Carry authenticator secrets over to a new vault key (``vault rekey``)."""
    if path.exists():
        change_accounts(path, lambda users: {
            name: user.replace(totp=seal(new_key, name, unseal(old_key, name, user.totp)))
            if user.totp else user for name, user in users.items()})


def recovery_digest(code: str) -> str:
    """Codes carry 72 random bits, so a plain digest cannot be searched."""
    clean = "".join(code.split()).replace("-", "").upper()
    return hashlib.sha256(clean.encode()).hexdigest()


def new_recovery_codes() -> list[str]:
    return ["-".join(secrets.token_hex(3).upper() for _ in range(3))
            for _ in range(RECOVERY_CODES)]
