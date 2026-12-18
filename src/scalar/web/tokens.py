"""Bearer tokens for the read-only programmatic API (``/api/v1``).

Two kinds exist:

* **platform** tokens belong to the SCALAR installation, not to a person. Only administrators
  create them (dashboard or CLI) and they keep working when the people who made them leave.
  Use them for SIEM, SOAR and monitoring integrations.
* **personal** tokens belong to one dashboard account. They stop working the moment that
  account is disabled or deleted or its password changes, and never grant more than the
  account's current role.

Tokens are written by the daemon or the CLI (the web service cannot write its state
directory), shown once, and stored only as SHA-256 digests: they are 256-bit random values, so
a slow password hash adds nothing. Every token expires, and none carries the administrator
role.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

from scalar.secrets.vault import atomic_write
from scalar.web.auth import USERNAME, User, account_lock, load_accounts

TokenRole = Literal["viewer", "operator"]
TokenKind = Literal["platform", "personal"]
NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,39}")
TOKEN = re.compile(r"scalar_([a-z0-9]{12})_([A-Za-z0-9_-]{43})")
ACTOR_PREFIX = "api."
MAX_DAYS = 365
MAX_TOKENS = 256
MAX_PERSONAL = 10
THROTTLE_AFTER = 20  # failed attempts from one address within five minutes
# The only daemon actions an operator token may request (all read stored logs). The daemon
# enforces this itself; the web service is not trusted to.
TOKEN_ACTIONS = frozenset(
    {"archive.search", "archive.verify", "logs.list", "logs.read", "hunts.list", "hunts.get"}
)


class TokenError(ValueError):
    pass


class TokenThrottled(TokenError):
    pass


@dataclass(frozen=True)
class ApiToken:
    name: str
    digest: str
    role: TokenRole
    created_at: str
    expires_at: str
    created_by: str = ""
    kind: TokenKind = "platform"
    owner: str = ""
    # Fingerprint of the owner's password hash at creation: a password reset ends the token.
    owner_key: str = ""

    @property
    def actor(self) -> str:
        """The identity the daemon's audit log records for this token's requests."""
        return ACTOR_PREFIX + self.name

    def expired(self, now: datetime | None = None) -> bool:
        return datetime.fromisoformat(self.expires_at) <= (now or datetime.now(UTC))

    def effective(self, accounts: Mapping[str, User]) -> ApiToken | None:
        """This token as it may be used now, or None. A personal token needs its owner to
        exist and be enabled, and is capped at the owner's current role."""
        if self.expired():
            return None
        if self.kind == "platform":
            return self
        owner = accounts.get(self.owner)
        if (owner is None or not owner.enabled or not self.owner_key
                or not hmac.compare_digest(self.owner_key, owner_fingerprint(owner))):
            return None
        return replace(self, role="viewer") if owner.role == "viewer" else self

    def summary(self, identity: str, now: datetime | None = None) -> dict[str, Any]:
        """Everything about the token except its digest."""
        return {"id": identity, "name": self.name, "kind": self.kind, "owner": self.owner or None,
                "role": self.role, "created_at": self.created_at, "created_by": self.created_by,
                "expires_at": self.expires_at, "expired": self.expired(now)}


def owner_fingerprint(user: User) -> str:
    """Changes whenever the account's password does (not with its role or status)."""
    return hashlib.sha256(user.password_hash.encode()).hexdigest()[:16]


def _digest(secret: str) -> str:
    return hashlib.sha256(secret.encode()).hexdigest()


def load_tokens(path: Path) -> dict[str, ApiToken]:
    if not path.exists():
        return {}
    if path.stat().st_size > 1048576:
        raise TokenError("API token file exceeds its size limit")
    try:
        document = json.loads(path.read_bytes())
    except ValueError:
        raise TokenError("invalid API token file") from None
    if (not isinstance(document, dict) or document.get("version") != 1
            or not isinstance(document.get("tokens"), dict)):
        raise TokenError("invalid API token file")
    tokens = {}
    for identity, value in document["tokens"].items():
        if (
            not isinstance(identity, str) or not re.fullmatch(r"[a-z0-9]{12}", identity)
            or not isinstance(value, dict)
            or not isinstance(value.get("name"), str) or not NAME.fullmatch(value["name"])
            or not isinstance(value.get("digest"), str)
            or not re.fullmatch(r"[a-f0-9]{64}", value["digest"])
            or value.get("role") not in ("viewer", "operator")
            or value.get("kind", "platform") not in ("platform", "personal")
        ):
            raise TokenError("invalid API token entry")
        kind = value.get("kind", "platform")
        owner = value.get("owner", "")
        owner_key = value.get("owner_key", "")
        if not isinstance(owner, str) or not isinstance(owner_key, str) or (
            (kind == "personal") != bool(owner) or (owner and not USERNAME.fullmatch(owner))
            or not re.fullmatch(r"(?:[a-f0-9]{16})?", owner_key)
        ):
            raise TokenError("invalid API token entry")
        try:
            created = datetime.fromisoformat(value["created_at"])
            expires = datetime.fromisoformat(value["expires_at"])
        except (KeyError, TypeError, ValueError):
            raise TokenError("invalid API token entry") from None
        if created.tzinfo is None or expires.tzinfo is None:
            raise TokenError("invalid API token entry")
        tokens[identity] = ApiToken(
            value["name"], value["digest"], value["role"], value["created_at"],
            value["expires_at"], str(value.get("created_by", "")), kind, owner, owner_key,
        )
    return tokens


def list_tokens(path: Path, *, owner: str | None = None) -> list[dict[str, Any]]:
    """Token summaries, newest first; with ``owner``, only that account's personal tokens."""
    now = datetime.now(UTC)
    items = [token.summary(identity, now) for identity, token in load_tokens(path).items()
             if owner is None or (token.kind == "personal" and token.owner == owner)]
    return sorted(items, key=lambda item: item["created_at"], reverse=True)


def token_for_actor(path: Path, actor: str, identity: str | None,
                    users: Path) -> ApiToken | None:
    """The usable token with ID ``identity`` (verified by the web service), if it still
    exists, is not expired, and is the token ``actor`` names. A revoked token, or one
    replaced under the same name, gives None: never another token's permissions."""
    if not actor.startswith(ACTOR_PREFIX) or not identity:
        return None
    try:
        token = load_tokens(path).get(identity)
        if token is None or token.actor != actor:
            return None
        return token.effective(load_accounts(users) if token.kind == "personal" else {})
    except (OSError, ValueError):
        return None  # an unreadable file denies token actors, nothing else


def _save(path: Path, tokens: dict[str, ApiToken]) -> None:
    atomic_write(
        path,
        json.dumps(
            {"version": 1, "tokens": {key: asdict(token) for key, token in tokens.items()}},
            indent=2,
        ).encode(),
    )


def create_token(path: Path, name: str, role: TokenRole, days: int, *,
                 kind: TokenKind = "platform", owner: User | None = None, owner_name: str = "",
                 created_by: str = "", now: datetime | None = None) -> tuple[str, ApiToken]:
    """Add a token and return the bearer value, which is not stored and cannot be shown again.
    A personal token needs its owner's account (``owner``, ``owner_name``); callers check that
    the owner may hold ``role``."""
    if not NAME.fullmatch(name):
        raise TokenError("token name must be 1-40 lower-case letters, digits or hyphens")
    if role not in ("viewer", "operator"):
        raise TokenError("token role must be viewer or operator")
    if kind not in ("platform", "personal"):
        raise TokenError("token kind must be platform or personal")
    if (kind == "personal") != (owner is not None) or (kind == "personal") != bool(owner_name) or (
            owner_name and not USERNAME.fullmatch(owner_name)):
        raise TokenError("a personal token needs its owner's account; a platform token has none")
    if not 1 <= days <= MAX_DAYS:
        raise TokenError(f"token lifetime must be between 1 and {MAX_DAYS} days")
    now = now or datetime.now(UTC)
    identity = "".join(secrets.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(12))
    secret = secrets.token_urlsafe(32)
    token = ApiToken(name, _digest(secret), role, now.isoformat(),
                     (now + timedelta(days=days)).isoformat(), created_by, kind, owner_name,
                     owner_fingerprint(owner) if owner is not None else "")
    with account_lock(path):
        tokens = load_tokens(path)
        if any(existing.name == name for existing in tokens.values()):
            raise TokenError(f"a token named {name!r} already exists; choose another name")
        if len(tokens) >= MAX_TOKENS:
            raise TokenError(f"at most {MAX_TOKENS} API tokens may exist; revoke unused ones")
        if kind == "personal" and sum(existing.owner == owner_name
                                      for existing in tokens.values()) >= MAX_PERSONAL:
            raise TokenError(f"an account may hold at most {MAX_PERSONAL} personal tokens")
        tokens[identity] = token
        _save(path, tokens)
    return f"scalar_{identity}_{secret}", token


def revoke_token(path: Path, name: str, *, owner: str | None = None) -> bool:
    """Remove the token called ``name``; with ``owner``, only that account's personal token."""
    with account_lock(path):
        tokens = load_tokens(path)
        remaining = {key: token for key, token in tokens.items()
                     if token.name != name
                     or (owner is not None and (token.kind != "personal" or token.owner != owner))}
        if len(remaining) == len(tokens):
            return False
        _save(path, remaining)
    return True


def revoke_owned(path: Path, owner: str) -> int:
    """Remove every personal token of ``owner`` (when the account is deleted)."""
    if not path.exists():
        return 0
    with account_lock(path):
        tokens = load_tokens(path)
        remaining = {key: token for key, token in tokens.items()
                     if not (token.kind == "personal" and token.owner == owner)}
        if len(remaining) != len(tokens):
            _save(path, remaining)
    return len(tokens) - len(remaining)


class TokenStore:
    """Resolves bearer values against the token file, reparsed only when it changes."""

    def __init__(self, path: Path,
                 accounts: Callable[[], Mapping[str, User]] | None = None) -> None:
        self.path = path
        self.accounts = accounts or (lambda: {})
        self._lock = threading.Lock()
        self._cache: tuple[tuple[int, int, int], dict[str, ApiToken]] | None = None
        self._failures: OrderedDict[str, list[float]] = OrderedDict()

    def _tokens(self) -> dict[str, ApiToken]:
        try:
            info = self.path.stat()
        except FileNotFoundError:
            return {}
        stamp = (info.st_mtime_ns, info.st_ino, info.st_size)
        cached = self._cache
        if cached is not None and cached[0] == stamp:
            return cached[1]
        tokens = load_tokens(self.path)
        self._cache = (stamp, tokens)
        return tokens

    def authenticate(self, value: str, remote: str) -> tuple[str, ApiToken]:
        """Resolve a bearer value to its token as usable now (a personal token capped at its
        owner's role). A valid token always succeeds: the clients of a reverse proxy share
        one address, so failures elsewhere must not lock it out."""
        match = TOKEN.fullmatch(value)
        token = self._tokens().get(match.group(1)) if match else None
        expected = token.digest if token else "0" * 64
        presented = _digest(match.group(2)) if match else "1" * 64
        if match is not None and token is not None and hmac.compare_digest(expected, presented):
            usable = token.effective(self.accounts() if token.kind == "personal" else {})
            if usable is not None:
                return match.group(1), usable
        now = time.monotonic()
        with self._lock:
            failures = [stamp for stamp in self._failures.get(remote, []) if now - stamp < 300]
            # Only the most recent THROTTLE_AFTER failures decide the throttle: keep no more.
            self._failures[remote] = [*failures, now][-THROTTLE_AFTER:]
            self._failures.move_to_end(remote)
            while len(self._failures) > 4096:
                self._failures.popitem(last=False)
        if len(failures) >= THROTTLE_AFTER:
            raise TokenThrottled("too many invalid API tokens; try again in five minutes")
        raise TokenError("invalid or expired API token")
