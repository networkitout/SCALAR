"""Local web users and bounded, revocable, process-local browser sessions."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from typing import Any, Literal

from argon2 import PasswordHasher
from argon2.exceptions import VerificationError
from pydantic import TypeAdapter, ValidationError

from scalar.secrets.vault import atomic_write

USERNAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
Role = Literal["admin", "operator", "viewer"]


class AuthenticationError(ValueError):
    pass


class LoginThrottled(AuthenticationError):
    pass


class LoginExpired(AuthenticationError):
    pass


@dataclass(frozen=True)
class Passkey:
    id: str  # credential id and public key, base64url
    public_key: str
    sign_count: int
    name: str
    created: str
    rp_id: str  # the host name it was registered for; it works nowhere else


@dataclass(frozen=True)
class User:
    password_hash: str
    role: Role = "admin"
    enabled: bool = True
    totp: str | None = None  # sealed with the vault key (web/mfa.py)
    totp_step: int = 0  # last time step used, so that a code works once
    recovery_codes: tuple[str, ...] = ()  # digests
    passkeys: tuple[Passkey, ...] = ()
    stamp: str = ""  # changed to end the account's sessions

    @property
    def version(self) -> str:
        """Sessions end when this changes. Using a code or adding a passkey does not."""
        identity = [self.password_hash, self.role, self.enabled, self.stamp]
        return hashlib.sha256(json.dumps(identity).encode()).hexdigest()

    def replace(self, **changes: Any) -> User:
        return replace(self, **changes)

    def without_second_factors(self) -> User:
        return self.replace(totp=None, totp_step=0, recovery_codes=(), passkeys=(),
                            stamp=secrets.token_hex(8))


_USER = TypeAdapter(User)


def load_accounts(path: Path) -> dict[str, User]:
    if not path.exists():
        return {}
    if path.stat().st_size > 1048576:
        raise AuthenticationError("web user file exceeds its size limit")
    document = json.loads(path.read_bytes())
    if document.get("version") not in (1, 2, 3) or not isinstance(document.get("users"), dict):
        raise AuthenticationError("invalid web user file")
    users = {}
    legacy_admin = "admin" if "admin" in document["users"] else next(iter(document["users"]), None)
    for name, value in document["users"].items():
        if not isinstance(name, str) or not USERNAME.fullmatch(name):
            raise AuthenticationError("invalid web user entry")
        if document["version"] == 1 and isinstance(value, str):
            users[name] = User(value, "admin" if name == legacy_admin else "operator")
        elif (
            isinstance(value, dict)
            and isinstance(value.get("password_hash"), str)
            and value.get("role") in ("admin", "operator", "viewer")
            and isinstance(value.get("enabled"), bool)
        ):
            try:
                users[name] = _USER.validate_python(value)
            except ValidationError:
                raise AuthenticationError("invalid web user entry") from None
        else:
            raise AuthenticationError("invalid web user entry")
    return users


@contextmanager
def account_lock(path: Path) -> Iterator[None]:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    lock_path = path.with_suffix(".lock")
    try:
        import fcntl
    except ModuleNotFoundError:
        with lock_path.open("a") as _stream:
            yield
        return

    with lock_path.open("a") as stream:
        fcntl.flock(stream.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(stream.fileno(), fcntl.LOCK_UN)


def change_accounts(path: Path, change: Callable[[dict[str, User]], dict[str, User]]) -> None:
    with account_lock(path):
        users = change(load_accounts(path))
        if not any(user.enabled and user.role == "admin" for user in users.values()):
            raise AuthenticationError("at least one enabled administrator must remain")
        # Version 3 makes a release without second factors refuse the file, not ignore them.
        version = 3 if any(user.totp or user.passkeys for user in users.values()) else 2
        atomic_write(path, json.dumps(
            {"version": version, "users": {name: asdict(user) for name, user in users.items()}},
            indent=2).encode())


def change_user(path: Path, username: str, change: Callable[[User], User]) -> None:
    def apply(users: dict[str, User]) -> dict[str, User]:
        if username not in users:
            raise AuthenticationError("user does not exist")
        return {**users, username: change(users[username])}

    change_accounts(path, apply)


def update_user(
    path: Path,
    username: str,
    *,
    password: str | None = None,
    role: Role | None = None,
    enabled: bool | None = None,
    remove: bool = False,
    create_only: bool = False,
) -> None:
    if not USERNAME.fullmatch(username):
        raise AuthenticationError(
            "username must be 1-64 letters, digits, dots, underscores or hyphens"
        )
    if password is not None and not 16 <= len(password) <= 256:
        raise AuthenticationError("password must be between 16 and 256 characters")
    if role is not None and role not in ("admin", "operator", "viewer"):
        raise AuthenticationError("invalid user role")
    encoded = PasswordHasher().hash(password) if password is not None else None

    def apply(users: dict[str, User]) -> dict[str, User]:
        previous = users.get(username)
        if create_only and previous is not None:
            raise AuthenticationError("user already exists")
        if previous is None and (encoded is None or remove):
            raise AuthenticationError("user does not exist")
        if remove:
            return {name: user for name, user in users.items() if name != username}
        base = previous or User("")
        return {**users, username: base.replace(
            password_hash=encoded or base.password_hash,
            role=role if role is not None else base.role,
            enabled=enabled if enabled is not None else base.enabled)}

    change_accounts(path, apply)


def set_password(path: Path, username: str, password: str) -> None:
    update_user(path, username, password=password)


@dataclass(frozen=True)
class Session:
    username: str
    csrf: str
    expires: float
    version: str
    role: Role = "admin"
    authenticated_at: float = field(default_factory=time.monotonic)
    second_factor: bool = False  # signed in with a code or a passkey


@dataclass
class PendingLogin:
    """A sign-in whose password was right and whose code is still missing."""
    username: str
    version: str
    attempts: int = 0


class AuthStore:
    def __init__(self, path: Path, *, session_seconds: int = 28800) -> None:
        self.path = path
        self.session_seconds = session_seconds
        self._hasher = PasswordHasher()
        self._dummy = self._hasher.hash(secrets.token_urlsafe(32))
        self._sessions: OrderedDict[str, Session] = OrderedDict()
        self._attempts: OrderedDict[str, list[float]] = OrderedDict()
        self._failures: OrderedDict[str, list[float]] = OrderedDict()
        self._codes: OrderedDict[str, list[float]] = OrderedDict()
        self._held: dict[str, OrderedDict[str, tuple[float, Any]]] = {}
        self._sign_counts: dict[str, int] = {}
        self._challenge_key = secrets.token_bytes(32)
        self._spent: dict[str, float] = {}
        self._lock = threading.Lock()
        self._cache: tuple[tuple[int, int, int], dict[str, User]] | None = None
        self._verifications = threading.BoundedSemaphore(2)

    def _accounts(self) -> dict[str, User]:
        """Parse the user file only when it changes; updates replace it atomically."""
        try:
            info = self.path.stat()
        except FileNotFoundError:
            return {}
        stamp = (info.st_mtime_ns, info.st_ino, info.st_size)
        cached = self._cache
        if cached is not None and cached[0] == stamp:
            return cached[1]
        users = load_accounts(self.path)
        self._cache = (stamp, users)
        return users

    @staticmethod
    def _key(value: str) -> str:
        return hashlib.sha256(value.encode()).hexdigest()

    @staticmethod
    def _recent(record: OrderedDict[str, list[float]], key: str, seconds: int) -> list[float]:
        now = time.monotonic()
        return [stamp for stamp in record.get(key, []) if now - stamp < seconds]

    def _count(self, record: OrderedDict[str, list[float]], key: str, seconds: int) -> None:
        record[key] = [*self._recent(record, key, seconds), time.monotonic()]
        record.move_to_end(key)
        while len(record) > 4096:
            record.popitem(last=False)

    def admit(self, remote: str) -> None:
        """Count a sign-in attempt from an address; a completed sign-in clears the count."""
        with self._lock:
            if len(self._recent(self._attempts, remote, 300)) >= 5:
                raise LoginThrottled("too many login attempts; try again in five minutes")
            self._count(self._attempts, remote, 300)

    def check_password(self, username: str, password: str, remote: str) -> User:
        account = username.casefold()
        self.admit(remote)
        with self._lock:
            if len(self._recent(self._failures, account, 900)) >= 10:
                raise LoginThrottled("too many failed sign-ins for this account; try again later")
        if not self._verifications.acquire(blocking=False):
            raise LoginThrottled("login service is busy; try again shortly")
        try:
            user = self._accounts().get(username)
            encoded = user.password_hash if user else self._dummy
            try:
                valid: bool = self._hasher.verify(encoded, password)
            except VerificationError:
                valid = False
            if not valid or user is None or not user.enabled:
                with self._lock:
                    self._count(self._failures, account, 900)
                raise AuthenticationError("invalid username or password")
        finally:
            self._verifications.release()
        return user

    def login(self, username: str, password: str, remote: str) -> tuple[str, Session | None]:
        """A session, or None and a token for submit_code() if the account uses codes."""
        user = self.check_password(username, password, remote)
        if user.totp is None:
            return self.grant(username, user, remote)
        token = secrets.token_urlsafe(32)
        self.hold("login", token, PendingLogin(username, user.version))
        return token, None

    def grant(self, username: str, user: User, remote: str, *,
              second_factor: bool = False) -> tuple[str, Session]:
        token = secrets.token_urlsafe(32)
        session = Session(
            username,
            secrets.token_urlsafe(32),
            time.monotonic() + self.session_seconds,
            user.version,
            user.role,
            second_factor=second_factor,
        )
        with self._lock:
            self._attempts.pop(remote, None)
            for record in (self._failures, self._codes):
                record.pop(username.casefold(), None)
            self._sessions[self._key(token)] = session
            while len(self._sessions) > 1024:
                self._sessions.popitem(last=False)
        return token, session

    def count_code(self, username: str) -> None:
        """Count a code attempt against the account, before the code is checked."""
        account = username.casefold()
        with self._lock:
            if len(self._recent(self._codes, account, 900)) >= 10:
                raise LoginThrottled("too many wrong codes for this account; try again later")
            self._count(self._codes, account, 900)

    def code_accepted(self, username: str) -> None:
        with self._lock:
            self._codes.pop(username.casefold(), None)

    def submit_code(self, token: str) -> str:
        """Count one attempt for a sign-in and return the account it is for. The account's own
        count continues when a sign-in is started over."""
        pending = self.held("login", token)
        if pending is None or pending.attempts >= 5:
            self.held("login", token, remove=True)
            raise LoginExpired("sign-in expired; enter your password again")
        self.count_code(pending.username)
        pending.attempts += 1
        return str(pending.username)

    def complete(self, token: str, remote: str) -> tuple[str, Session]:
        """Finish a sign-in whose code was accepted."""
        pending = self.held("login", token, remove=True)
        user = self._accounts().get(pending.username) if pending else None
        if user is None or not user.enabled or user.version != pending.version:
            raise LoginExpired("sign-in expired; enter your password again")
        return self.grant(pending.username, user, remote, second_factor=True)

    def hold(self, kind: str, owner: str, value: Any, seconds: int = 300) -> None:
        """Keep a short-lived value (a challenge, an unconfirmed secret) for a token."""
        with self._lock:
            held = self._held.setdefault(kind, OrderedDict())
            held[self._key(owner)] = (time.monotonic() + seconds, value)
            held.move_to_end(self._key(owner))
            while len(held) > 4096:
                held.popitem(last=False)

    def held(self, kind: str, owner: str, *, remove: bool = False) -> Any:
        with self._lock:
            held = self._held.get(kind, OrderedDict())
            expires, value = held.get(self._key(owner), (0.0, None))
            if remove or expires <= time.monotonic():
                held.pop(self._key(owner), None)
            return value if expires > time.monotonic() else None

    def account(self, username: str) -> User | None:
        return self._accounts().get(username)

    def passkey(self, credential_id: str) -> tuple[str, User, Passkey] | None:
        for name, user in self._accounts().items():
            for key in user.passkeys:
                if key.id == credential_id and user.enabled:
                    return name, user, key
        return None

    def sign_count(self, key: Passkey, new: int | None = None) -> int:
        """The highest signature counter seen; a lower one means a copied key. The web process
        cannot write the user file, so a restart falls back to the count at registration."""
        with self._lock:
            if new is not None:
                self._sign_counts[key.id] = new
            return max(key.sign_count, self._sign_counts.get(key.id, 0))

    def second_factor_added(self, token: str, session: Session) -> None:
        """Keep the session that turned codes on; session() ends the account's others."""
        with self._lock:
            self._sessions[self._key(token)] = replace(session, second_factor=True)

    def _challenge_mac(self, body: str) -> str:
        return hmac.new(self._challenge_key, body.encode(), hashlib.sha256).hexdigest()

    def seal_challenge(self, challenge: bytes, seconds: int = 300) -> str:
        """Hand a sign-in challenge to the browser instead of storing it: anybody can ask for
        one, and a store would let them push out the challenges of others."""
        body = f"{challenge.hex()}.{int(time.monotonic()) + seconds}"
        return f"{body}.{self._challenge_mac(body)}"

    def open_challenge(self, token: str) -> bytes | None:
        body, _, mac = token.rpartition(".")
        if not hmac.compare_digest(mac.encode(), self._challenge_mac(body).encode()):
            return None
        challenge, _, expires = body.partition(".")
        return bytes.fromhex(challenge) if int(expires) > time.monotonic() else None

    def spend_challenge(self, token: str) -> bool:
        """True the first time. Only verified sign-ins get here, so the list stays short."""
        with self._lock:
            now, key = time.monotonic(), self._key(token)
            self._spent = {item: end for item, end in self._spent.items() if end > now}
            if key in self._spent:
                return False
            self._spent[key] = now + 300
            return True

    def logout_others(self, token: str) -> int:
        with self._lock:
            keep = self._key(token)
            current = self._sessions.get(keep)
            others = [key for key, session in self._sessions.items()
                      if current and key != keep and session.username == current.username]
            for key in others:
                del self._sessions[key]
            return len(others)

    def session(self, token: str) -> Session | None:
        key = self._key(token)
        with self._lock:
            session = self._sessions.get(key)
        if session is None:
            return None
        user = self._accounts().get(session.username)
        if (
            session.expires <= time.monotonic()
            or user is None
            or not user.enabled
            or session.version != user.version
            # Also ends a password sign-in that was under way when codes were turned on.
            or (user.totp is not None and not session.second_factor)
        ):
            self.logout(token)
            return None
        return session

    def logout(self, token: str) -> None:
        with self._lock:
            self._sessions.pop(self._key(token), None)

    def reauthenticate(self, token: str, password: str, remote: str) -> Session:
        current = self.session(token)
        if current is None:
            raise AuthenticationError("session expired")
        self.check_password(current.username, password, remote)
        refreshed = replace(current, authenticated_at=time.monotonic())
        with self._lock:
            self._attempts.pop(remote, None)
            self._failures.pop(current.username.casefold(), None)
            if self._key(token) not in self._sessions:  # signed out in the meantime
                raise AuthenticationError("session expired")
            self._sessions[self._key(token)] = refreshed
        return refreshed
