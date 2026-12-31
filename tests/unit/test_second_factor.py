"""Authenticator codes, recovery codes and passkeys, through the web app and the daemon's
account actions."""

import json
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from typer.testing import CliRunner

from scalar.administration import ACCOUNT_ACTIONS, Administration
from scalar.cli import main as cli
from scalar.config import Config, load_config
from scalar.control import ControlError, ControlRequest
from scalar.runtime import Runtime
from scalar.secrets.vault import Vault, generate_key
from scalar.store.database import Database
from scalar.web import app as web_app
from scalar.web import mfa, passkeys
from scalar.web.app import create_app
from scalar.web.auth import (
    AuthenticationError,
    AuthStore,
    Passkey,
    change_user,
    load_accounts,
    set_password,
    update_user,
)
from tests.emulator.authenticator import USER_PRESENT, Authenticator

PASSWORD = "second-factor-test-password"
ORIGIN = "http://localhost"


class Stack:
    def __init__(self, root: Path, require: str = "off") -> None:
        self.cfg = Config.model_validate({
            "paths": {"state_dir": str(root), "vault": str(root / "vault")},
            "devices": [{"name": "gateway", "nsip": "192.0.2.10", "spki_pin": "test-pin"}],
            "web": {"allowed_hosts": ["localhost", "127.0.0.1"],
                    "require_second_factor": require}})
        self.key = generate_key()
        Vault.create(self.cfg.paths.vault, self.key)
        self.users = root / "web-users.json"
        set_password(self.users, "admin", PASSWORD)
        update_user(self.users, "viewer", password=PASSWORD, role="viewer")
        self.database = Database(create_engine(f"sqlite:///{root / 'index.db'}"))
        self.database.initialize()
        self.daemon = Administration(
            Runtime(self.cfg, lambda: self.key, config_path=root / "config.yaml"), self.database)
        self.auth = AuthStore(self.users)
        self.down = False
        self.app = create_app(self.cfg, self.database, control=self, auth_store=self.auth)

    async def call(self, actor, action, parameters=None):  # type: ignore[no-untyped-def]
        if self.down:
            raise ControlError("The SCALAR daemon is unavailable", 503)
        return await self.daemon.execute(
            ControlRequest(actor=actor, action=action, parameters=parameters or {}))

    def audit(self) -> list[tuple[str, str, str, str | None]]:
        return [(item["actor"], item["action"], item["outcome"], item["target"])
                for item in map(json.loads, self.daemon.audit_path.read_text().splitlines())]


class Browser:
    def __init__(self, client: TestClient) -> None:
        self.client = client
        self.csrf = ""

    def post(self, path: str, **body):  # type: ignore[no-untyped-def]
        response = self.client.post(f"/api/{path}", json=body,
                                    headers={"x-csrf-token": self.csrf})
        if response.status_code == 200 and "csrf" in response.json():
            self.csrf = response.json()["csrf"]
        return response

    def password(self, username: str = "admin", password: str = PASSWORD):  # type: ignore[no-untyped-def]
        return self.post("login", username=username, password=password)

    def signed_in(self) -> bool:
        return self.client.get("/api/session").status_code == 200

    def turn_on_codes(self) -> tuple[str, list[str]]:
        secret = self.post("account/totp/start").json()["secret"]
        result = self.post("account/totp/enable", code=code(secret, -1))
        assert result.status_code == 200, result.text
        return secret, result.json()["recovery_codes"]

    def add_passkey(self, device: Authenticator, **start):  # type: ignore[no-untyped-def]
        options = self.post("account/passkeys/start", **start)
        assert options.status_code == 200, options.text
        return self.post("account/passkeys/add", name="Laptop",
                         credential=device.create(options.json()))

    def use_passkey(self, device: Authenticator):  # type: ignore[no-untyped-def]
        start = self.post("login/passkey/start").json()
        return self.post("login/passkey", token=start["token"],
                         credential=device.get(start["options"]))


def code(secret: str, offset: int = 0) -> str:
    return mfa._totp(secret).generate(int(time.time()) + offset * mfa.INTERVAL).decode()


@pytest.fixture(autouse=True)
def mid_step(monkeypatch: pytest.MonkeyPatch) -> None:
    """Hold the clock in the middle of a time step, so that no code expires during a test."""
    now = time.time() // mfa.INTERVAL * mfa.INTERVAL + 15
    clock = SimpleNamespace(time=lambda: now)
    monkeypatch.setattr(mfa, "time", clock)
    monkeypatch.setitem(code.__globals__, "time", clock)


@pytest.fixture
def stack(tmp_path: Path) -> Stack:
    return Stack(tmp_path)


@pytest.fixture
def browser(stack: Stack):  # type: ignore[no-untyped-def]
    with TestClient(stack.app, base_url=ORIGIN) as client:
        yield Browser(client)


@pytest.fixture
def device() -> Authenticator:
    return Authenticator(ORIGIN, "localhost")


def test_matches_the_rfc_6238_vectors() -> None:
    import base64

    secret = base64.b32encode(b"12345678901234567890").decode()
    for moment, expected in ((59, "287082"), (1111111109, "081804"), (20000000000, "353130")):
        assert mfa.match_step(secret, expected, 0, moment) == moment // 30
        assert mfa.match_step(secret, expected, 0, moment + 90) is None
        assert mfa.match_step(secret, expected, moment // 30, moment) is None


def test_codes_are_asked_for_after_the_password_and_work_once(stack, browser) -> None:  # type: ignore[no-untyped-def]
    browser.password()
    secret, recovery = browser.turn_on_codes()
    assert len(set(recovery)) == 10
    stored = stack.users.read_text()
    assert secret not in stored and not any(item in stored for item in recovery)
    assert json.loads(stored)["version"] == 3
    browser.post("logout")

    first = browser.password()
    assert first.json().keys() == {"code_required", "token"}
    assert "set-cookie" not in first.headers and not browser.signed_in()
    used = code(secret)
    assert browser.post("login/code", token=first.json()["token"], code=used).status_code == 200
    assert browser.signed_in()
    browser.post("logout")

    token = browser.password().json()["token"]
    assert browser.post("login/code", token=token, code=used).status_code == 403
    accepted = browser.post("login/code", token=token, code=recovery[0].lower())
    assert accepted.json()["recovery_remaining"] == 9
    browser.post("logout")
    token = browser.password().json()["token"]
    assert browser.post("login/code", token=token, code=recovery[0]).status_code == 403
    assert ("admin", "account.signin", "completed", "password+code") in stack.audit()
    text = stack.daemon.audit_path.read_text()
    assert secret not in text and used not in text and recovery[0] not in text


def test_wrong_codes_lock_the_account_across_sign_ins(stack, browser) -> None:  # type: ignore[no-untyped-def]
    browser.password()
    secret, _recovery = browser.turn_on_codes()
    browser.post("logout")
    for _ in range(2):
        token = browser.password().json()["token"]
        for _ in range(5):
            assert browser.post("login/code", token=token, code="000000x").status_code == 403
        assert browser.post("login/code", token=token, code=code(secret)).status_code == 401
    token = browser.password().json()["token"]
    assert browser.post("login/code", token=token, code=code(secret)).status_code == 429


def test_a_password_change_ends_a_half_finished_sign_in(stack, browser) -> None:  # type: ignore[no-untyped-def]
    browser.password()
    secret, _recovery = browser.turn_on_codes()
    browser.post("logout")
    token = browser.password().json()["token"]
    set_password(stack.users, "admin", "a-different-test-password")
    assert browser.post("login/code", token=token, code=code(secret)).status_code == 401
    assert load_accounts(stack.users)["admin"].totp


def test_codes_fail_closed_without_the_daemon_or_its_key(stack, browser) -> None:  # type: ignore[no-untyped-def]
    browser.password()
    secret, _recovery = browser.turn_on_codes()
    browser.post("logout")
    token = browser.password().json()["token"]
    stack.down = True
    assert browser.post("login/code", token=token, code=code(secret)).status_code == 503
    stack.down = False
    stack.daemon.rt = Runtime(stack.cfg, generate_key, config_path=stack.daemon.rt.config_path)
    assert browser.post("login/code", token=token, code=code(secret)).status_code == 503
    assert not browser.signed_in()


def test_password_sign_in_works_without_the_daemon(stack, browser) -> None:  # type: ignore[no-untyped-def]
    stack.down = True
    assert browser.password().status_code == 200
    assert browser.signed_in()


def test_turning_codes_on_ends_other_sessions_and_off_needs_a_code(stack, browser) -> None:  # type: ignore[no-untyped-def]
    with TestClient(stack.app, base_url=ORIGIN) as client:
        other = Browser(client)
        other.password()
        browser.password()
        secret, _recovery = browser.turn_on_codes()
        assert browser.signed_in() and not other.signed_in()
    assert browser.post("account/totp/start").status_code == 409
    assert browser.post("account/totp/disable", code="123").status_code == 403
    assert browser.post("account/totp/disable", code=code(secret)).status_code == 200
    user = load_accounts(stack.users)["admin"]
    assert user.totp is None and user.recovery_codes == ()
    assert json.loads(stack.users.read_text())["version"] == 2


def test_turning_codes_on_ends_a_password_sign_in_under_way(stack, browser) -> None:  # type: ignore[no-untyped-def]
    before = stack.auth.check_password("admin", PASSWORD, "203.0.113.5")
    browser.password()
    browser.turn_on_codes()
    token, _session = stack.auth.grant("admin", before, "203.0.113.5")
    assert stack.auth.session(token) is None
    assert browser.signed_in()


def test_verifying_the_password_does_not_revive_an_ended_session(stack, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    token, _session = stack.auth.login("admin", PASSWORD, "local")
    monkeypatch.setattr(stack.auth, "check_password", lambda *_: stack.auth.logout(token))
    with pytest.raises(AuthenticationError):
        stack.auth.reauthenticate(token, PASSWORD, "local")
    assert stack.auth.session(token) is None


def test_other_sessions_can_be_ended(stack, browser) -> None:  # type: ignore[no-untyped-def]
    with TestClient(stack.app, base_url=ORIGIN) as client, \
            TestClient(stack.app, base_url=ORIGIN) as third:
        same, viewer = Browser(client), Browser(third)
        same.password()
        viewer.password("viewer")
        browser.password()
        assert browser.post("account/sessions/end-others").json() == {"signed_out": 1}
        assert browser.signed_in() and viewer.signed_in() and not same.signed_in()


def test_passkey_signs_in_without_password_or_code(stack, browser, device) -> None:  # type: ignore[no-untyped-def]
    assert browser.client.get("/api/auth").json()["passkeys"] is False
    browser.password()
    assert browser.add_passkey(device).status_code == 200
    assert browser.signed_in(), "adding a passkey keeps the session"
    listed = browser.client.get("/api/account/security").json()["passkeys"]
    assert [(key["name"], key["usable"]) for key in listed] == [("Laptop", True)]
    assert browser.add_passkey(device).status_code == 409
    browser.turn_on_codes()
    browser.post("logout")
    assert browser.client.get("/api/auth").json()["passkeys"] is True
    assert browser.use_passkey(device).status_code == 200
    assert browser.client.get("/api/session").json()["username"] == "admin"
    assert ("admin", "account.signin", "completed", "passkey") in stack.audit()

    assert browser.post("account/passkeys/remove", id=listed[0]["id"]).status_code == 200
    assert ("admin", "account.passkey.remove", "completed", "Laptop") in stack.audit()
    browser.post("logout")
    assert browser.use_passkey(device).status_code == 401


def test_passkey_needs_a_code_to_be_added_when_codes_are_on(stack, browser, device) -> None:  # type: ignore[no-untyped-def]
    browser.password()
    secret, _recovery = browser.turn_on_codes()
    assert browser.post("account/passkeys/start").status_code == 422
    assert browser.post("account/passkeys/start", code="000000x").status_code == 403
    assert browser.add_passkey(device, code=code(secret)).status_code == 200


def test_passkey_sign_in_refuses_replay_copies_and_missing_verification(
        stack, browser, device) -> None:  # type: ignore[no-untyped-def]
    browser.password()
    browser.add_passkey(device)
    browser.post("logout")
    start = browser.post("login/passkey/start").json()
    credential = device.get(start["options"])
    assert browser.post("login/passkey", token=start["token"],
                        credential=credential).status_code == 200
    browser.post("logout")
    for token in (start["token"], browser.post("login/passkey/start").json()["token"]):
        assert browser.post("login/passkey", token=token, credential=credential).status_code == 401
    device.count = 0
    assert browser.use_passkey(device).status_code == 401, "an old counter means a copied key"
    device.count, device.flags = 10, USER_PRESENT
    assert browser.use_passkey(device).status_code == 401
    assert ("admin", "account.signin.failed", "rejected", "passkey") in stack.audit()


def test_anonymous_challenges_do_not_displace_a_sign_in(stack, browser, device) -> None:  # type: ignore[no-untyped-def]
    browser.password()
    browser.add_passkey(device)
    browser.post("logout")
    start = browser.post("login/passkey/start").json()
    for _ in range(5000):
        stack.auth.seal_challenge(b"x" * 64)
    # Passkeys synced between devices always report a counter of zero.
    device.count = -1
    credential = device.get(start["options"])
    signed = {"token": start["token"], "credential": credential}
    assert browser.post("login/passkey", **signed).status_code == 200
    assert browser.post("login/passkey", **signed).status_code == 401
    body, _, mac = start["token"].rpartition(".")
    for forged in (f"{body}0.{mac}", f"{body}.{mac[:-1]}", "", "x", "..", "\u00e9.1.2"):
        assert stack.auth.open_challenge(forged) is None


def test_expired_challenge_is_refused(stack) -> None:  # type: ignore[no-untyped-def]
    assert stack.auth.open_challenge(stack.auth.seal_challenge(b"x")) == b"x"
    assert stack.auth.open_challenge(stack.auth.seal_challenge(b"x", -1)) is None


def test_passkey_from_another_origin_or_user_state_is_refused(stack, browser, device) -> None:  # type: ignore[no-untyped-def]
    browser.password("viewer")
    browser.add_passkey(device)
    browser.post("logout")
    device.origin = "http://localhost.attacker.test"
    assert browser.use_passkey(device).status_code == 401
    device.origin = ORIGIN
    update_user(stack.users, "viewer", enabled=False)
    assert browser.use_passkey(device).status_code == 401
    assert browser.post("login/passkey", token="x", credential={}).status_code == 401


@pytest.mark.parametrize("address,expected", [
    ("https://scalar.example.com/", ("scalar.example.com", "https://scalar.example.com")),
    ("https://scalar.example.com:8443", ("scalar.example.com", "https://scalar.example.com:8443")),
    ("http://localhost:8080/", ("localhost", "http://localhost:8080")),
    ("http://scalar.example.com", None), ("https://192.0.2.10", None), ("https://[::1]", None),
    ("http://127.0.0.1:8080", None),
])
def test_passkeys_are_offered_only_where_browsers_allow_them(address, expected) -> None:  # type: ignore[no-untyped-def]
    where = passkeys.site(address)
    assert (where and (where.rp_id, where.origin)) == expected


def test_passkeys_are_unavailable_on_an_ip_address(stack) -> None:  # type: ignore[no-untyped-def]
    with TestClient(stack.app, base_url="http://127.0.0.1") as client:
        browser = Browser(client)
        browser.password()
        assert client.get("/api/account/security").json()["passkeys_available"] is False
        assert browser.post("account/passkeys/start").status_code == 409
        assert browser.post("login/passkey/start").status_code == 409


@pytest.mark.parametrize("path,body", [
    ("totp/start", {}), ("totp/enable", {"code": "1"}), ("totp/disable", {"code": "1"}),
    ("passkeys/start", {}), ("passkeys/add", {"name": "x", "credential": {}}),
    ("passkeys/remove", {"id": "x"}),
])
def test_security_changes_need_a_session_csrf_and_a_recent_password(
        stack, browser, monkeypatch: pytest.MonkeyPatch, path: str, body: dict) -> None:  # type: ignore[no-untyped-def, type-arg]
    assert browser.post(f"account/{path}", **body).status_code == 401
    browser.password()
    csrf, browser.csrf = browser.csrf, ""
    assert browser.post(f"account/{path}", **body).status_code == 403
    browser.csrf = csrf
    monkeypatch.setattr(web_app, "time",
                        SimpleNamespace(monotonic=lambda: time_later()))
    assert browser.post(f"account/{path}", **body).status_code == 428


def time_later() -> float:
    from time import monotonic

    return monotonic() + 601


@pytest.mark.parametrize("action", sorted(ACCOUNT_ACTIONS))
def test_account_actions_are_not_reachable_through_the_generic_endpoint(browser, action) -> None:  # type: ignore[no-untyped-def]
    browser.password()
    assert browser.post("admin/action", action=action).status_code == 403


def test_failed_sign_ins_are_audited_for_known_accounts_only(stack, browser) -> None:  # type: ignore[no-untyped-def]
    browser.password(password="wrong")
    browser.password("a-password-typed-as-the-name")
    browser.password()
    assert ("admin", "account.signin.failed", "rejected", "password") in stack.audit()
    assert "typed-as-the-name" not in stack.daemon.audit_path.read_text()


def test_administrator_resets_another_user(stack, browser, device) -> None:  # type: ignore[no-untyped-def]
    with TestClient(stack.app, base_url=ORIGIN) as client:
        viewer = Browser(client)
        viewer.password("viewer")
        viewer.add_passkey(device)
        viewer.turn_on_codes()
        browser.password()
        listed = browser.post("admin/action", action="users.list").json()["items"]
        assert [(item["name"], item["totp"], item["passkeys"]) for item in listed] == [
            ("admin", False, 0), ("viewer", True, 1)]
        reset = {"action": "users.mfa.reset", "parameters": {"name": "viewer"}}
        assert viewer.post("admin/action", **reset).status_code == 403
        assert browser.post("admin/action", **reset).status_code == 200
        assert not viewer.signed_in()
        assert viewer.password("viewer").json()["username"] == "viewer"
    own = browser.post("admin/action", action="users.mfa.reset", parameters={"name": "admin"})
    assert own.status_code == 409


def test_editing_a_user_keeps_the_second_factor(stack, browser) -> None:  # type: ignore[no-untyped-def]
    browser.password("viewer")
    browser.turn_on_codes()
    update_user(stack.users, "viewer", password="another-long-test-password", role="operator")
    user = load_accounts(stack.users)["viewer"]
    assert user.totp and len(user.recovery_codes) == 10 and user.role == "operator"


DATA = ("overview", "devices", "health", "records/findings", "configurations/gateway",
        "trace?direction=url&query=x.example", "delivery", "settings")


@pytest.fixture
def strict(tmp_path: Path):  # type: ignore[no-untyped-def]
    stack = Stack(tmp_path, "admins")
    with TestClient(stack.app, base_url=ORIGIN) as client:
        yield stack, Browser(client)


def limits(browser: Browser) -> str | None:
    value: str | None = browser.client.get("/api/session").json()["restriction"]
    statuses = {browser.client.get(f"/api/{path}").status_code for path in DATA}
    statuses |= {browser.post("admin/action", action="users.list").status_code,
                 browser.post("delivery/test").status_code}
    assert (statuses == {403}) == bool(value), statuses
    return value


def test_required_second_factor_covers_every_data_route(strict) -> None:  # type: ignore[no-untyped-def]
    stack, _browser = strict
    covered = {path.split("?")[0].split("/")[0] for path in DATA} | {"admin", "delivery"}
    open_routes = {"auth", "login", "logout", "session", "reauth", "account"}
    routes = {route.path.split("/")[2] for route in stack.app.routes
              if route.path.startswith("/api/")}
    assert routes == covered | open_routes


def test_required_second_factor_is_set_up_at_the_next_sign_in(strict) -> None:  # type: ignore[no-untyped-def]
    _stack, browser = strict
    browser.password()
    assert limits(browser) == "setup"
    secret, _recovery = browser.turn_on_codes()
    assert limits(browser) is None
    assert browser.post("account/totp/disable", code=code(secret)).status_code == 200
    assert limits(browser) == "setup"
    browser.post("logout")
    browser.password("viewer")
    assert browser.client.get("/api/overview").status_code == 200, "only administrators"


def test_required_passkey_cannot_be_replaced_with_the_password(strict, device) -> None:  # type: ignore[no-untyped-def]
    _stack, browser = strict
    browser.password()
    assert browser.add_passkey(device).status_code == 200
    assert limits(browser) is None
    key = browser.client.get("/api/account/security").json()["passkeys"][0]["id"]
    browser.post("logout")
    browser.password()
    assert limits(browser) == "passkey"
    for path, body in (("totp/start", {}), ("passkeys/start", {}), ("passkeys/remove", {"id": key})):
        assert browser.post(f"account/{path}", **body).status_code == 403
    browser.post("logout")
    browser.use_passkey(device)
    assert limits(browser) is None
    browser.post("account/passkeys/remove", id=key)
    assert limits(browser) == "setup"


@pytest.mark.parametrize("written,expected", [
    ("off", "off"), ("'off'", "off"), ("admins", "admins"), ("everyone", "everyone")])
def test_requirement_as_written_in_the_config_file(tmp_path: Path, written: str,
                                                   expected: str) -> None:
    path = tmp_path / "config.yaml"
    path.write_text(f"web:\n  require_second_factor: {written}\n")
    assert load_config(path).web.require_second_factor == expected
    path.write_text("web:\n  require_second_factor: on\n")
    with pytest.raises(ValueError, match="require_second_factor"):
        load_config(path)


def test_second_factor_can_be_required_of_everyone(tmp_path: Path) -> None:
    with TestClient(Stack(tmp_path, "everyone").app, base_url=ORIGIN) as client:
        browser = Browser(client)
        browser.password("viewer")
        assert browser.client.get("/api/overview").status_code == 403


def test_host_recovery_and_rekey(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import yaml

    config, users = tmp_path / "config.yaml", tmp_path / "web-users.json"
    config.write_text(yaml.safe_dump({"paths": {"state_dir": str(tmp_path)}}))
    monkeypatch.setattr(cli, "_chown_service", lambda path, user: None)
    set_password(users, "admin", PASSWORD)
    old, new, secret = generate_key(), generate_key(), mfa.new_secret()
    key = Passkey("id", "key", 0, "Laptop", "2026-01-01T00:00:00+00:00", "localhost")
    change_user(users, "admin", lambda user: user.replace(
        totp=mfa.seal(old, "admin", secret), passkeys=(key,)))
    mfa.reseal_accounts(users, old, new)
    sealed = load_accounts(users)["admin"].totp
    assert mfa.unseal(new, "admin", sealed) == secret
    for wrong in ((old, "admin"), (new, "viewer")):
        with pytest.raises(AuthenticationError):
            mfa.unseal(*wrong, sealed)

    runner = CliRunner()
    result = runner.invoke(cli.app, ["--config", str(config), "web", "mfa-reset", "admin"])
    assert result.exit_code == 0, result.output
    user = load_accounts(users)["admin"]
    assert user.totp is None and user.passkeys == ()
    assert AuthStore(users).login("admin", PASSWORD, "local")[1].username == "admin"
    assert runner.invoke(cli.app, ["--config", str(config), "web", "mfa-reset",
                                   "nobody"]).exit_code == 1
