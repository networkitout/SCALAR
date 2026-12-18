"""The read-only, token-authenticated programmatic API under /api/v1."""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine

from scalar.config import Config
from scalar.detect.findings import Finding
from scalar.detect.severity import Severity
from scalar.parse.nsconf import redact_config
from scalar.redact import SecretRegistry
from scalar.store.database import Database
from scalar.store.snapshots import FileSnapshotStore
from scalar.web.app import create_app
from scalar.web.auth import AuthenticationError, load_accounts, set_password, update_user
from scalar.web.tokens import TokenError, create_token, load_tokens, revoke_token

PASSWORD = "a-long-test-only-password"


class Control:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str, dict[str, Any]]] = []
        self.tokens: list[str | None] = []

    async def call(self, actor: str, action: str,
                   parameters: dict[str, Any] | None = None, *,
                   token: str | None = None) -> dict[str, Any]:
        self.calls.append((actor, action, parameters or {}))
        self.tokens.append(token)
        if action == "logs.read":
            return {"device": "gateway", "source": "nslog", "text": "line one\nline two\n"}
        return {"action": action, "items": []}


@pytest.fixture
def api(tmp_path: Path):  # type: ignore[no-untyped-def]
    cfg = Config.model_validate(
        {
            "paths": {"state_dir": str(tmp_path)},
            "devices": [{"name": "gateway", "nsip": "192.0.2.10"}],
            "web": {"allowed_hosts": ["testserver"]},
        }
    )
    database = Database(create_engine(f"sqlite:///{tmp_path / 'web.db'}"))
    database.initialize()
    set_password(tmp_path / "web-users.json", "admin", PASSWORD)
    tokens = tmp_path / "api-tokens.json"
    viewer, _ = create_token(tokens, "grafana", "viewer", 30)
    operator, _ = create_token(tokens, "soar", "operator", 30)
    control = Control()
    with TestClient(create_app(cfg, database, control=control)) as client:
        yield client, cfg, database, control, {
            "viewer": {"Authorization": f"Bearer {viewer}"},
            "operator": {"Authorization": f"Bearer {operator}"},
        }


@pytest.mark.parametrize("path", ["/api/v1", "/api/v1/status", "/api/v1/devices",
                                  "/api/v1/findings", "/api/v1/devices/gateway/config"])
def test_v1_requires_authentication(api, path: str) -> None:  # type: ignore[no-untyped-def]
    client, *_ = api
    response = client.get(path)
    assert response.status_code == 401
    response = client.get(path, headers={"Authorization": "Bearer scalar_nope_nope"})
    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"].startswith("Bearer")


def test_token_reads_telemetry_and_findings(api) -> None:  # type: ignore[no-untyped-def]
    client, cfg, database, _control, headers = api
    (cfg.paths.state_dir / "status.json").write_text(json.dumps({
        "state": "healthy", "updated_at": datetime.now(UTC).isoformat(),
        "devices": {"gateway": {"nitro": {"last_ok": datetime.now(UTC).isoformat(),
                                          "failures": 0},
                                "exposure": {"posture": "patched"},
                                "fim": {"enabled": True, "coverage_gaps": []}}},
        "resources": {"cpu_percent": 3.5},
    }))
    database.save_finding(Finding("f1", "rule", "Suspicious login", Severity.HIGH, "auth",
                                  "gateway", "detail"), [])
    index = client.get("/api/v1", headers=headers["viewer"]).json()
    assert index["caller"] == {"name": "api.grafana", "role": "viewer", "via": "token"}
    assert "/api/v1/devices/{name}/config/latest" in index["routes"]
    assert client.get("/api/v1/status", headers=headers["viewer"]).json()["state"] == "healthy"
    device = client.get("/api/v1/devices/gateway", headers=headers["viewer"]).json()
    assert device["exposure"]["posture"] == "patched"
    assert device["fim"]["enabled"] is True
    assert client.get("/api/v1/devices/missing", headers=headers["viewer"]).status_code == 404
    found = client.get("/api/v1/findings?minimum=high", headers=headers["viewer"]).json()
    assert found["total"] == 1 and found["items"][0]["title"] == "Suspicious login"
    assert client.get("/api/v1/events", headers=headers["viewer"]).json()["total"] == 0
    assert client.get("/api/v1/health", headers=headers["viewer"]).status_code == 200
    assert client.get("/api/v1/delivery", headers=headers["viewer"]).status_code == 200
    schema = client.get("/api/v1/openapi.json", headers=headers["viewer"]).json()
    assert "/api/v1/devices/{name}/archive" in schema["paths"]


def test_nsconf_is_always_redacted(api) -> None:  # type: ignore[no-untyped-def]
    client, cfg, _database, _control, headers = api
    # The daemon writes each snapshot with its scrubbed copy (it holds the vault); the web
    # process has no vault secrets registered and serves only those copies.
    daemon_registry = SecretRegistry()
    daemon_registry.register("registered-vault-secret")
    store = FileSnapshotStore(cfg.paths.state_dir / "configs",
                              scrubber=lambda text: (daemon_registry.scrub(redact_config(text)),
                                                     "test-vault"))
    store.put("gateway", "running", "set ns hostName first\n")
    store.put("gateway", "running", "set ns hostName second\n"
              "add system user admin super-secret-password\n"
              "set ns param -comment registered-vault-secret\n")
    viewer = headers["viewer"]
    history = client.get("/api/v1/devices/gateway/config", headers=viewer).json()
    assert [item["index"] for item in history["items"]] == [1, 0]
    latest = client.get("/api/v1/devices/gateway/config/latest", headers=viewer)
    assert "+set ns hostName second" in latest.json()["diff"]
    for response in (latest,
                     client.get("/api/v1/devices/gateway/config/latest?format=text", headers=viewer),
                     client.get("/api/v1/devices/gateway/config/1?compare=0", headers=viewer)):
        assert response.status_code == 200
        assert "super-secret-password" not in response.text
        assert "registered-vault-secret" not in response.text
    text = client.get("/api/v1/devices/gateway/config/0?format=text", headers=viewer)
    assert text.headers["content-type"].startswith("text/plain")
    assert text.text == "set ns hostName first\n"
    assert client.get("/api/v1/devices/gateway/config/9", headers=viewer).status_code == 404
    assert client.get("/api/v1/devices/gateway/config/latest?kind=saved",
                      headers=viewer).status_code == 404
    # A snapshot without its scrubbed copy is never served, not even redacted here.
    FileSnapshotStore(cfg.paths.state_dir / "configs").put(
        "gateway", "running", "set ns hostName third\nset ns param -comment registered-vault-secret\n")
    pending = client.get("/api/v1/devices/gateway/config/latest", headers=viewer)
    assert pending.status_code == 503 and "registered-vault-secret" not in pending.text


def test_logs_need_operator_role_and_go_through_the_audited_daemon(api) -> None:  # type: ignore[no-untyped-def]
    client, _cfg, _database, control, headers = api
    for path in ("/api/v1/devices/gateway/archive", "/api/v1/devices/gateway/logs",
                 "/api/v1/devices/gateway/logs/nslog", "/api/v1/hunts"):
        assert client.get(path, headers=headers["viewer"]).status_code == 403
    assert control.calls == []
    operator = headers["operator"]
    response = client.get("/api/v1/devices/gateway/archive?days=2&query=login", headers=operator)
    assert response.status_code == 200
    text = client.get("/api/v1/devices/gateway/logs/nslog?format=text", headers=operator)
    assert text.text == "line one\nline two\n"
    assert client.get("/api/v1/devices/gateway/logs/unknown",
                      headers=operator).status_code == 422
    assert client.get("/api/v1/hunts/" + "a" * 32, headers=operator).status_code == 200
    assert client.get("/api/v1/hunts/not-an-id", headers=operator).status_code == 422
    assert client.get("/api/v1/devices/missing/logs", headers=operator).status_code == 404
    assert control.calls == [
        ("api.soar", "archive.search",
         {"device": "gateway", "days": 2, "query": "login", "limit": 100}),
        ("api.soar", "logs.read", {"device": "gateway", "source": "nslog"}),
        ("api.soar", "hunts.get", {"id": "a" * 32}),
    ]


@pytest.mark.parametrize("path", ["/api/admin/action", "/api/delivery/test", "/api/logout",
                                  "/api/reauth", "/api/v1/status"])
def test_tokens_cannot_change_state(api, path: str) -> None:  # type: ignore[no-untyped-def]
    client, _cfg, _database, control, headers = api
    for role in ("viewer", "operator"):
        response = client.post(path, json={"action": "monitor.pause"}, headers=headers[role])
        assert response.status_code == 405
    assert control.calls == []


def test_token_session_is_refused_by_mutation_guard_even_without_the_header_check(api) -> None:  # type: ignore[no-untyped-def]
    # A token session has no CSRF secret: it must never satisfy the CSRF comparison.
    client, _cfg, _database, control, headers = api
    response = client.request("POST", "/api/admin/action", json={"action": "monitor.pause"},
                              headers={**headers["operator"], "x-csrf-token": ""})
    assert response.status_code == 405
    assert control.calls == []


def test_revoked_and_expired_tokens_stop_working(api, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    client, _cfg, _database, _control, headers = api
    path = tmp_path / "api-tokens.json"
    assert client.get("/api/v1", headers=headers["viewer"]).status_code == 200
    assert revoke_token(path, "grafana")
    assert client.get("/api/v1", headers=headers["viewer"]).status_code == 401
    old, _ = create_token(path, "stale", "viewer", 1, now=datetime.now(UTC) - timedelta(days=2))
    assert client.get("/api/v1", headers={"Authorization": f"Bearer {old}"}).status_code == 401
    assert client.get("/api/v1", headers=headers["operator"]).status_code == 200


def test_signed_in_browser_session_can_use_v1(api) -> None:  # type: ignore[no-untyped-def]
    client, *_ = api
    assert client.post("/api/login",
                       json={"username": "admin", "password": PASSWORD}).status_code == 200
    caller = client.get("/api/v1").json()["caller"]
    assert caller == {"name": "admin", "role": "admin", "via": "session"}


def test_invalid_token_guessing_is_throttled(api) -> None:  # type: ignore[no-untyped-def]
    client, _cfg, _database, _control, headers = api
    bad = {"Authorization": "Bearer scalar_aaaaaaaaaaaa_" + "x" * 43}
    codes = [client.get("/api/v1", headers=bad).status_code for _ in range(21)]
    assert codes[:20] == [401] * 20 and codes[20] == 429
    # Clients behind the reverse proxy share an address: a valid token is never locked out.
    assert client.get("/api/v1", headers=headers["viewer"]).status_code == 200


def test_v1_follows_settings_reload(api) -> None:  # type: ignore[no-untyped-def]
    client, cfg, _database, _control, headers = api
    document = cfg.model_dump(mode="json")
    document["devices"].append({"name": "second", "nsip": "192.0.2.11"})
    assert client.app.state.refresh_config(Config.model_validate(document))
    names = [item["name"] for item in
             client.get("/api/v1/devices", headers=headers["viewer"]).json()["items"]]
    assert names == ["gateway", "second"]


def test_token_store_validation(tmp_path: Path) -> None:
    path = tmp_path / "api-tokens.json"
    value, token = create_token(path, "siem-export", "viewer", 90)
    assert value.startswith("scalar_") and value[len("scalar_"):].split("_", 1)[1] not in (
        path.read_text())
    assert token.actor == "api.siem-export"
    with pytest.raises(TokenError):
        create_token(path, "siem-export", "viewer", 90)
    for name, role, days in (("Bad Name", "viewer", 1), ("ok", "admin", 1),
                             ("ok", "viewer", 0), ("ok", "viewer", 366)):
        with pytest.raises(TokenError):
            create_token(path, name, role, days)  # type: ignore[arg-type]
    assert next(iter(load_tokens(path).values())).name == "siem-export"
    assert not revoke_token(path, "missing")


def test_api_prefix_is_reserved_for_token_actors(tmp_path: Path) -> None:
    path = tmp_path / "web-users.json"
    set_password(path, "admin", PASSWORD)
    with pytest.raises(AuthenticationError):
        update_user(path, "api.grafana", password=PASSWORD, role="viewer")


def test_personal_tokens_follow_their_owner(api, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    client, _cfg, _database, _control, headers = api
    users = tmp_path / "web-users.json"
    update_user(users, "alice", password=PASSWORD, role="operator")
    value, _ = create_token(tmp_path / "api-tokens.json", "alice-cli", "operator", 30,
                            kind="personal", owner=load_accounts(users)["alice"],
                            owner_name="alice")
    bearer = {"Authorization": f"Bearer {value}"}
    caller = client.get("/api/v1", headers=bearer).json()["caller"]
    assert caller == {"name": "api.alice-cli", "role": "operator", "via": "token"}
    update_user(users, "alice", role="viewer")
    assert client.get("/api/v1", headers=bearer).json()["caller"]["role"] == "viewer"
    assert client.get("/api/v1/devices/gateway/logs", headers=bearer).status_code == 403
    update_user(users, "alice", enabled=False)
    assert client.get("/api/v1", headers=bearer).status_code == 401
    update_user(users, "alice", enabled=True)
    assert client.get("/api/v1", headers=bearer).status_code == 200
    # A password reset ends personal tokens, as it ends browser sessions; not platform ones.
    set_password(users, "alice", PASSWORD + "-reset")
    assert client.get("/api/v1", headers=bearer).status_code == 401
    assert client.get("/api/v1", headers=headers["viewer"]).status_code == 200
    update_user(users, "alice", remove=True)
    assert client.get("/api/v1", headers=bearer).status_code == 401


def test_personal_token_needs_an_owner(tmp_path: Path) -> None:
    path = tmp_path / "api-tokens.json"
    set_password(tmp_path / "users.json", "alice", PASSWORD)
    alice = load_accounts(tmp_path / "users.json")["alice"]
    with pytest.raises(TokenError):
        create_token(path, "a", "viewer", 1, kind="personal")
    with pytest.raises(TokenError):
        create_token(path, "a", "viewer", 1, owner=alice, owner_name="alice")
    for number in range(10):
        create_token(path, f"t{number}", "viewer", 1, kind="personal", owner=alice,
                     owner_name="alice")
    with pytest.raises(TokenError, match="at most 10 personal"):
        create_token(path, "t10", "viewer", 1, kind="personal", owner=alice, owner_name="alice")
    create_token(path, "platform-ok", "viewer", 1)


def test_creating_a_personal_token_requires_recent_sign_in(api, monkeypatch: pytest.MonkeyPatch) -> None:  # type: ignore[no-untyped-def]
    import time
    from types import SimpleNamespace

    from scalar.web import app as app_module

    client, _cfg, _database, control, _headers = api
    login = client.post("/api/login", json={"username": "admin", "password": PASSWORD})
    csrf = {"x-csrf-token": login.json()["csrf"]}
    assert client.post("/api/admin/action", json={"action": "account.tokens"},
                       headers=csrf).status_code == 200
    monkeypatch.setattr(app_module, "time",
                        SimpleNamespace(monotonic=lambda: time.monotonic() + 601))
    response = client.post("/api/admin/action",
                           json={"action": "account.tokens.create", "parameters": {"name": "x"}},
                           headers=csrf)
    assert response.status_code == 428
    assert [call[1] for call in control.calls] == ["account.tokens"]


@pytest.mark.parametrize("path", ["/api/settings", "/api/overview", "/api/health", "/api/session",
                                  "/api/devices", "/api/configurations/gateway"])
def test_dashboard_routes_do_not_accept_api_tokens(api, path: str) -> None:  # type: ignore[no-untyped-def]
    client, _cfg, _database, _control, headers = api
    for role in ("viewer", "operator"):
        assert client.get(path, headers=headers[role]).status_code == 401


def test_daemon_calls_carry_the_verified_token_id(api) -> None:  # type: ignore[no-untyped-def]
    client, _cfg, _database, control, headers = api
    assert client.get("/api/v1/devices/gateway/logs", headers=headers["operator"]).status_code == 200
    actor, _action, _parameters = control.calls[-1]
    assert actor == "api.soar" and control.tokens[-1] is not None
