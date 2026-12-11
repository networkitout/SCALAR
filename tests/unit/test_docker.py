"""Static checks on the Docker deployment: what each container can see and publish."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml

from scalar.config import load_config

ROOT = Path(__file__).parents[2]
SECRET_TARGETS = ("/var/lib/scalar-vault", "/var/lib/scalar-key", "/export")


@pytest.fixture(scope="module")
def compose() -> dict[str, Any]:
    return yaml.safe_load((ROOT / "compose.yaml").read_text())


def _targets(service: dict[str, Any]) -> list[str]:
    targets = []
    for volume in service.get("volumes", []):
        if isinstance(volume, str):
            targets.append(volume.split(":")[1])
        else:
            targets.append(volume["target"])
    for tmpfs in service.get("tmpfs", []):
        targets.append(tmpfs.split(":")[0])
    return targets


def _sources(service: dict[str, Any]) -> list[str]:
    return [v.split(":")[0] if isinstance(v, str) else v.get("source", "")
            for v in service.get("volumes", [])]


def test_web_has_no_secret_volumes(compose: dict[str, Any]) -> None:
    web = compose["services"]["web"]
    assert not [t for t in _targets(web) if t.startswith(SECRET_TARGETS)]
    assert "vault" not in _sources(web) and "key" not in _sources(web)


def test_web_masks_raw_archive(compose: dict[str, Any]) -> None:
    assert "/var/lib/scalar/archive" in _targets(compose["services"]["web"])


def test_rsyslog_has_no_secret_or_state_volumes(compose: dict[str, Any]) -> None:
    rsyslog = compose["services"]["rsyslog"]
    targets = _targets(rsyslog)
    assert not [t for t in targets if t.startswith(SECRET_TARGETS)]
    assert "/var/lib/scalar" not in targets and "/run/scalar" not in targets
    assert rsyslog["network_mode"] == "host"


def test_key_volume_only_in_daemon_and_init(compose: dict[str, Any]) -> None:
    users = {name for name, svc in compose["services"].items() if "key" in _sources(svc)}
    assert users == {"scalar", "init"}


def test_web_published_on_loopback_only(compose: dict[str, Any]) -> None:
    for name, svc in compose["services"].items():
        for port in svc.get("ports", []):
            assert name == "web" and str(port).startswith("127.0.0.1:"), (name, port)


def test_db_not_published_and_internal(compose: dict[str, Any]) -> None:
    assert "ports" not in compose["services"]["db"]
    assert compose["networks"]["backend"]["internal"] is True


def test_no_secret_env(compose: dict[str, Any]) -> None:
    for name, svc in compose["services"].items():
        env = svc.get("environment", {})
        keys = env if isinstance(env, dict) else [e.split("=")[0] for e in env]
        for key in keys:
            assert "PASSWORD" not in key or key.endswith("_FILE"), (name, key)


def test_app_containers_hardened(compose: dict[str, Any]) -> None:
    for name in ("scalar", "web"):
        svc = compose["services"][name]
        assert svc["read_only"] is True
        assert svc["cap_drop"] == ["ALL"]
        assert "no-new-privileges:true" in svc["security_opt"]
        assert svc["restart"] == "unless-stopped"


def test_docker_config_validates() -> None:
    cfg = load_config(ROOT / "deploy" / "docker" / "config.docker.yaml")
    assert str(cfg.paths.vault) == "/var/lib/scalar-vault/vault"
    assert str(cfg.paths.sealed_vault_key) == "/var/lib/scalar-key/scalar.vault-key"
    assert cfg.database_url == "postgresql+psycopg://scalar@db:5432/scalar"
    assert cfg.web.host == "127.0.0.1" and not cfg.web.allow_http


def test_dockerfile_uses_require_hashes_and_nonroot() -> None:
    text = (ROOT / "Dockerfile").read_text()
    assert "--require-hashes -r requirements.lock" in text
    assert "USER scalar" in text
    froms = [line for line in text.splitlines() if line.startswith("FROM python")]
    assert froms and all("@sha256:" in line for line in froms)


def test_rsyslog_umask_lets_daemon_prune_sources() -> None:
    # The tailer (gid scalar) unlinks consumed files, so per-sender directories must keep
    # the generated dirCreateMode 0770: rsyslog's default umask 022 would strip group write.
    conf = (ROOT / "deploy" / "docker" / "rsyslog.conf").read_text()
    assert "$Umask 0007" in conf


def test_rsyslog_can_read_config(compose: dict[str, Any]) -> None:
    # The generator runs as root without CAP_DAC_OVERRIDE, so it needs group scalar (10001)
    # to read /etc/scalar (0750) and config.yaml (0640), both owned by 10001.
    rsyslog = compose["services"]["rsyslog"]
    assert "10001" in [str(g) for g in rsyslog.get("group_add", [])]
    assert "DAC_OVERRIDE" not in rsyslog["cap_add"]


def test_web_healthcheck_does_not_follow_https_redirect(compose: dict[str, Any]) -> None:
    # With web.public_url set, "/" answers 307 to the public HTTPS URL, which the container
    # cannot resolve; the check must accept any non-5xx answer without following it.
    import subprocess
    import sys

    test = compose["services"]["web"]["healthcheck"]["test"]
    assert test[:3] == ["CMD", "python", "-c"]
    code = test[3]
    assert "urlopen" not in code and "http.client" in code
    probe = code.replace("127.0.0.1", "127.0.0.1").replace("8080", "1")  # closed port
    assert subprocess.run([sys.executable, "-c", probe], capture_output=True).returncode != 0
