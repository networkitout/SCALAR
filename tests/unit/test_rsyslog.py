from pathlib import Path

from scalar.config import load_config
from scalar.rsyslog import nftables_conf, rsyslog_conf, syslog_sources

EXAMPLE = Path(__file__).parents[2] / "tests" / "fixtures" / "config.sample.yaml"


def test_rsyslog_routes_only_inventory_sources_by_sender_ip() -> None:
    cfg = load_config(EXAMPLE)
    conf = rsyslog_conf(cfg)
    assert syslog_sources(cfg) == ["10.0.0.10", "10.0.0.11"]
    assert '$fromhost-ip == "10.0.0.10" or $fromhost-ip == "10.0.0.11"' in conf
    assert "%fromhost-ip%" in conf and "%hostname%" not in conf  # never trust message hostname
    assert "quarantine.log" in conf
    assert 'queue.saveOnShutdown="on"' in conf
    assert conf.count("{") == conf.count("}")


def test_nftables_allows_only_inventory() -> None:
    nft = nftables_conf(load_config(EXAMPLE))
    assert "elements = { 10.0.0.10, 10.0.0.11 }" in nft
    assert "tcp dport 514 drop" in nft and "udp dport 514 drop" in nft


def test_quarantine_limit_adds_size_rotation() -> None:
    cfg = load_config(EXAMPLE)
    conf = rsyslog_conf(cfg, quarantine_limit="50m")
    assert 'rotation.sizeLimit="50m"' in conf
    assert 'rotation.sizeLimitCommand="/usr/local/bin/scalar-rotate-quarantine"' in conf
    assert conf.count("{") == conf.count("}")


def test_quarantine_limit_absent_keeps_native_output() -> None:
    cfg = load_config(EXAMPLE)
    assert rsyslog_conf(cfg) == rsyslog_conf(cfg, quarantine_limit=None)
    assert "rotation.sizeLimit" not in rsyslog_conf(cfg)


def test_rsyslog_umask_keeps_generated_group_write() -> None:
    # Ubuntu's /etc/rsyslog.conf sets $Umask 0022, which turns dirCreateMode 0770 into 0750
    # and leaves the daemon (group scalar) unable to remove consumed files. The drop-in is
    # included after that line, so its own $Umask wins.
    lines = rsyslog_conf(load_config(EXAMPLE)).splitlines()
    assert lines.count("$Umask 0002") == 1
    assert lines.index("$Umask 0002") < next(i for i, line in enumerate(lines) if "omfile" in line)
