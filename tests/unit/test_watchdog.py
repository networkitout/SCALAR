"""sd_notify outside systemd, and the container stall watchdog."""

from __future__ import annotations

import time

import pytest

from scalar.daemon import sdnotify
from scalar.daemon.watchdog import StallWatchdog, container_watchdog_seconds


def test_notify_noop_without_socket(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("NOTIFY_SOCKET", raising=False)
    monkeypatch.delenv("WATCHDOG_USEC", raising=False)
    assert sdnotify.notify("READY=1") is False
    assert sdnotify.watchdog_interval() is None


def test_watchdog_off_under_systemd(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SCALAR_WATCHDOG_SEC", "180")
    monkeypatch.setenv("WATCHDOG_USEC", "180000000")
    assert container_watchdog_seconds() is None


def test_watchdog_off_without_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SCALAR_WATCHDOG_SEC", raising=False)
    monkeypatch.delenv("WATCHDOG_USEC", raising=False)
    assert container_watchdog_seconds() is None


def test_watchdog_seconds_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SCALAR_WATCHDOG_SEC", "180")
    monkeypatch.delenv("WATCHDOG_USEC", raising=False)
    assert container_watchdog_seconds() == 180.0


def test_stall_triggers_exit() -> None:
    codes: list[int] = []
    dog = StallWatchdog(0.2, check_every=0.05, exit=codes.append)
    dog.start()
    try:
        deadline = time.monotonic() + 2
        while not codes and time.monotonic() < deadline:
            time.sleep(0.02)
    finally:
        dog.stop()
    assert codes[:1] == [70]


def test_beats_prevent_exit() -> None:
    codes: list[int] = []
    dog = StallWatchdog(0.3, check_every=0.05, exit=codes.append)
    dog.start()
    try:
        for _ in range(12):
            dog.beat()
            time.sleep(0.05)
    finally:
        dog.stop()
    assert codes == []
