"""Stall watchdog for containers, where there is no systemd WatchdogSec=.

Docker restarts a container only when its process exits; an "unhealthy" container keeps
running. So when ``SCALAR_WATCHDOG_SEC`` is set and systemd's watchdog is not in use, an
asyncio heartbeat feeds a thread that ends the process if the event loop stops turning.
"""

from __future__ import annotations

import asyncio
import logging
import os
import threading
import time
from collections.abc import Callable

log = logging.getLogger(__name__)

WATCHDOG_ENV = "SCALAR_WATCHDOG_SEC"
STALL_EXIT_CODE = 70  # EX_SOFTWARE


def container_watchdog_seconds() -> float | None:
    """The stall timeout, or None under systemd (its watchdog wins) or when unset."""
    if os.environ.get("WATCHDOG_USEC"):
        return None
    value = os.environ.get(WATCHDOG_ENV)
    if not value:
        return None
    seconds = float(value)
    return seconds if seconds > 0 else None


class StallWatchdog:
    def __init__(self, timeout: float, *, check_every: float = 15.0,
                 exit: Callable[[int], None] = os._exit) -> None:
        self.timeout = timeout
        self.check_every = min(check_every, timeout / 2)
        self._exit = exit
        self._last = time.monotonic()
        self._stopped = threading.Event()
        self._thread = threading.Thread(target=self._watch, name="stall-watchdog", daemon=True)

    def beat(self) -> None:
        self._last = time.monotonic()

    def start(self) -> None:
        self.beat()
        self._thread.start()

    def stop(self) -> None:
        self._stopped.set()
        if self._thread.is_alive():
            self._thread.join(timeout=1)

    def _watch(self) -> None:
        while not self._stopped.wait(self.check_every):
            stalled = time.monotonic() - self._last
            if stalled > self.timeout:
                log.error("event loop stalled for %.0fs (limit %.0fs); exiting so the "
                          "container is restarted", stalled, self.timeout)
                self._exit(STALL_EXIT_CODE)
                return


async def heartbeat(watchdog: StallWatchdog, every: float) -> None:
    while True:
        watchdog.beat()
        await asyncio.sleep(every)
