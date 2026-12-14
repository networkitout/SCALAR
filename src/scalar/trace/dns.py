"""Bounded host lookup for traffic-trace searches (A and AAAA through the system resolver)."""

from __future__ import annotations

import asyncio
import socket
from collections.abc import Awaitable, Callable

HostResolver = Callable[[str], Awaitable[list[str]]]
TIMEOUT_SECONDS = 2.0


async def resolve_host(host: str, timeout: float = TIMEOUT_SECONDS) -> list[str]:
    """Addresses for ``host`` in resolver order, without duplicates; LookupError on failure."""
    loop = asyncio.get_running_loop()
    try:
        answers = await asyncio.wait_for(
            loop.getaddrinfo(host, None, type=socket.SOCK_STREAM), timeout)
    except TimeoutError:
        raise LookupError(f"{host}: lookup timed out after {timeout:g} s") from None
    except OSError as exc:
        raise LookupError(f"{host}: {exc.strerror or exc}") from None
    addresses: list[str] = []
    for _family, _type, _proto, _name, sockaddr in answers:
        address = str(sockaddr[0])
        if address not in addresses:
            addresses.append(address)
    return addresses
