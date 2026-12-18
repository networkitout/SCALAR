"""Stable, read-only programmatic API under ``/api/v1``.

Clients authenticate with ``Authorization: Bearer <token>`` (see ``scalar.web.tokens``); a
signed-in browser session works too. Every route is GET and reads data SCALAR has already
collected: nothing here contacts an appliance or changes state. Configuration text is always
redacted, and raw logs are read through the daemon, which alone can open the archive and
records each request in its audit log.
"""

from collections.abc import Callable
from typing import Annotated, Any, Literal, Protocol

from fastapi import APIRouter, Depends, HTTPException, Path, Query
from fastapi.openapi.utils import get_openapi
from fastapi.responses import PlainTextResponse

from scalar import __version__
from scalar.collect.device_logs import LogSource
from scalar.web.auth import Session
from scalar.web.data import WebData

PREFIX = "/api/v1"
Severity = Literal["info", "low", "medium", "high", "critical"]
Kind = Literal["running", "saved"]
Format = Literal["json", "text"]


class AdministrationClient(Protocol):
    async def call(self, actor: str, action: str,
                   parameters: dict[str, Any] | None = None, *,
                   token: str | None = None) -> dict[str, Any]: ...


def build_router(current: Callable[[], WebData], session: Callable[..., Session],
                 administration: AdministrationClient) -> APIRouter:
    """``current`` returns the live ``WebData``: a settings reload replaces it."""
    router = APIRouter(prefix=PREFIX, tags=["v1"])
    Caller = Annotated[Session, Depends(session)]

    def operator(caller: Caller) -> Session:
        if caller.role not in ("operator", "admin"):
            raise HTTPException(403, "Log access requires an operator token or account")
        return caller

    Operator = Annotated[Session, Depends(operator)]

    def device_or_404(name: str) -> dict[str, Any]:
        data = current()
        status = data.status().get("devices", {}).get(name, {})
        for device in data.devices():
            if device["name"] == name:
                return {**device, "exposure": status.get("exposure", {}),
                        "fim": status.get("fim", {"enabled": False})}
        raise HTTPException(404, "Device not found")

    async def daemon(caller: Session, action: str, parameters: dict[str, Any]) -> dict[str, Any]:
        return await administration.call(caller.username, action, parameters,
                                         token=caller.token)

    @router.get("")
    def index(caller: Caller) -> dict[str, Any]:
        """Who the caller is and which routes this server offers."""
        return {
            "version": __version__,
            "caller": {"name": caller.username, "role": caller.role,
                       "via": "token" if caller.token else "session"},
            "routes": sorted({str(getattr(route, "path", "")) for route in router.routes}
                             - {PREFIX, f"{PREFIX}/openapi.json"}),
        }

    @router.get("/openapi.json", include_in_schema=False)
    def openapi(_caller: Caller) -> dict[str, Any]:
        return get_openapi(title="SCALAR API", version="1", routes=router.routes,
                           description=__doc__)

    # ---- telemetry --------------------------------------------------------------------

    @router.get("/status")
    def status(_caller: Caller) -> dict[str, Any]:
        """The daemon's latest status sample: state, warnings, per-device NITRO / syslog /
        exposure / file-integrity health, notification health, resources, archive heads."""
        return current().status()

    @router.get("/overview")
    def overview(_caller: Caller) -> dict[str, Any]:
        """Daemon status, database counts, devices and the last day's findings by severity."""
        return current().overview()

    @router.get("/health")
    def health(caller: Caller) -> dict[str, Any]:
        """Platform diagnostics: resources, database, delivery and recent health findings."""
        access: Literal["admin", "operator", "none"] = (
            "operator" if caller.role in ("operator", "admin") else "none")
        return current().health(action_access=access)

    @router.get("/delivery")
    def delivery(_caller: Caller) -> dict[str, Any]:
        """Notification sinks with their backlog and health."""
        return current().delivery()

    @router.get("/devices")
    def devices(_caller: Caller) -> dict[str, Any]:
        status = current().status().get("devices", {})
        return {"items": [
            {**device, "exposure": status.get(device["name"], {}).get("exposure", {}),
             "fim": status.get(device["name"], {}).get("fim", {"enabled": False})}
            for device in current().devices()
        ]}

    @router.get("/devices/{name}")
    def device(name: str, _caller: Caller) -> dict[str, Any]:
        return device_or_404(name)

    # ---- findings and parsed events -----------------------------------------------------

    def records(kind: Literal["findings", "events"], days: int, minimum: str, device: str,
                category: str, query: str, offset: int, limit: int) -> dict[str, Any]:
        try:
            return current().search(kind, days=days, minimum=minimum, device=device,
                                    category=category, query=query, offset=offset, limit=limit)
        except KeyError:
            raise HTTPException(404, "Device not found") from None

    @router.get("/findings")
    def findings(
        _caller: Caller,
        days: Annotated[int, Query(ge=1, le=400)] = 7,
        minimum: Severity = "info",
        device: Annotated[str, Query(max_length=63)] = "",
        category: Annotated[str, Query(max_length=64)] = "",
        query: Annotated[str, Query(max_length=200)] = "",
        offset: Annotated[int, Query(ge=0, le=100000)] = 0,
        limit: Annotated[int, Query(ge=1, le=500)] = 100,
    ) -> dict[str, Any]:
        """Findings, newest first."""
        return records("findings", days, minimum, device, category, query, offset, limit)

    @router.get("/events")
    def events(
        _caller: Caller,
        days: Annotated[int, Query(ge=1, le=400)] = 1,
        device: Annotated[str, Query(max_length=63)] = "",
        query: Annotated[str, Query(max_length=200)] = "",
        offset: Annotated[int, Query(ge=0, le=100000)] = 0,
        limit: Annotated[int, Query(ge=1, le=500)] = 100,
    ) -> dict[str, Any]:
        """Parsed, indexed log events, newest first."""
        return records("events", days, "info", device, "", query, offset, limit)

    # ---- ns.conf ------------------------------------------------------------------------

    def configuration(name: str, kind: str, index: int | None,
                      compare: int | None = None) -> dict[str, Any]:
        try:
            return current().configurations(name, kind, index, compare)
        except KeyError:
            raise HTTPException(404, "Device or snapshot not found") from None
        except (OSError, ValueError):
            raise HTTPException(503, "Configuration history is unavailable") from None

    def rendered(result: dict[str, Any], output: Format) -> Any:
        if output == "text":
            content = str(result["content"])
            return PlainTextResponse(content + "\n" if content and not content.endswith("\n")
                                     else content)
        return result

    @router.get("/devices/{name}/config")
    def config_history(name: str, _caller: Caller, kind: Kind = "running") -> dict[str, Any]:
        """Retained ns.conf snapshots, newest first (up to 200)."""
        return configuration(name, kind, None)

    @router.get("/devices/{name}/config/latest")
    def config_latest(name: str, _caller: Caller, kind: Kind = "running",
                      format: Format = "json") -> Any:
        """The newest snapshot, redacted, with its diff from the one before."""
        history = configuration(name, kind, None)["items"]
        if not history:
            raise HTTPException(404, "No configuration snapshot has been collected")
        return rendered(configuration(name, kind, history[0]["index"]), format)

    @router.get("/devices/{name}/config/{index}")
    def config_snapshot(
        name: str, index: int, _caller: Caller, kind: Kind = "running",
        compare: Annotated[int | None, Query(ge=0)] = None,
        format: Format = "json",
    ) -> Any:
        """One snapshot, redacted, with its diff from ``compare`` (default: the previous one)."""
        if index < 0:
            raise HTTPException(404, "Device or snapshot not found")
        return rendered(configuration(name, kind, index, compare), format)

    # ---- logs (operator) ----------------------------------------------------------------

    @router.get("/devices/{name}/archive")
    async def archive(
        name: str, caller: Operator,
        days: Annotated[int, Query(ge=1, le=3650)] = 1,
        query: Annotated[str, Query(max_length=200)] = "",
        limit: Annotated[int, Query(ge=1, le=1000)] = 100,
    ) -> dict[str, Any]:
        """Raw syslog lines from the tamper-evident archive, optionally filtered by text."""
        device_or_404(name)
        return await daemon(caller, "archive.search",
                            {"device": name, "days": days, "query": query, "limit": limit})

    @router.get("/devices/{name}/archive/verify")
    async def archive_verify(
        name: str, caller: Operator, days: Annotated[int, Query(ge=1, le=3650)] = 7,
    ) -> dict[str, Any]:
        """Verify the archive's hash chain over the last ``days`` and return its head."""
        device_or_404(name)
        return await daemon(caller, "archive.verify", {"device": name, "days": days})

    @router.get("/devices/{name}/logs")
    async def device_logs(name: str, caller: Operator) -> dict[str, Any]:
        """Log files previously pulled from the appliance (ns.log, bash.log, httpaccess...)."""
        device_or_404(name)
        return await daemon(caller, "logs.list", {"device": name})

    @router.get("/devices/{name}/logs/{source}")
    async def device_log(name: str, source: LogSource, caller: Operator,
                         format: Format = "json") -> Any:
        """The latest stored capture of one appliance log file."""
        device_or_404(name)
        result = await daemon(caller, "logs.read", {"device": name, "source": source})
        if format == "text":
            return PlainTextResponse(str(result.get("text") or ""))
        return result

    @router.get("/hunts")
    async def hunts(
        caller: Operator,
        days: Annotated[int, Query(ge=1, le=3650)] = 30,
        device: Annotated[str, Query(max_length=63)] = "",
        source: LogSource | Literal[""] = "",
        offset: Annotated[int, Query(ge=0, le=1000000)] = 0,
        limit: Annotated[int, Query(ge=1, le=50)] = 25,
    ) -> dict[str, Any]:
        """IOC hunt runs over collected logs."""
        return await daemon(caller, "hunts.list", {"days": days, "device": device,
                                                   "source": source, "offset": offset,
                                                   "limit": limit})

    @router.get("/hunts/{identity}")
    async def hunt(identity: Annotated[str, Path(pattern=r"^[a-f0-9]{32}$")],
                   caller: Operator) -> dict[str, Any]:
        return await daemon(caller, "hunts.get", {"id": identity})

    return router
