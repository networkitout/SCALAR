"""Authenticated, local-first monitoring API and packaged browser application."""

import asyncio
import contextlib
import hmac
import time
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any, Literal, Protocol
from urllib.parse import urlsplit

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, SecretStr
from sqlalchemy.exc import SQLAlchemyError
from starlette.middleware.trustedhost import TrustedHostMiddleware

from scalar import __version__
from scalar.administration import ADMIN_ACTIONS, OPERATOR_ACTIONS, READ_ACTIONS, SELF_ACTIONS
from scalar.config import Config
from scalar.control import MAX_REQUEST, ControlClient, ControlError
from scalar.detect.findings import Finding
from scalar.detect.severity import Severity
from scalar.store.database import Database
from scalar.trace.dns import HostResolver, resolve_host
from scalar.trace.resolve import ServerQuery, UrlQuery, parse_server_query, parse_url_query
from scalar.web import mfa, passkeys
from scalar.web.auth import (
    AuthenticationError,
    AuthStore,
    LoginExpired,
    LoginThrottled,
    Session,
    User,
    load_accounts,
)
from scalar.web.data import WebData

COOKIE = "scalar_session"
STATIC = Path(__file__).parent / "static"


class LoginBody(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: SecretStr = Field(min_length=1, max_length=256)


class LoginCodeBody(BaseModel):
    token: str = Field(min_length=1, max_length=128)
    code: str = Field(min_length=1, max_length=64)


class PasskeyLoginBody(BaseModel):
    token: str = Field(min_length=1, max_length=512)
    credential: dict[str, Any]


class CodeBody(BaseModel):
    code: str = Field(min_length=1, max_length=64)


class PasskeyStartBody(BaseModel):
    code: str = Field(default="", max_length=64)


class PasskeyBody(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    credential: dict[str, Any]


class PasskeyIdentity(BaseModel):
    id: str = Field(min_length=1, max_length=2048)


class AdminBody(BaseModel):
    action: str = Field(pattern=r"^[a-z][a-z.]{0,63}$")
    parameters: dict[str, Any] = Field(default_factory=dict)


class ReauthenticationBody(BaseModel):
    password: SecretStr = Field(min_length=1, max_length=256)


class AdministrationClient(Protocol):
    async def call(self, actor: str, action: str,
                   parameters: dict[str, Any] | None = None) -> dict[str, Any]: ...


def create_app(cfg: Config, database: Database | None = None, *, demo: bool = False,
               control: AdministrationClient | None = None,
               auth_store: AuthStore | None = None,
               resolver: HostResolver | None = None) -> FastAPI:
    if demo and (database is None or database.engine.dialect.name != "sqlite"):
        raise ValueError("demo mode requires an isolated SQLite database")
    store = database or Database(cfg.database_url)
    data = WebData(cfg, store, preview=demo)
    auth = auth_store or AuthStore(
        cfg.paths.state_dir / "web-users.json", session_seconds=cfg.web.session_hours * 3600
    )
    administration = control or ControlClient(cfg.paths.control_socket)
    lookup = resolver or resolve_host

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        yield
        if database is None:
            store.close()

    app = FastAPI(
        title="SCALAR", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan
    )

    def refresh_config(candidate: Config) -> bool:
        nonlocal cfg, data
        if (candidate.web != cfg.web or candidate.paths != cfg.paths
                or candidate.database_url != cfg.database_url):
            return False
        cfg = candidate
        data = WebData(candidate, store, preview=demo)
        return True

    app.state.refresh_config = refresh_config
    hosts = list(cfg.web.allowed_hosts)
    if cfg.web.public_url:
        hosts.append(urlsplit(cfg.web.public_url).hostname or "localhost")
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=hosts, www_redirect=False)

    @app.middleware("http")
    async def boundary(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        if cfg.web.require_https and cfg.web.public_url and request.url.scheme != "https":
            return RedirectResponse(
                cfg.web.public_url.rstrip("/") + request.url.path, status_code=307
            )
        if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
            length = request.headers.get("content-length", "")
            limit = MAX_REQUEST if request.url.path == "/api/admin/action" else 8192
            if not length.isdecimal() or int(length) > limit:
                return JSONResponse(
                    {"detail": "Request body is missing or too large"}, status_code=413
                )
            expected = cfg.web.public_url or str(request.base_url).rstrip("/")
            origin = request.headers.get("origin")
            if origin and origin.rstrip("/") != expected.rstrip("/"):
                return JSONResponse({"detail": "Origin not permitted"}, status_code=403)
        response = await call_next(request)
        response.headers.update(
            {
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "no-referrer",
                "X-Frame-Options": "DENY",
                "Content-Security-Policy": (
                    "default-src 'self'; script-src 'self'; style-src 'self'; "
                    "font-src 'self'; img-src 'self' data:; connect-src 'self'; "
                    "frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
                ),
            }
        )
        if cfg.web.require_https:
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return response

    def session(request: Request) -> Session:
        if demo:
            return Session("Preview", "preview", float("inf"), "preview")
        try:
            current = auth.session(request.cookies.get(COOKIE, ""))
        except (OSError, ValueError):
            raise HTTPException(503, "Web authentication is unavailable") from None
        if current is None:
            raise HTTPException(401, "Sign in required")
        return current

    def mutation(request: Request, current: Annotated[Session, Depends(session)]) -> Session:
        if demo:
            raise HTTPException(409, "Actions are disabled in the preview")
        if not hmac.compare_digest(request.headers.get("x-csrf-token", ""), current.csrf):
            raise HTTPException(403, "Session verification failed")
        return current

    def restriction(current: Session) -> Literal["setup", "passkey"] | None:
        """What keeps a session on the account page under web.require_second_factor: no second
        factor yet, or a password sign-in although the account has a passkey."""
        policy = cfg.web.require_second_factor
        if demo or policy == "off" or (policy == "admins" and current.role != "admin"):
            return None
        user = own_account(current)
        if user.totp is None and not user.passkeys:
            return "setup"
        return None if current.second_factor else "passkey"

    def cleared(current: Annotated[Session, Depends(session)]) -> Session:
        if restriction(current):
            raise HTTPException(403, "Two-factor sign-in is required; see My account")
        return current

    def fresh(current: Annotated[Session, Depends(mutation)]) -> Session:
        # Otherwise a stolen password would be enough to add a factor next to the passkey.
        if restriction(current) == "passkey":
            raise HTTPException(403, "Sign in with your passkey to change this")
        if time.monotonic() - current.authenticated_at > 600:
            raise HTTPException(428, "Reauthentication required")
        return current

    background: set[asyncio.Task[None]] = set()

    def record_sign_in(username: str, method: str, *, failed: bool = False) -> None:
        """Audit a sign-in through the daemon. The response does not wait for it: monitoring
        stays reachable without the daemon, and timing does not tell which accounts exist.
        Unknown names are left out, since a password typed into the wrong field ends up there."""
        if auth.account(username) is None:
            return

        async def send() -> None:
            with contextlib.suppress(ControlError, OSError):
                await administration.call(
                    username, "account.signin.failed" if failed else "account.signin",
                    {"method": method})

        task = asyncio.create_task(send())
        background.add(task)
        task.add_done_callback(background.discard)

    def start_session(request: Request, response: Response, token: str,
                      current: Session) -> dict[str, str]:
        response.set_cookie(
            COOKIE,
            token,
            httponly=True,
            secure=cfg.web.require_https or request.url.scheme == "https",
            samesite="strict",
            max_age=cfg.web.session_hours * 3600,
            path="/",
        )
        return {"username": current.username, "csrf": current.csrf}

    def passkey_site(request: Request) -> passkeys.Site | None:
        return passkeys.site(cfg.web.public_url or str(request.base_url))

    def require_site(request: Request) -> passkeys.Site:
        where = passkey_site(request)
        if where is None:
            raise HTTPException(409, "Passkeys need HTTPS with a host name, or localhost")
        return where

    def own_account(current: Session) -> User:
        user = auth.account(current.username)
        if user is None:
            raise HTTPException(401, "Sign in required")
        return user

    async def check_code(current: Session, action: str, code: str) -> dict[str, Any]:
        auth.count_code(current.username)
        result = await administration.call(current.username, action, {"code": code})
        auth.code_accepted(current.username)
        return result

    @app.exception_handler(LoginThrottled)
    async def throttled(_request: Request, error: LoginThrottled) -> JSONResponse:
        return JSONResponse({"detail": str(error)}, status_code=429,
                            headers={"Retry-After": "300"})

    @app.exception_handler(SQLAlchemyError)
    async def database_error(_request: Request, _error: SQLAlchemyError) -> JSONResponse:
        return JSONResponse(
            {"detail": "PostgreSQL is unavailable or uninitialized"}, status_code=503
        )

    @app.exception_handler(RequestValidationError)
    async def validation_error(_request: Request, _error: RequestValidationError) -> JSONResponse:
        return JSONResponse({"detail": "Invalid request parameters"}, status_code=422)

    @app.exception_handler(ControlError)
    async def administration_error(_request: Request, error: ControlError) -> JSONResponse:
        return JSONResponse({"detail": str(error)}, status_code=error.status)

    @app.get("/api/auth")
    def auth_status(request: Request) -> dict[str, Any]:
        try:
            users = [user for user in load_accounts(auth.path).values() if user.enabled]
        except (OSError, ValueError):
            users = []
        where = passkey_site(request)
        return {"configured": bool(users) or demo, "demo": demo,
                "passkeys": where is not None and any(
                    key.rp_id == where.rp_id for user in users for key in user.passkeys)}

    @app.post("/api/login")
    async def login(body: LoginBody, request: Request, response: Response) -> dict[str, Any]:
        remote = request.client.host if request.client else "local"
        try:
            token, current = await asyncio.to_thread(
                auth.login, body.username, body.password.get_secret_value(), remote)
        except LoginThrottled:
            raise
        except AuthenticationError:
            record_sign_in(body.username, "password", failed=True)
            raise HTTPException(401, "Invalid username or password") from None
        except (OSError, ValueError):
            raise HTTPException(503, "Web authentication is unavailable") from None
        if current is None:
            return {"code_required": True, "token": token}
        record_sign_in(current.username, "password")
        return start_session(request, response, token, current)

    @app.post("/api/login/code")
    async def login_code(body: LoginCodeBody, request: Request,
                         response: Response) -> dict[str, Any]:
        remote = request.client.host if request.client else "local"
        try:
            username = auth.submit_code(body.token)
            used = await administration.call(username, "account.code", {"code": body.code})
            token, current = auth.complete(body.token, remote)
        except LoginExpired as exc:
            raise HTTPException(401, str(exc).capitalize()) from None
        record_sign_in(username, "password+code")
        return {**start_session(request, response, token, current), **used}

    @app.post("/api/login/passkey/start")
    async def passkey_login_start(request: Request) -> dict[str, Any]:
        options, challenge = passkeys.sign_in_options(require_site(request))
        return {"token": auth.seal_challenge(challenge), "options": options}

    @app.post("/api/login/passkey")
    async def passkey_login(body: PasskeyLoginBody, request: Request,
                            response: Response) -> dict[str, Any]:
        where = require_site(request)
        remote = request.client.host if request.client else "local"
        auth.admit(remote)
        challenge = auth.open_challenge(body.token)
        if challenge is None:
            raise HTTPException(401, "Sign-in expired; try again")
        found = auth.passkey(str(body.credential.get("id", "")))
        if found is None:
            raise HTTPException(401, "This passkey is not registered here")
        username, user, key = found
        try:
            auth.sign_count(key, passkeys.verify(where, body.credential, challenge, key,
                                                 auth.sign_count(key)))
        except AuthenticationError as exc:
            record_sign_in(username, "passkey", failed=True)
            raise HTTPException(401, str(exc).capitalize()) from None
        if not auth.spend_challenge(body.token):
            raise HTTPException(401, "Sign-in expired; try again")
        token, current = auth.grant(username, user, remote, second_factor=True)
        record_sign_in(username, "passkey")
        return start_session(request, response, token, current)

    @app.get("/api/session")
    def whoami(current: Annotated[Session, Depends(session)]) -> dict[str, Any]:
        return {
            "username": current.username,
            "csrf": current.csrf,
            "demo": demo,
            "version": __version__,
            "role": current.role,
            "restriction": restriction(current),
        }

    @app.post("/api/reauth")
    def reauthenticate(body: ReauthenticationBody, request: Request,
                       _current: Annotated[Session, Depends(mutation)]) -> dict[str, bool]:
        try:
            auth.reauthenticate(request.cookies.get(COOKIE, ""), body.password.get_secret_value(),
                                request.client.host if request.client else "local")
        except LoginThrottled:
            raise
        except AuthenticationError:
            raise HTTPException(403, "Password verification failed") from None
        return {"verified": True}

    @app.get("/api/account/security")
    def account_security(request: Request,
                         current: Annotated[Session, Depends(session)]) -> dict[str, Any]:
        where = passkey_site(request)
        user = User("") if demo else own_account(current)
        return {
            "totp": user.totp is not None,
            "recovery_remaining": len(user.recovery_codes),
            "passkeys_available": where is not None,
            "passkeys": [{"id": key.id, "name": key.name, "created": key.created,
                          "host": key.rp_id, "usable": where is not None
                          and key.rp_id == where.rp_id} for key in user.passkeys],
        }

    @app.post("/api/account/totp/start")
    def totp_start(request: Request,
                   current: Annotated[Session, Depends(fresh)]) -> dict[str, str]:
        if own_account(current).totp is not None:
            raise HTTPException(409, "Authenticator codes are already on")
        secret = mfa.new_secret()
        auth.hold("totp", request.cookies[COOKIE], secret, 600)
        return {"secret": secret, "image": mfa.setup_image(secret, current.username)}

    @app.post("/api/account/totp/enable")
    async def totp_enable(body: CodeBody, request: Request,
                          current: Annotated[Session, Depends(fresh)]) -> dict[str, Any]:
        token = request.cookies[COOKIE]
        secret = auth.held("totp", token)
        if secret is None:
            raise HTTPException(409, "The setup expired; start again")
        result = await administration.call(current.username, "account.totp.enable",
                                           {"secret": secret, "code": body.code})
        auth.held("totp", token, remove=True)
        auth.second_factor_added(token, current)
        return {**result, "signed_out": auth.logout_others(token)}

    @app.post("/api/account/totp/disable")
    async def totp_disable(body: CodeBody,
                           current: Annotated[Session, Depends(fresh)]) -> dict[str, bool]:
        await check_code(current, "account.totp.disable", body.code)
        return {"disabled": True}

    @app.post("/api/account/passkeys/start")
    async def passkey_start(body: PasskeyStartBody, request: Request,
                            current: Annotated[Session, Depends(fresh)]) -> dict[str, Any]:
        where, user = require_site(request), own_account(current)
        if user.totp is not None:
            # A passkey signs in without a code, so adding one has to prove the code.
            if not body.code:
                raise HTTPException(422, "Enter an authenticator or recovery code")
            await check_code(current, "account.code", body.code)
        options, challenge = passkeys.registration_options(where, current.username, user)
        auth.hold("passkey-add", request.cookies[COOKIE], challenge)
        return options

    @app.post("/api/account/passkeys/add")
    async def passkey_add(body: PasskeyBody, request: Request,
                          current: Annotated[Session, Depends(fresh)]) -> dict[str, Any]:
        where = require_site(request)
        challenge = auth.held("passkey-add", request.cookies[COOKIE], remove=True)
        if challenge is None:
            raise HTTPException(409, "The setup expired; start again")
        try:
            key = passkeys.register(where, body.credential, challenge, body.name)
        except AuthenticationError as exc:
            raise HTTPException(400, str(exc).capitalize()) from None
        result = await administration.call(current.username, "account.passkey.add", asdict(key))
        auth.second_factor_added(request.cookies[COOKIE], current)
        return result

    @app.post("/api/account/passkeys/remove")
    async def passkey_remove(body: PasskeyIdentity,
                             current: Annotated[Session, Depends(fresh)]) -> dict[str, Any]:
        name = next((key.name for key in own_account(current).passkeys if key.id == body.id), "")
        return await administration.call(current.username, "account.passkey.remove",
                                         {"id": body.id, "name": name})

    @app.post("/api/account/sessions/end-others")
    def end_other_sessions(request: Request,
                           _current: Annotated[Session, Depends(mutation)]) -> dict[str, int]:
        return {"signed_out": auth.logout_others(request.cookies[COOKIE])}

    @app.post("/api/admin/action")
    async def admin_action(body: AdminBody, request: Request,
                           current: Annotated[Session, Depends(session)]) -> dict[str, Any]:
        if demo:
            if body.action not in {"settings.get", "users.list", "credentials.list", "vault.status",
                                   "platform.status", "rules.list", "audit.list"}:
                raise HTTPException(409, "Actions are disabled in the preview")
        else:
            mutation(request, current)
        allowed = (body.action in SELF_ACTIONS or
                   (body.action in OPERATOR_ACTIONS and current.role in ("operator", "admin")) or
                   (body.action in ADMIN_ACTIONS and current.role == "admin"))
        if not allowed:
            raise HTTPException(403, "This operation is not permitted for your role")
        if body.action not in SELF_ACTIONS:
            cleared(current)
        if (body.action not in READ_ACTIONS and body.action not in SELF_ACTIONS
                and time.monotonic() - current.authenticated_at > 600):
            raise HTTPException(428, "Reauthentication required")
        result = await administration.call(current.username, body.action, body.parameters)
        if body.action == "settings.save" and result.get("applied"):
            refresh_config(Config.model_validate(body.parameters["document"]))
        return result

    @app.post("/api/logout")
    def logout(
        request: Request, response: Response, _current: Annotated[Session, Depends(mutation)]
    ) -> dict[str, bool]:
        auth.logout(request.cookies.get(COOKIE, ""))
        response.delete_cookie(COOKIE, path="/")
        return {"ok": True}

    protected = [Depends(cleared)]

    @app.get("/api/overview", dependencies=protected)
    def overview() -> dict[str, Any]:
        return data.overview()

    @app.get("/api/devices", dependencies=protected)
    def devices() -> dict[str, Any]:
        return {"items": data.devices()}

    @app.get("/api/health")
    def health(current: Annotated[Session, Depends(cleared)]) -> dict[str, Any]:
        access: Literal["admin", "operator", "none"] = (
            "admin" if current.role == "admin" else "operator" if current.role == "operator"
            else "none"
        )
        return data.health(action_access=access)

    @app.get("/api/records/{kind}", dependencies=protected)
    def records(
        kind: Literal["findings", "events"],
        days: Annotated[int, Query(ge=1, le=400)] = 7,
        minimum: Literal["info", "low", "medium", "high", "critical"] = "info",
        device: str = "",
        category: str = "",
        query: Annotated[str, Query(max_length=200)] = "",
        offset: Annotated[int, Query(ge=0, le=100000)] = 0,
        limit: Annotated[int, Query(ge=1, le=100)] = 25,
        unacknowledged: bool = False,
    ) -> dict[str, Any]:
        try:
            return data.search(
                kind,
                days=days,
                minimum=minimum,
                device=device,
                category=category,
                query=query,
                offset=offset,
                limit=limit,
                unacknowledged=unacknowledged,
            )
        except KeyError:
            raise HTTPException(404, "Device not found") from None

    @app.get("/api/configurations/{device}", dependencies=protected)
    def configurations(
        device: str,
        kind: Literal["running", "saved"] = "running",
        index: Annotated[int | None, Query(ge=0)] = None,
        compare_index: Annotated[int | None, Query(ge=0)] = None,
    ) -> dict[str, Any]:
        if compare_index is not None and index is None:
            raise HTTPException(422, "Select a snapshot to compare")
        try:
            return data.configurations(device, kind, index, compare_index)
        except KeyError:
            raise HTTPException(404, "Device or snapshot not found") from None
        except (OSError, ValueError):
            raise HTTPException(503, "Configuration history is unavailable") from None

    @app.get("/api/trace", dependencies=protected)
    async def traffic_trace(
        direction: Literal["url", "server"],
        query: Annotated[str, Query(min_length=1, max_length=2048)],
        as_of: datetime | None = None,
        device: Annotated[str, Query(max_length=63)] = "",
    ) -> dict[str, Any]:
        try:
            parsed: UrlQuery | ServerQuery = (parse_url_query(query) if direction == "url"
                                              else parse_server_query(query))
        except ValueError:
            raise HTTPException(422, "Enter a URL, host name or IP address") from None
        current = data
        if device:
            try:
                current.cfg.device(device)
            except KeyError:
                raise HTTPException(404, "Device not found") from None
        if as_of is not None and as_of.tzinfo is None:
            as_of = as_of.replace(tzinfo=UTC)
        dns: dict[str, Any] = {"host": parsed.host, "addresses": [], "error": None}
        if parsed.host:
            try:
                dns["addresses"] = await lookup(parsed.host)
            except LookupError as exc:
                dns["error"] = str(exc)
        return await asyncio.to_thread(current.trace, direction, parsed, text=query,
                                       as_of=as_of, device=device, dns=dns)

    @app.get("/api/delivery", dependencies=protected)
    def delivery() -> dict[str, Any]:
        return data.delivery()

    @app.post("/api/delivery/test")
    def test_delivery(current: Annotated[Session, Depends(mutation)]) -> dict[str, Any]:
        cleared(current)
        if current.role == "viewer":
            raise HTTPException(403, "Viewer accounts cannot send notifications")
        targets = [name for name in ("smtp", "siem", "webhook") if getattr(cfg.notify, name)]
        if not targets:
            raise HTTPException(409, "No notification channels are configured")
        store.save_finding(
            Finding(
                f"web-notification-test|{uuid.uuid4()}",
                "notification-test",
                "SCALAR delivery test",
                Severity.CRITICAL,
                "health",
                None,
                f"Delivery test requested by web user {current.username}",
            ),
            targets,
        )
        return {"queued": targets}

    @app.get("/api/settings", dependencies=protected)
    def settings() -> dict[str, Any]:
        return {
            "retention": cfg.retention.model_dump(),
            "syslog": cfg.syslog.model_dump(),
            "intervals": cfg.defaults.intervals.model_dump(),
            "ha_pairs": [pair.model_dump() for pair in cfg.ha_pairs],
            "version": __version__,
        }

    @app.get("/")
    def index() -> FileResponse:
        return FileResponse(STATIC / "index.html", media_type="text/html")

    app.mount("/static", StaticFiles(directory=STATIC, check_dir=False), name="static")
    return app
