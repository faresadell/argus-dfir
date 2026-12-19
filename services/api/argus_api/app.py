"""ASGI application: security middleware + a generic dispatcher over the endpoint table."""
from __future__ import annotations

import logging
import os
import re
import tempfile
import threading
import time
import uuid
from pathlib import Path
from typing import Optional

from pydantic import ValidationError as PydanticValidationError
from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from argus_core.auth import Permission
from argus_core.licensing import LicenseError
from argus_core.errors import (ArgusError, AuthenticationError, AuthorizationError, EvidenceDisposedError, EvidenceIntegrityError,
                               NotFoundError, QueueFullError, QuotaExceededError, ToolUnavailableError, ValidationError)
from argus_core.store import write_owner_record
from argus_core.session_auth import PasswordSessionAuthenticator
from argus_core.errors import ConfigError

from .endpoints import ENDPOINTS, ApiError, Ctx, Endpoint
from .ratelimit import RateLimiter, client_ip
from .settings import ApiSettings

log = logging.getLogger("argus.api")
_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")  # never "." or ".." or a leading dot
_SHA256 = re.compile(r"^[0-9A-Fa-f]{64}$")
SECURITY_HEADERS = {
    "Cache-Control": "no-store", "Pragma": "no-cache", "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'", "Referrer-Policy": "no-referrer",
    "Cross-Origin-Resource-Policy": "same-origin", "X-Frame-Options": "DENY",
}


def error_response(status: int, code: str, message: str, rid: str, headers: Optional[dict] = None) -> JSONResponse:
    return JSONResponse({"error": {"code": code, "message": message, "request_id": rid}}, status_code=status,
                        headers=headers)


class Api:
    """Holds the service and the transport state. The only authentication it does is turning a bearer token into a
    Principal through the service's own session authenticator."""

    def __init__(self, service, settings: ApiSettings) -> None:
        if not isinstance(service.authenticator, PasswordSessionAuthenticator):
            raise ConfigError("the API requires ARGUS_AUTH=session: development identities assert, they do not "
                              "authenticate, and are never accepted over HTTP")
        self.svc, self.settings = service, settings
        self.limiter = RateLimiter()
        self.login_slots = threading.BoundedSemaphore(settings.max_concurrent_logins)
        if getattr(service, "inprocess_analysis", True):
            raise ConfigError("the API must not execute analysis tools: build the service with "
                              "inprocess_analysis=False and run an analysis worker (see docs/spec/WORKER.md)")
        self.endpoints = ENDPOINTS
        self.trusted = settings.trusted_networks()
        self.upload_dir = settings.upload_dir(service.store.root.parent)  # beside, never inside, the evidence store
        self.upload_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.upload_dir, 0o700)

    # ---- pieces -------------------------------------------------------------------------------------------------
    def limit(self, bucket: str, key: str, limit: int) -> None:
        retry = self.limiter.check(bucket, key, limit)
        if retry:
            raise ApiError(429, "rate_limited", "too many requests, slow down", {"Retry-After": str(retry)})

    async def authenticate(self, request: Request):
        h = request.headers.get("authorization", "")
        scheme, _, token = h.partition(" ")
        token = token.strip()
        if scheme.lower() != "bearer" or not token or len(token) > 256:
            raise ApiError(401, "authentication_required", "authentication required", {"WWW-Authenticate": "Bearer"})
        try:
            return await run_in_threadpool(self.svc.authenticator.authenticate, {"token": token})
        except AuthenticationError:
            raise ApiError(401, "authentication_required", "authentication required", {"WWW-Authenticate": "Bearer"})

    async def authenticate_endpoint(self, request: Request):
        h = request.headers.get("authorization", "")
        scheme, _, token = h.partition(" ")
        token = token.strip()
        if scheme.lower() != "bearer" or not token.startswith("aep_") or len(token) > 128:
            raise ApiError(401, "authentication_required", "endpoint authentication required", {"WWW-Authenticate": "Bearer"})
        try:
            return await run_in_threadpool(self.svc.authenticate_endpoint, token)
        except AuthenticationError:
            raise ApiError(401, "authentication_required", "endpoint authentication required", {"WWW-Authenticate": "Bearer"})

    async def read_json(self, request: Request, model):
        if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
            raise ApiError(415, "unsupported_media_type", "Content-Type must be application/json")
        cap = self.settings.max_json_bytes
        self._check_length(request, cap)
        chunks, total = [], 0
        async for c in request.stream():
            total += len(c)
            if total > cap:
                raise ApiError(413, "payload_too_large", "request body too large")
            chunks.append(c)
        try:
            return model.model_validate_json(b"".join(chunks))
        except PydanticValidationError as e:
            raise ApiError(422, "validation_error", "invalid request body: " + "; ".join(
                f"{'.'.join(str(x) for x in err['loc']) or 'body'}: {err['msg']}" for err in e.errors()[:10]))

    @staticmethod
    def _check_length(request: Request, cap: int) -> None:
        cl = request.headers.get("content-length")
        if cl is not None:
            if not cl.isdigit():
                raise ApiError(400, "bad_request", "invalid Content-Length")
            if int(cl) > cap:
                raise ApiError(413, "payload_too_large", "request body too large")

    async def spool_upload(self, request: Request) -> str:
        if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/octet-stream":
            raise ApiError(415, "unsupported_media_type", "Content-Type must be application/octet-stream")
        cap = self.svc.max_bytes
        self._check_length(request, cap)
        fd, path = tempfile.mkstemp(dir=self.upload_dir, prefix="up-")
        sidecar = Path(path + ".owner")
        try:
            write_owner_record(sidecar, {"kind": "api_upload_spool"})   # Phase 18: lets storecheck tell a live upload from the leftover of a killed API process
            total = 0
            with os.fdopen(fd, "wb") as f:
                async for c in request.stream():
                    total += len(c)
                    if total > cap:
                        raise ApiError(413, "payload_too_large", "upload exceeds the configured maximum")
                    await run_in_threadpool(f.write, c)
            return path
        except BaseException:
            for q in (path, str(sidecar)):
                try:
                    os.unlink(q)
                except OSError:
                    pass
            raise

    @staticmethod
    def parse_query(ep: Endpoint, request: Request) -> dict:
        allowed = {n for n, _ in ep.query}
        q: dict = {}
        for k in request.query_params.keys():
            vals = request.query_params.getlist(k)
            if k not in allowed or len(vals) != 1:
                raise ApiError(422, "validation_error", f"unknown or repeated query parameter: {k[:40]!r}")
            q[k] = vals[0]
        if "filename" in q and not (1 <= len(q["filename"]) <= 255):
            raise ApiError(422, "validation_error", "filename must be 1-255 characters")
        if "source_description" in q and len(q["source_description"]) > 2000:
            raise ApiError(422, "validation_error", "source_description too long")
        if "path" in q and not (2 <= len(q["path"]) <= 1024):
            raise ApiError(422, "validation_error", "path must be 2-1024 characters")
        if "mtime" in q and len(q["mtime"]) > 40:
            raise ApiError(422, "validation_error", "mtime too long")
        if "declared_sha256" in q and not _SHA256.match(q["declared_sha256"]):
            raise ApiError(422, "validation_error", "declared_sha256 must be 64 hex characters")
        fmts = ("json", "pdf", "html", "timesketch") if ep.op == "engine_report" else ("json", "pdf", "html")
        if "format" in q and q["format"] not in fmts:
            raise ApiError(422, "validation_error", f"format must be {', '.join(fmts)}")
        for name, lo, hi in (("limit", 1, 5000), ("offset", 0, 10**9)):
            if name in q:
                if not q[name].isdigit() or not lo <= int(q[name]) <= hi:
                    raise ApiError(422, "validation_error", f"{name} must be an integer {lo}..{hi}")
        return q

    # ---- dispatcher -------------------------------------------------------------------------------------------------
    async def dispatch(self, ep: Endpoint, request: Request) -> Response:
        st = request.state
        st.op = ep.op
        rid, ip = st.request_id, st.client_ip
        upload_path = None
        try:
            if ep.rate == "login":
                self.limit("login-ip", ip, self.settings.rate_login_ip_per_min)
            principal = None
            endpoint = None
            if ep.agent:
                endpoint = await self.authenticate_endpoint(request)
                st.actor = f"endpoint:{endpoint['id']}"
                self.limit("agent", endpoint["id"], self.settings.rate_agent_per_min)
            elif ep.auth:
                principal = await self.authenticate(request)
                st.actor = principal.actor_id
                if ep.rate == "sensitive":
                    self.limit("sensitive", principal.subject_id, self.settings.rate_sensitive_per_min)
            params = dict(request.path_params)
            for k, v in params.items():
                if not _ID.match(v):
                    raise ApiError(422, "validation_error", f"malformed identifier in path parameter {k!r}")
            query = self.parse_query(ep, request)
            if ep.precheck:  # refuse BEFORE reading a body or queueing work
                perm, kind, arg = ep.precheck
                await run_in_threadpool(self.svc.check_access, principal, perm, kind, params[arg])
            if ep.op == "evidence_upload" and "triage" in query:
                if query["triage"] != "full":
                    raise ApiError(422, "validation_error", "triage must be full or omitted")
                await run_in_threadpool(self.svc.check_access, principal, Permission.ENGINE_SUBMIT, "case", params["case_id"])
            body = await self.read_json(request, ep.body) if ep.body else None
            if ep.upload:
                upload_path = await self.spool_upload(request)
            ctx = Ctx(self, principal, params, query, body, upload_path, ip, endpoint)
            result = await run_in_threadpool(ep.handler, ctx)
            if isinstance(result, Response):
                return result
            if result is None:
                return Response(status_code=204)
            return JSONResponse(result, status_code=ep.status)
        except ApiError as e:
            return error_response(e.status, e.code, e.message, rid, e.headers)
        except ArgusError as e:
            return self._map(e, rid)
        except Exception as e:  # noqa: BLE001
            log.error("unhandled %s in op=%s rid=%s", type(e).__name__, ep.op, rid)  # type only: never the message
            return error_response(500, "internal_error", "internal error", rid)
        finally:
            if upload_path:
                for q in (upload_path, upload_path + ".owner"):
                    try:
                        os.unlink(q)
                    except OSError:
                        pass

    @staticmethod
    def _map(e: ArgusError, rid: str) -> JSONResponse:
        if isinstance(e, AuthenticationError):
            return error_response(401, "authentication_required", "authentication required", rid,
                                  {"WWW-Authenticate": "Bearer"})
        if isinstance(e, AuthorizationError):  # also "unknown id" and "not a member": indistinguishable by design
            return error_response(403, "access_denied", "access denied", rid)
        if isinstance(e, LicenseError):
            return error_response(402 if e.code in ("license_feature", "license_seats", "license_cases") else 403, e.code, str(e)[:300], rid)
        if isinstance(e, NotFoundError):
            return error_response(404, "not_found", "resource not found", rid)
        if isinstance(e, ValidationError):
            return error_response(422, "validation_error", str(e)[:300], rid)
        if isinstance(e, QuotaExceededError):
            return error_response(413, "payload_too_large", "upload exceeds the configured maximum", rid)
        if isinstance(e, EvidenceDisposedError):
            return error_response(410, "evidence_disposed", str(e)[:300], rid)
        if isinstance(e, EvidenceIntegrityError):
            return error_response(409, "integrity_failure", str(e)[:300], rid)
        if isinstance(e, QueueFullError):
            return error_response(503, "queue_full", "too many analyses are queued, retry later", rid, {"Retry-After": "30"})
        if isinstance(e, ToolUnavailableError):
            return error_response(503, "tool_unavailable", "the requested tool is not available on this server", rid)
        log.error("server-side %s rid=%s", type(e).__name__, rid)
        return error_response(500, "internal_error", "internal error", rid)


class SecurityMiddleware:
    """Host allow-list, client address, global rate limit, CORS, security headers, request id and a minimal access log
    (method, route name, status, duration, request id, actor: never headers, query strings or bodies)."""

    def __init__(self, app, api: Api) -> None:
        self.app, self.api = app, api
        self.s = api.settings

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            if scope["type"] == "websocket":
                await send({"type": "websocket.close", "code": 1008})
                return
            await self.app(scope, receive, send)  # lifespan
            return
        started = time.monotonic()
        rid = uuid.uuid4().hex
        hdr = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
        peer = (scope.get("client") or (None,))[0]
        ip = client_ip(peer, hdr.get("x-forwarded-for"), self.api.trusted)
        state = scope.setdefault("state", {})
        state.update(request_id=rid, client_ip=ip, op="-", actor="-")
        status_box = [0]
        origin = hdr.get("origin")
        cors_ok = bool(origin and origin in self.s.cors_origins)

        async def send_wrapped(msg):
            if msg["type"] == "http.response.start":
                status_box[0] = msg["status"]
                h = [(k, v) for k, v in msg.get("headers", []) if k.lower() not in (b"server",)]
                extra = dict(SECURITY_HEADERS)
                extra["X-Request-ID"] = rid
                if self.s.secure_transport:
                    extra["Strict-Transport-Security"] = "max-age=31536000"
                if cors_ok:
                    extra["Access-Control-Allow-Origin"] = origin
                    extra["Vary"] = "Origin"
                have = {k.lower() for k, _ in h}
                for k, v in extra.items():
                    if k.lower().encode() not in have:
                        h.append((k.encode(), v.encode()))
                msg = {**msg, "headers": h}
            await send(msg)

        async def respond(resp: Response):
            await resp(scope, receive, send_wrapped)

        host = hdr.get("host", "").lower()
        hostname = host[: host.index("]") + 1] if host.startswith("[") and "]" in host else host.rsplit(":", 1)[0] \
            if host.count(":") == 1 else host
        try:
            if hostname not in {h.lower() for h in self.s.allowed_hosts}:
                await respond(error_response(400, "invalid_host", "invalid Host header", rid))
            elif scope["method"] == "OPTIONS" and "access-control-request-method" in hdr:
                if cors_ok:
                    await respond(Response(status_code=204, headers={
                        "Access-Control-Allow-Origin": origin, "Vary": "Origin",
                        "Access-Control-Allow-Methods": "GET, POST, DELETE", "Access-Control-Max-Age": "600",
                        "Access-Control-Allow-Headers": "Authorization, Content-Type"}))
                else:
                    await respond(Response(status_code=204))  # no CORS headers: the browser blocks the request
            else:
                try:
                    self.api.limit("global-ip", ip, self.s.rate_global_ip_per_min)
                except ApiError as e:
                    await respond(error_response(e.status, e.code, e.message, rid, e.headers))
                else:
                    await self.app(scope, receive, send_wrapped)
        finally:
            log.info("method=%s op=%s status=%s ms=%d rid=%s actor=%s ip=%s", scope.get("method"), state.get("op"),
                     status_box[0], (time.monotonic() - started) * 1000, rid, state.get("actor"), ip)


def create_app(service, settings: Optional[ApiSettings] = None) -> Starlette:
    settings = settings or ApiSettings()
    api = Api(service, settings)

    def view_for(ep: Endpoint):
        async def view(request: Request):
            return await api.dispatch(ep, request)
        return view

    routes = []
    for ep in ENDPOINTS:
        if ep.op == "openapi" and not settings.expose_openapi:
            continue
        routes.append(Route(ep.path, view_for(ep), methods=[ep.method], name=ep.op))

    async def http_exc(request: Request, exc: HTTPException):
        rid = getattr(request.state, "request_id", "-")
        code = {404: "not_found", 405: "method_not_allowed"}.get(exc.status_code, "error")
        msg = {404: "resource not found", 405: "method not allowed"}.get(exc.status_code, "request failed")
        return error_response(exc.status_code, code, msg, rid, dict(exc.headers or {}))

    async def any_exc(request: Request, exc: Exception):
        return error_response(500, "internal_error", "internal error", getattr(request.state, "request_id", "-"))

    app = Starlette(routes=routes, exception_handlers={HTTPException: http_exc, Exception: any_exc})
    wrapped = SecurityMiddleware(app, api)
    wrapped.api = api  # type: ignore[attr-defined]  (tests and the server reach shutdown through it)
    return wrapped  # type: ignore[return-value]
