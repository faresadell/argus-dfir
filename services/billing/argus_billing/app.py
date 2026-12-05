"""HTTP endpoint for provider webhooks. One route per provider, a health check, nothing else: no listing, no admin API (operators
use the CLI on the vendor host). Bodies are capped at 1 MiB and read raw, because the signature covers the exact bytes."""
from __future__ import annotations

import logging
import time

from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from .provider import PayloadError, SignatureError

MAX_BODY = 1024 * 1024
log = logging.getLogger("argus.billing")


async def _read_capped(request: Request) -> bytes:
    declared = request.headers.get("content-length")
    if declared and (not declared.isdigit() or int(declared) > MAX_BODY):
        raise OverflowError
    buf = bytearray()
    async for chunk in request.stream():
        buf += chunk
        if len(buf) > MAX_BODY:
            raise OverflowError
    return bytes(buf)


def create_app(provider, billing, clock=time.time) -> Starlette:
    async def webhook(request: Request):
        try:
            body = await _read_capped(request)
        except OverflowError:
            return JSONResponse({"error": "body too large"}, status_code=413)
        try:
            ev = provider.parse(request.headers, body, clock())
        except SignatureError as e:
            log.warning("rejected %s webhook: %s", provider.name, e)        # the reason only; never the header or body
            return JSONResponse({"error": "invalid signature"}, status_code=401)
        except PayloadError as e:
            log.error("unreadable %s webhook: %s", provider.name, e)
            return JSONResponse({"error": "unreadable event"}, status_code=400)
        try:
            result = await run_in_threadpool(billing.handle, ev, body)
        except Exception:  # noqa: BLE001 - the provider retries a 5xx; the event was not recorded
            log.exception("failed to process %s event %s", provider.name, ev.event_id)
            return JSONResponse({"error": "processing failed"}, status_code=500)
        log.info("%s event %s (%s): %s", provider.name, ev.event_id, ev.event_type, result["outcome"])
        return JSONResponse({"outcome": result["outcome"]})

    async def health(_request: Request):
        return JSONResponse({"status": "ok"})

    return Starlette(routes=[Route(f"/webhooks/{provider.name}", webhook, methods=["POST"]), Route("/healthz", health, methods=["GET"])])
