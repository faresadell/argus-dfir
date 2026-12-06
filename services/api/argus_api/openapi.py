"""Builds the OpenAPI 3.1 document from the SAME endpoint table and models that serve requests, so the contract cannot
drift from the implementation (tests/api checks every route is documented and every documented route exists)."""
from __future__ import annotations

import re

from . import API_VERSION
from . import schemas as S

ERRORS = {"401": "authentication required or session invalid/expired/revoked",
          "403": "access denied (role, case membership, or unknown id: deliberately indistinguishable)",
          "404": "resource not found", "413": "payload too large", "415": "unsupported media type",
          "422": "validation error", "429": "rate limited (see Retry-After)", "500": "internal error"}
_PARAM = re.compile(r"\{([a-z_]+)\}")


def _ref(name: str) -> dict:
    return {"$ref": f"#/components/schemas/{name}"}


def build_openapi(endpoints, settings) -> dict:
    schemas: dict = {}
    models = {m for ep in endpoints for m in (ep.body, ep.response) if m} | {S.ErrorOut}
    for m in sorted(models, key=lambda x: x.__name__):
        js = m.model_json_schema(ref_template="#/components/schemas/{model}", mode="serialization"
                                 if m.__name__.endswith(("Out", "Page")) else "validation")
        for k, v in js.pop("$defs", {}).items():
            schemas[k] = v
        schemas[m.__name__] = js
    paths: dict = {}
    for ep in endpoints:
        if ep.op == "openapi" and not settings.expose_openapi:
            continue
        op: dict = {"operationId": ep.op, "summary": ep.summary, "tags": [ep.tag], "responses": {}}
        if ep.description:
            op["description"] = ep.description
        params = [{"name": n, "in": "path", "required": True,
                   "schema": {"type": "string", "pattern": "^[A-Za-z0-9._-]{1,128}$"}}
                  for n in _PARAM.findall(ep.path)]
        params += [{"name": n, "in": "query", "required": False, "description": d, "schema": {"type": "string"}}
                   for n, d in ep.query]
        if params:
            op["parameters"] = params
        if ep.agent:
            op["security"] = [{"endpointCredential": []}]
        elif ep.auth:
            op["security"] = [{"bearerAuth": []}]
        else:
            op["security"] = []
        if ep.body:
            op["requestBody"] = {"required": True, "content": {"application/json": {"schema": _ref(ep.body.__name__)}}}
        if ep.upload:
            op["requestBody"] = {"required": True, "description": "the evidence bytes",
                                 "content": {"application/octet-stream": {"schema": {"type": "string",
                                                                                      "format": "binary"}}}}
        ok = {"description": "success"}
        if ep.download:
            ok["content"] = {mt: {"schema": {"type": "string", "format": "binary"}, "description": d}
                             for mt, d in ep.download.items()}
        elif ep.response:
            sch = _ref(ep.response.__name__)
            ok["content"] = {"application/json": {"schema": {"type": "array", "items": sch} if ep.is_list else sch}}
        op["responses"][str(ep.status)] = ok if ep.status != 204 else {"description": "success, no content"}
        for code, d in ERRORS.items():
            if code in ("401", "403") and not (ep.auth or ep.agent):
                continue
            if code == "415" and not (ep.body or ep.upload):
                continue
            op["responses"][code] = {"description": d, "content": {"application/json": {"schema": _ref("ErrorOut")}}}
        if ep.rate:
            op["x-rate-limited"] = ep.rate
        paths.setdefault(ep.path, {})[ep.method.lower()] = op
    return {"openapi": "3.1.0",
            "info": {"title": "ARGUS DFIR API", "version": API_VERSION,
                     "description": "Versioned HTTP API over the ARGUS evidence/analysis services. Authentication: "
                                    "bearer session token from POST /v1/auth/login. No cookies are used (no CSRF "
                                    "surface). Error body: {error:{code,message,request_id}}."},
            "paths": paths,
            "components": {"securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"},
                                               "endpointCredential": {"type": "http", "scheme": "bearer",
                                                                      "description": "endpoint credential (aep_...) issued once by POST /v1/agent/enroll"}},
                           "schemas": schemas}}
