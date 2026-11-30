"""`engine-submit` / `engine-status`: a thin client of the AUTHENTICATED HTTP API (it never opens the database or the service).

Exit codes (aligned with the rest of the CLI: 2 invalid input, 3 not found, 4 authentication, 5 authorization):
  0 ok | 2 invalid input / usage / request rejected as invalid | 3 not found | 4 not authenticated | 5 not authorized
  7 the server is saturated or unavailable (nothing was queued) | 8 cannot reach the API | 1 unexpected server answer
The session token comes from ARGUS_SESSION_TOKEN or the private session file written by `login`; it is never printed and never accepted on the command line.
A request is reported as queued ONLY when the server answered 202 with a request id; what is printed is the server's own state."""
from __future__ import annotations

import ipaddress
import json
import os
import stat
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Optional

TERMINAL = ("completed", "failed", "cancelled")
MAX_BODY = 5 * 1024 * 1024
MAX_WAIT_S = 3600


class CliError(Exception):
    def __init__(self, code: int, error: str, detail: str, **extra: Any) -> None:
        super().__init__(detail)
        self.code, self.error, self.detail, self.extra = code, error, detail, extra


def _loopback(host: str) -> bool:
    if host in ("localhost",):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def api_base(arg: Optional[str]) -> str:
    url = (arg or os.environ.get("ARGUS_API_URL") or "").strip().rstrip("/")
    if not url:
        raise CliError(2, "usage", "no API URL: pass --api-url or set ARGUS_API_URL")
    u = urllib.parse.urlsplit(url)
    if u.scheme not in ("http", "https") or not u.hostname or u.username or u.password or u.query or u.fragment:
        raise CliError(2, "usage", "the API URL must be http(s)://host[:port] with no credentials, query or fragment")
    if u.scheme == "http" and not _loopback(u.hostname) and os.environ.get("ARGUS_ALLOW_HTTP") != "1":
        raise CliError(2, "usage", "refusing to send a session token over cleartext http to a non-loopback host (use https, or set ARGUS_ALLOW_HTTP=1 knowingly)")
    return url


class Api:
    def __init__(self, base: str, token: str, timeout: float) -> None:
        self.base, self._token, self.timeout = base, token, timeout

    def call(self, method: str, path: str, body: Optional[dict] = None) -> tuple:
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(self.base + path, data=data, method=method)
        req.add_header("Authorization", "Bearer " + self._token)
        req.add_header("Accept", "application/json")
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:                       # noqa: S310 - scheme validated in api_base
                return r.status, self._json(r.read(MAX_BODY + 1))
        except urllib.error.HTTPError as e:
            return e.code, self._json(e.read(MAX_BODY + 1))
        except (urllib.error.URLError, OSError, TimeoutError) as e:
            raise CliError(8, "connection_failed", f"cannot reach the API at {self.base}: {getattr(e, 'reason', e)}"[:300])

    @staticmethod
    def _json(raw: bytes) -> Any:
        if len(raw) > MAX_BODY:
            raise CliError(1, "bad_response", "the server answer is too large")
        try:
            return json.loads(raw.decode("utf-8")) if raw else None
        except ValueError:
            raise CliError(1, "bad_response", "the server did not answer with JSON")


def _server_error(status: int, body: Any, what: str) -> CliError:
    err = (body or {}).get("error", {}) if isinstance(body, dict) else {}
    msg = str(err.get("message") or "no detail")[:300]
    code = str(err.get("code") or "")
    rid = err.get("request_id")
    extra = {"http_status": status, "server_code": code, **({"server_request_id": rid} if rid else {})}
    if status == 401:
        return CliError(4, "not_authenticated", f"{what}: {msg} (log in again: argus-core login)", **extra)
    if status == 403:
        return CliError(5, "not_authorized", f"{what}: {msg} (the server does not distinguish 'forbidden' from 'unknown id')", **extra)
    if status == 404:
        return CliError(3, "not_found", f"{what}: {msg}", **extra)
    if status in (400, 413, 415, 422):
        return CliError(2, "invalid_request", f"{what}: {msg}", **extra)
    if status in (429, 503):
        return CliError(7, "saturated", f"{what}: the server is saturated or unavailable ({msg}); NOTHING was queued", **extra)
    return CliError(1, "unexpected_response", f"{what}: HTTP {status}: {msg}", **extra)


def _session_file() -> str:
    return os.environ.get("ARGUS_SESSION_FILE") or os.path.join(os.path.expanduser("~"), ".config", "argus", "session")


def _read_private(path: str) -> str:
    """Reads the session file written by `argus-core login`: refuses symlinks, non-regular files, foreign owners and group/other access."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as e:
        raise CliError(4, "not_authenticated", f"cannot open the session file: {e.strerror}") from e
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077 or st.st_size > 4096:
            raise CliError(4, "not_authenticated", "the session file must be a regular file (<= 4 KiB) owned by you with no group/other access (chmod 600)")
        return os.read(fd, 4096).decode("utf-8").strip()
    finally:
        os.close(fd)


def _token() -> str:
    """The session token: ARGUS_SESSION_TOKEN, else the private session file (same sources as the service-level CLI). Never taken from argv."""
    tok = (os.environ.get("ARGUS_SESSION_TOKEN") or "").strip()
    if tok:
        return tok
    path = _session_file()
    if not os.path.lexists(path):
        raise CliError(4, "not_authenticated", "not logged in (no ARGUS_SESSION_TOKEN and no session file)")
    tok = _read_private(path)
    if not tok:
        raise CliError(4, "not_authenticated", "the session file is empty")
    return tok


def _pairs(items: list) -> dict:
    out: dict = {}
    for it in items or []:
        if "=" not in it:
            raise CliError(2, "usage", f"--input must be KEY=VALUE, got {it!r}")
        k, v = it.split("=", 1)
        try:
            out[k] = json.loads(v)                    # numbers/booleans/objects when valid JSON, otherwise the plain string
        except ValueError:
            out[k] = v
    return out


def build_request(a: Any) -> dict:
    if a.request:
        if a.capability or a.evidence or a.tool or a.permission or a.input:
            raise CliError(2, "usage", "--request cannot be combined with --capability/--evidence/--tool/--permission/--input")
        try:
            if a.request == "-":
                raw = sys.stdin.read(MAX_BODY + 1)
            else:
                with open(a.request, "r", encoding="utf-8") as fh:
                    raw = fh.read(MAX_BODY + 1)
        except OSError as e:
            raise CliError(2, "usage", f"cannot read the request file: {e.strerror}")
        if len(raw) > MAX_BODY:
            raise CliError(2, "usage", "the request file is too large")
        try:
            body = json.loads(raw)
        except ValueError as e:
            raise CliError(2, "invalid_input", f"the request is not valid JSON: {e}"[:300])
        if not isinstance(body, dict) or not isinstance(body.get("tasks"), list) or not body["tasks"]:
            raise CliError(2, "invalid_input", 'the request must be a JSON object with a non-empty "tasks" list (see docs/spec/ENGINE.md)')
        return body
    if not a.capability:
        raise CliError(2, "usage", "give --request FILE (or -) for a full task graph, or --capability CAP --evidence ID for a single task")
    inputs = _pairs(a.input)
    if a.evidence:
        inputs.setdefault("evidence_id", a.evidence[0])
    task: dict = {"node": a.node, "capability": a.capability, "inputs": inputs, "tools": list(a.tool or []), "permissions": list(a.permission or [])}
    if a.timeout_s is not None:
        task["timeout_s"] = a.timeout_s
    body = {"tasks": [task], "evidence_ids": list(a.evidence or [])}
    if a.authorize_intrusive:
        body.update(authorize_intrusive=True, authorization_reason=a.authorization_reason or "")
    return body


def submit(a: Any) -> dict:
    investigate = a.cmd == "engine-investigate"
    if investigate:
        ids = list(a.evidence or [])
        if not 1 <= len(ids) <= 5 or len(set(ids)) != len(ids) or any(not i.strip() or len(i) > 128 for i in ids):
            raise CliError(2, "invalid_input", "give 1..5 distinct --evidence ids")
        body, path = {"evidence_ids": ids}, "investigations"
    else:
        body, path = build_request(a), "requests"                # local validation first: nothing is sent for unreadable/invalid input
    api = Api(api_base(a.api_url), _token(), a.timeout)
    st, res = api.call("POST", f"/v1/cases/{urllib.parse.quote(a.case, safe='')}/engine/{path}", body)
    if st != 202 or not isinstance(res, dict) or not res.get("id"):
        if st in (200, 201, 202):
            raise CliError(1, "bad_response", f"unexpected answer (HTTP {st}); the request is NOT confirmed as queued")
        raise _server_error(st, res, "submit")
    plan = ({"plan": {"unplanned": res.get("plan", {}).get("unplanned", []), "task_count": res.get("plan", {}).get("task_count"),
                      "note": res.get("plan", {}).get("note")}} if investigate else {})
    return {"request_id": res["id"], "case_id": res.get("case_id"), "server_status": res.get("status"), "http_status": st, **plan,
            "tasks": [{"node": t.get("node"), "capability": t.get("capability"), "state": t.get("state")} for t in res.get("tasks", [])],
            "note": "recorded by the server; it is executed by the engine runner (argus-core engine-serve / engine-run). "
                    f"Check progress: argus-core engine-status --request {res['id']}"}


SKIP_CODES = ("condition_not_met", "dependency_skipped")


def _state(t: dict) -> dict:
    """A task the engine skipped (its branch does not apply to this evidence) is reported as `skipped` with the reason, never as an error or a success."""
    if t.get("state") == "cancelled" and t.get("error_code") in SKIP_CODES:
        return {"state": "skipped", "skip_reason": f"{t.get('error_code')}: {t.get('error_message')}"}
    return {"state": t.get("state"), **({"error": f"{t.get('error_code')}: {t.get('error_message')}"} if t.get("error_code") else {})}


def _summarise(req: dict, tasks: Optional[dict] = None) -> dict:
    res = req.get("result") or {}
    out = {"request_id": req["id"], "case_id": req.get("case_id"), "status": req.get("status"), "cancel_requested": req.get("cancel_requested"),
           "requested_at": req.get("requested_at"), "finished_at": req.get("finished_at"),
           "tasks": [{"node": t.get("node"), "capability": t.get("capability"), **_state(t), "agent": t.get("agent_id"),
                      "attempt": f"{t.get('attempt')}/{t.get('max_attempts')}", "depends_on": t.get("depends_on"),
                      **({"events": tasks[t["id"]]} if tasks and t.get("id") in tasks else {})} for t in req.get("tasks", [])],
           "warnings": res.get("warnings", []), "errors": res.get("errors", [])}
    if res:
        out["counts"] = res.get("counts")
    return out


def status(a: Any) -> dict:
    api = Api(api_base(a.api_url), _token(), a.timeout)
    path = f"/v1/engine/requests/{urllib.parse.quote(a.request_id, safe='')}"
    deadline = time.monotonic() + min(max(a.wait, 0.0), MAX_WAIT_S)
    delay = 0.5
    while True:
        st, req = api.call("GET", path)
        if st != 200 or not isinstance(req, dict) or "status" not in req:
            raise _server_error(st, req, "status")
        if req["status"] in TERMINAL or time.monotonic() >= deadline:
            break
        time.sleep(delay)
        delay = min(delay * 1.5, 5.0)
    events = None
    if a.events:
        events = {}
        for t in req.get("tasks", []):
            s2, td = api.call("GET", f"/v1/engine/tasks/{urllib.parse.quote(t['id'], safe='')}")
            if s2 != 200 or not isinstance(td, dict):
                raise _server_error(s2, td, "task events")
            events[t["id"]] = [e.get("event") for e in td.get("events", [])]
    out = _summarise(req, events)
    if req["status"] not in TERMINAL:
        out["note"] = "still " + str(req["status"]) + ("" if a.wait else " (use --wait SECONDS to wait)")
    if a.result:
        out["result"] = req.get("result") if req.get("result") is not None else None
        if req["status"] in TERMINAL and out["result"] is None:
            out["result_note"] = "the server holds no consolidated result for this request"
    return out


def run(a: Any) -> int:
    try:
        out = submit(a) if a.cmd in ("engine-submit", "engine-investigate") else status(a)
    except CliError as e:
        print(json.dumps({"error": e.error, "detail": e.detail, **e.extra}), file=sys.stderr)
        return e.code
    print(json.dumps(out, indent=2, sort_keys=True, default=str))
    return 0
