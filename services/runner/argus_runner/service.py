"""`python -m argus_runner {check|serve|status}`.

Exit codes: 0 ok / clean stop | 1 unexpected failure (systemd restarts) | 2 invalid configuration (do NOT restart) | 3 `status`: degraded
| 4 service identity unusable or revoked (do NOT restart) | 5 service identity not permitted (do NOT restart) | 75 another runner already holds
this state directory (do NOT restart). `status` also uses 1 = not running / stale and 2 = starting or draining.

Trust model: the runner holds NO privilege of its own over cases. It logs in as a dedicated ARGUS account (password from a credential FILE, never from
the unit, the command line or the environment), needs `engine.submit` (the existing engine gate), and executes every request as ITS REQUESTER, whose
access is re-verified per attempt. The service account should be a member of no case. If that account is disabled, its sessions revoked or its role
changed, the runner drains, releases unfinished requests for the next runner and exits 4."""
from __future__ import annotations

import argparse
import fcntl
import json
import os
import signal
import socket
import stat
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Optional

from argus_core.auth import ROLE_PERMISSIONS, Permission
from argus_core.session_auth import PasswordSessionAuthenticator
from argus_core.cli import _auth_factory
from argus_core.config import Config
from argus_core.errors import AuthenticationError, AuthorizationError, ConfigError
from argus_core.licensing import LicenseError
from argus_core.service import EvidenceService

HEARTBEAT = "heartbeat.json"
LOCK = "runner.lock"
DEFAULT_MAX_AGE_S = 30.0
LICENCE_RETRY_S = 15.0


def _licence_retry_s() -> float:
    try:
        return min(300.0, max(0.1, float(os.environ.get("ARGUS_RUNNER_LICENCE_RETRY_S", LICENCE_RETRY_S))))
    except ValueError:
        return LICENCE_RETRY_S


# ---- logging (journald: stderr lines, syslog priority prefix when attached to the journal; never any secret) -------------------------------------
def log(level: str, event: str, **kv: Any) -> None:
    prio = {"error": 3, "warning": 4, "info": 6}.get(level, 6)
    line = json.dumps({"event": event, **kv}, sort_keys=True, default=str)
    print((f"<{prio}>" if os.environ.get("JOURNAL_STREAM") else "") + line, file=sys.stderr, flush=True)


# ---- configuration ---------------------------------------------------------------------------------------------------------------------------
@dataclass(frozen=True)
class Settings:
    config: Config
    username: str
    password_file: Path
    state_dir: Path
    max_requests: int
    idle_poll_s: float
    drain_s: float
    lease_s: float


def _problem_free_float(env: Mapping[str, str], name: str, default: float, lo: float, hi: float, problems: list) -> float:
    raw = env.get(name)
    if raw is None:
        return default
    try:
        v = float(raw)
    except ValueError:
        problems.append(f"{name} must be a number")
        return default
    if not lo <= v <= hi:
        problems.append(f"{name} must be {lo}..{hi}")
    return v


def load_settings(env: Optional[Mapping[str, str]] = None) -> Settings:
    """Validates EVERYTHING that can be validated without touching the database; raises ConfigError listing every problem at once."""
    e = os.environ if env is None else env
    problems: list = []
    cfg: Optional[Config] = None
    try:
        cfg = Config.from_env(e)
        if cfg.auth.mode != "session":
            problems.append("the runner requires ARGUS_AUTH=session (it never runs with development or disabled authentication)")
    except ConfigError as ex:
        problems.append(str(ex))
    user = (e.get("ARGUS_RUNNER_USERNAME") or "").strip()
    if not user:
        problems.append("ARGUS_RUNNER_USERNAME is required (a dedicated service account)")
    pw_path = e.get("ARGUS_RUNNER_PASSWORD_FILE") or ""
    if "ARGUS_RUNNER_PASSWORD" in e:
        problems.append("ARGUS_RUNNER_PASSWORD is not supported: use ARGUS_RUNNER_PASSWORD_FILE (a credential file)")
    if not pw_path:
        problems.append("ARGUS_RUNNER_PASSWORD_FILE is required")
    else:
        try:
            st = os.stat(pw_path)
            if not stat.S_ISREG(st.st_mode):
                problems.append("ARGUS_RUNNER_PASSWORD_FILE is not a regular file")
            elif st.st_mode & 0o077:
                problems.append("ARGUS_RUNNER_PASSWORD_FILE must not be readable or writable by group/other (mode 0400/0600)")
            elif st.st_uid not in (os.geteuid(), 0):
                problems.append("ARGUS_RUNNER_PASSWORD_FILE must be owned by the service user (or root)")
        except OSError as ex:
            problems.append(f"cannot stat ARGUS_RUNNER_PASSWORD_FILE: {ex.strerror}")
    sd = e.get("ARGUS_RUNNER_STATE_DIR") or (e.get("RUNTIME_DIRECTORY") or "").split(":")[0]
    if not sd:
        problems.append("ARGUS_RUNNER_STATE_DIR (or systemd RuntimeDirectory=) is required")
    else:
        try:
            st = os.stat(sd)
            if not stat.S_ISDIR(st.st_mode):
                problems.append("the runner state directory is not a directory")
            elif st.st_mode & 0o022:
                problems.append("the runner state directory must not be group/other writable")
            elif not os.access(sd, os.W_OK | os.X_OK):
                problems.append("the runner state directory is not writable by this user")
        except OSError as ex:
            problems.append(f"cannot stat the runner state directory: {ex.strerror}")
    maxr = int(_problem_free_float(e, "ARGUS_RUNNER_MAX_REQUESTS", 2, 1, 8, problems))
    idle = _problem_free_float(e, "ARGUS_RUNNER_IDLE_POLL_S", 1.0, 0.1, 10.0, problems)
    drain = _problem_free_float(e, "ARGUS_RUNNER_DRAIN_S", 30.0, 0.0, 60.0, problems)
    lease = _problem_free_float(e, "ARGUS_RUNNER_LEASE_S", 60.0, 5.0, 600.0, problems)
    if problems or cfg is None:
        raise ConfigError("; ".join(problems))
    return Settings(cfg, user, Path(pw_path), Path(sd), maxr, idle, drain, lease)


# ---- one runner per state directory ----------------------------------------------------------------------------------------------------------
class AlreadyRunning(Exception):
    pass


def acquire_lock(state_dir: Path):
    """The lease model already makes several runners SAFE (a request is claimed by exactly one); this lock only prevents an ACCIDENTAL second runner
    from sharing one heartbeat/state directory (and silently double-using the host). The kernel drops it when the process dies, also on SIGKILL."""
    fd = os.open(state_dir / LOCK, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(fd)
        raise AlreadyRunning("another runner holds this state directory")
    os.ftruncate(fd, 0)
    os.write(fd, f"{os.getpid()}\n".encode())
    return fd


# ---- systemd notification (AF_UNIX datagram; absent outside systemd) -----------------------------------------------------------------------------
def notify(msg: str) -> bool:
    path = os.environ.get("NOTIFY_SOCKET")
    if not path or path[0] not in "/@":
        return False
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM | socket.SOCK_CLOEXEC) as s:
            s.connect("\0" + path[1:] if path[0] == "@" else path)
            s.sendall(msg.encode())
        return True
    except OSError:
        return False


# ---- heartbeat / status ----------------------------------------------------------------------------------------------------------------------
def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Heartbeat:
    def __init__(self, state_dir: Path, **fixed: Any) -> None:
        self.path, self.fixed, self._last, self._last_state = Path(state_dir) / HEARTBEAT, fixed, 0.0, None

    def write(self, state: str, **kv: Any) -> None:
        sig = (state, json.dumps(kv, sort_keys=True, default=str))
        if sig == self._last_state and time.monotonic() - self._last < 1.0:
            return                                                             # throttle: an unchanged state is rewritten at most once per second
        self._last, self._last_state = time.monotonic(), sig
        doc = {"schema": 1, "pid": os.getpid(), "state": state, "updated_at": _now(), **self.fixed, **kv}
        fd, tmp = tempfile.mkstemp(dir=self.path.parent, prefix=".hb-")
        try:
            with os.fdopen(fd, "w") as f:
                json.dump(doc, f, sort_keys=True)
            os.chmod(tmp, 0o644)                                               # readable by monitoring users; contains no secret
            os.replace(tmp, self.path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    def clear(self) -> None:
        try:
            self.path.unlink()
        except FileNotFoundError:
            pass


def read_status(state_dir: Path, max_age_s: float = DEFAULT_MAX_AGE_S) -> tuple:
    """(exit_code, document). Reports what the heartbeat of a LIVE process says; never guesses health from a missing or stale file."""
    p = Path(state_dir) / HEARTBEAT
    try:
        hb = json.loads(p.read_text())
    except FileNotFoundError:
        return 1, {"status": "not_running", "reason": "no heartbeat file"}
    except (OSError, ValueError):
        return 1, {"status": "unknown", "reason": "heartbeat file unreadable"}
    pid = hb.get("pid")
    try:
        os.kill(int(pid), 0)
    except ProcessLookupError:
        return 1, {"status": "not_running", "reason": "heartbeat belongs to a process that is gone", "last": hb}
    except (PermissionError, TypeError, ValueError) as ex:
        if not isinstance(ex, PermissionError):
            return 1, {"status": "unknown", "reason": "heartbeat has no valid pid"}
    try:
        age = (datetime.now(timezone.utc) - datetime.fromisoformat(hb["updated_at"])).total_seconds()
    except (KeyError, ValueError):
        return 1, {"status": "unknown", "reason": "heartbeat has no valid timestamp"}
    if age > max_age_s:
        return 1, {"status": "stale", "reason": f"heartbeat is {age:.0f}s old (limit {max_age_s:.0f}s): the runner loop is not progressing", "last": hb}
    st = hb.get("state")
    if st == "serving":
        return 0, {"status": "healthy", "last": hb}
    if st == "degraded":
        return 3, {"status": "degraded", "reason": f"cannot claim requests ({hb.get('last_claim_error')}); the process is alive and retrying", "last": hb}
    if st == "waiting_for_licence":
        return 3, {"status": "degraded", "reason": "the instance is read-only (no valid licence); the runner takes no work until one is installed",
                   "last": hb}
    if st in ("starting", "draining"):
        return 2, {"status": st, "last": hb}
    return 1, {"status": "unknown", "reason": f"unexpected state {st!r}", "last": hb}


# ---- the service identity ------------------------------------------------------------------------------------------------------------------------
class ServiceIdentity:
    """Logs in with the credential file, renews the session before it expires, and tells the runner when the identity is gone."""
    def __init__(self, auth: PasswordSessionAuthenticator, username: str, password_file: Path) -> None:
        self.auth, self.username, self.password_file = auth, username, password_file
        self.principal = None
        self.expires: Optional[datetime] = None
        self.issued: Optional[datetime] = None

    def login(self) -> None:
        pw = self.password_file.read_text().rstrip("\r\n")
        r = self.auth.login(self.username, pw)
        old, self.principal = self.principal, r.principal
        self.expires = datetime.fromisoformat(r.expires_at)
        self.issued = datetime.now(timezone.utc)
        if old is not None:
            try:
                self.auth.logout(old)
            except Exception:                                                   # noqa: BLE001 - the old session simply expires
                pass

    def guard(self) -> Optional[str]:
        """None while the identity is usable; otherwise the reason the runner must stop."""
        if self.principal is None or not self.auth.is_current(self.principal):
            return "the service account session is no longer valid (disabled, revoked, expired or its role changed)"
        left = (self.expires - datetime.now(timezone.utc)).total_seconds()
        life = max(1.0, (self.expires - self.issued).total_seconds())
        if left < 0.25 * life:
            try:
                self.login()
            except Exception as ex:                                             # noqa: BLE001
                return f"the service account could not log in again ({type(ex).__name__})"
        return None

    def close(self) -> None:
        if self.principal is not None:
            try:
                self.auth.logout(self.principal)
            except Exception:                                                   # noqa: BLE001
                pass


def _open(settings: Settings):
    cfg = settings.config
    factory = _auth_factory(cfg.auth, cfg.env)
    svc = EvidenceService.from_config(cfg, factory)
    auth = svc.authenticator
    if not isinstance(auth, PasswordSessionAuthenticator):
        raise ConfigError("the configured authenticator is not the password/session authenticator")
    ident = ServiceIdentity(auth, settings.username, settings.password_file)
    ident.login()
    if not any(Permission.ENGINE_SUBMIT in ROLE_PERMISSIONS[r] for r in ident.principal.roles):
        ident.close()
        raise AuthorizationError("the service account does not hold engine.submit")
    return svc, ident


# ---- commands --------------------------------------------------------------------------------------------------------------------------------
def cmd_check(env: Optional[Mapping[str, str]] = None) -> int:
    """Everything `serve` needs, WITHOUT claiming a request: configuration, database reachability, service login, permission, engine tool state."""
    s = load_settings(env)
    svc, ident = _open(s)
    try:
        tools = svc.engine_list_tools(ident.principal)
        out = {"ok": True, "backend": s.config.backend, "env": s.config.env, "service_account": s.username,
               "max_requests": s.max_requests, "tools": {t["id"]: t["availability"] for t in tools}}
        print(json.dumps(out, sort_keys=True, default=str))
        return 0
    finally:
        ident.close()


def cmd_serve(env: Optional[Mapping[str, str]] = None, stop: Optional[threading.Event] = None, install_signals: bool = True) -> int:
    s = load_settings(env)
    try:
        lock_fd = acquire_lock(s.state_dir)
    except AlreadyRunning as ex:
        log("error", "already_running", detail=str(ex))
        return 75
    stop = stop or threading.Event()
    hb = Heartbeat(s.state_dir, started_at=_now(), service_account=s.username, max_requests=s.max_requests)
    hb.write("starting")
    ident = None
    try:
        svc, ident = _open(s)
        if install_signals:
            def _term(signum, _frame):
                log("info", "stop_requested", signal=signal.Signals(signum).name)
                notify("STOPPING=1")
                stop.set()
            signal.signal(signal.SIGTERM, _term)
            signal.signal(signal.SIGINT, _term)
        ready = {"sent": False}

        def on_tick(state: dict) -> None:
            hb.write(state["state"], in_flight=state["in_flight"], claimed=state["claimed"], errors=state["errors"],
                     claim_errors=state["claim_errors"], consecutive_claim_errors=state["consecutive_claim_errors"],
                     last_claim_error=state["last_claim_error"])
            if state["state"] == "serving" and not ready["sent"]:
                ready["sent"] = True
                notify("READY=1\nSTATUS=serving")
                log("info", "ready", max_requests=s.max_requests, backend=s.config.backend)
            if state["state"] != "draining":
                notify("WATCHDOG=1")
            if state["state"] == "degraded":
                log("warning", "claim_failed", error=state["last_claim_error"], consecutive=state["consecutive_claim_errors"])

        log("info", "starting", backend=s.config.backend, env=s.config.env, service_account=s.username)
        waiting = False
        while True:
            try:
                stats = svc.engine_serve(ident.principal, stop, max_requests=s.max_requests, idle_poll_s=s.idle_poll_s, drain_s=s.drain_s,
                                         on_tick=on_tick, guard=ident.guard, guard_interval_s=min(30.0, max(1.0, s.idle_poll_s * 5)),
                                         lease_s=s.lease_s)
                break
            except LicenseError as ex:
                # Engine work is licensed. A read-only instance (no licence yet, or expired) is a state to wait out, not a crash: the
                # runner holds no request, keeps its heartbeat, and resumes by itself once a licence is installed.
                if not waiting:
                    log("warning", "waiting_for_licence", detail=str(ex))
                    waiting = True
                hb.write("waiting_for_licence")
                notify("WATCHDOG=1\nSTATUS=waiting for a licence")
                if stop.wait(_licence_retry_s()):
                    stats = {"claimed": 0, "stopped_by": None}
                    break
                reason = ident.guard()
                if reason:
                    stats = {"claimed": 0, "stopped_by": reason}
                    break
        log("info", "stopped", **stats)
        return 4 if stats.get("stopped_by") else 0
    except AuthenticationError as ex:
        log("error", "service_login_failed", detail=type(ex).__name__)
        return 4
    except AuthorizationError as ex:
        log("error", "service_not_permitted", detail=str(ex))
        return 5
    finally:
        if ident is not None:
            ident.close()
        hb.clear()
        os.close(lock_fd)


def main(argv: Optional[list] = None) -> int:
    p = argparse.ArgumentParser(prog="argus_runner", description="ARGUS engine runner service (see docs/spec/ENGINE.md, 'Running as a service').")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("check", help="validate configuration, database, service login and permission without claiming any request")
    sub.add_parser("serve", help="run the persistent runner (SIGTERM = graceful drain)")
    st = sub.add_parser("status", help="readiness from the live heartbeat: 0 healthy, 3 degraded, 2 starting/draining, 1 not running/stale")
    st.add_argument("--max-age", type=float, default=DEFAULT_MAX_AGE_S)
    a = p.parse_args(argv)
    try:
        if a.cmd == "status":
            s = os.environ.get("ARGUS_RUNNER_STATE_DIR") or (os.environ.get("RUNTIME_DIRECTORY") or "").split(":")[0]
            if not s:
                print(json.dumps({"error": "usage", "detail": "set ARGUS_RUNNER_STATE_DIR (or RUNTIME_DIRECTORY)"}), file=sys.stderr)
                return 2
            code, doc = read_status(Path(s), a.max_age)
            print(json.dumps(doc, sort_keys=True))
            return code
        return cmd_check() if a.cmd == "check" else cmd_serve()
    except ConfigError as ex:
        log("error", "invalid_configuration", detail=str(ex))
        return 2
    except AuthenticationError as ex:
        log("error", "service_login_failed", detail=type(ex).__name__)
        return 4
    except AuthorizationError as ex:
        log("error", "service_not_permitted", detail=str(ex))
        return 5
