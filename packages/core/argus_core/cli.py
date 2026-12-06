"""Command line interface for the evidence workflow (DEVELOPMENT identity mode only).

    python -m argus_core.cli --data-dir DIR case-create --as USER --name N
    python -m argus_core.cli --data-dir DIR ingest --as USER --case ID --file PATH
    python -m argus_core.cli --data-dir DIR verify --as USER --evidence ID
    python -m argus_core.cli --data-dir DIR custody --as USER --evidence ID
    python -m argus_core.cli --data-dir DIR verify-chain --as USER [--evidence ID]
    python -m argus_core.cli --data-dir DIR cases|evidence-list|grant-access|revoke-access|members ...
    python -m argus_core.cli --data-dir DIR tools                      (integrated vs planned tools, availability)
    python -m argus_core.cli --data-dir DIR analyze --as USER --evidence ID [--tool exiftool]
    python -m argus_core.cli --data-dir DIR runs|observations --as USER --evidence ID | --run ID
    python -m argus_core.cli --data-dir DIR finding-create|finding-review|findings ...
    python -m argus_core.cli --data-dir DIR report --as USER --case ID --out DIR [--format json|pdf|both]

    Accounts and sessions (ARGUS_AUTH=session):
    ... bootstrap-admin --username U            first admin; only while no user exists; password from a secret source
    ... login --username U                      writes the session token to the session file (0600), never prints it
    ... logout | whoami | passwd                (passwd reads the old and the new password from secret sources)
    ... users | user-create --username U --role examiner|admin | user-role --subject S --role R
    ... user-disable|user-enable|user-revoke-sessions|user-reset-password --subject S

Secrets never travel on the command line. Password sources, in order: ARGUS_PASSWORD_FILE / ARGUS_OLD_PASSWORD_FILE /
ARGUS_NEW_PASSWORD_FILE (a file readable only by its owner), a line on stdin when stdin is not a terminal, or an
interactive no-echo prompt. The session token is read from ARGUS_SESSION_TOKEN or the session file
(ARGUS_SESSION_FILE, default ~/.config/argus/session; must be a regular file owned by you with no group/other access).

There is no `--actor`: the audit identity is derived from the authenticated principal. In session mode the identity is
the one behind the server-side session, `--as` is rejected, and nothing the caller supplies is trusted as identity.
Development identity mode (ARGUS_DEV_AUTH=1 plus ARGUS_DEV_IDENTITIES_FILE) trusts `--as` (it asserts, it does not
authenticate) and is refused when ARGUS_ENV=production (exit 2). Without either, every command fails with exit code 4.

Output is JSON on stdout. Exit codes: 0 ok, 2 integrity, validation, configuration or failed-analysis, 3 not found,
4 not authenticated, 5 permission denied (also: unknown or not-a-member), 6 tool unavailable.
"""
from __future__ import annotations

import argparse
import dataclasses
import getpass
import json
import os
import stat
import sys
from typing import Optional

from .auth import Authenticator, UnconfiguredAuthenticator
from .config import AuthSettings, Config
from .devauth import DevIdentityAuthenticator
from .errors import (ArgusError, AuthenticationError, AuthorizationError, ConfigError, NotFoundError,
                     ToolUnavailableError)
from .passwords import Argon2idHasher, Argon2Params, PasswordPolicy
from .service import EvidenceService
from .session_auth import PasswordSessionAuthenticator, TOKEN_LEN


def _out(obj) -> None:
    def plain(x):
        if dataclasses.is_dataclass(x) and not isinstance(x, type):
            return dataclasses.asdict(x)
        if isinstance(x, (list, tuple)):
            return [plain(i) for i in x]
        return x
    print(json.dumps(plain(obj), indent=2, sort_keys=True, ensure_ascii=False))


def _auth_factory(settings: AuthSettings, env: str):
    """Returns factory(repo) -> Authenticator for the configured mode (fail closed when nothing is configured)."""
    if settings.mode == "session":
        hasher = Argon2idHasher(Argon2Params(settings.argon2_memory_kib, settings.argon2_iterations,
                                             settings.argon2_lanes), production=(env != "development"))
        box = None
        if settings.mfa_key_file:
            from .mfa import SecretBox
            box = SecretBox.from_file(settings.mfa_key_file)     # ConfigError (fail closed) if unreadable, too open or malformed
        return lambda repo: PasswordSessionAuthenticator(repo, hasher=hasher, session_ttl_s=settings.session_ttl_s,
                                                         max_failures=settings.max_failures,
                                                         lockout_s=settings.lockout_s, mfa_box=box)
    if settings.mode == "dev":
        path = os.environ.get("ARGUS_DEV_IDENTITIES_FILE")
        if not path:
            raise ConfigError("ARGUS_DEV_AUTH=1 requires ARGUS_DEV_IDENTITIES_FILE")
        auth = DevIdentityAuthenticator.from_file(path, env)  # raises ConfigError in production
        print("WARNING: development identity mode: identities are asserted, NOT authenticated", file=sys.stderr)
        return lambda repo: auth
    return lambda repo: UnconfiguredAuthenticator()


def _private_file(path: str, what: str) -> str:
    """Reads a small secret file; refuses symlinks, non-regular files, foreign owners and group/other access."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as e:
        raise ConfigError(f"cannot open {what}: {e.strerror}") from e
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077 or st.st_size > 4096:
            raise ConfigError(f"{what} must be a regular file (<= 4 KiB) owned by you with no group/other access (chmod 600)")
        return os.read(fd, 4096).decode("utf-8")
    finally:
        os.close(fd)


def _secret(kind: str) -> str:
    """kind: password | old-password | new-password. Never taken from argv."""
    var = "ARGUS_" + kind.upper().replace("-", "_") + "_FILE"
    if os.environ.get(var):
        return _private_file(os.environ[var], var).rstrip("\r\n")
    if not sys.stdin.isatty():
        line = sys.stdin.readline()
        if not line:
            raise ConfigError(f"no {kind} supplied on stdin")
        return line.rstrip("\r\n")
    return getpass.getpass(f"{kind}: ")


def _session_file() -> str:
    return os.environ.get("ARGUS_SESSION_FILE") or os.path.join(os.path.expanduser("~"), ".config", "argus", "session")


def _read_token() -> str:
    tok = os.environ.get("ARGUS_SESSION_TOKEN")
    if tok:
        return tok.strip()
    path = _session_file()
    if not os.path.lexists(path):
        raise AuthenticationError("not logged in (no ARGUS_SESSION_TOKEN and no session file)")
    try:
        return _private_file(path, "session file").strip()
    except ConfigError as e:
        raise AuthenticationError(str(e)) from e


def _write_token(token: str) -> str:
    path = _session_file()
    d = os.path.dirname(path)
    os.makedirs(d, mode=0o700, exist_ok=True)
    tmp = f"{path}.{os.getpid()}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w") as f:
            f.write(token + "\n")
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return path


ACCOUNT_CMDS = {"bootstrap-admin", "login", "logout", "whoami", "passwd", "users", "user-create", "user-role",
                "user-disable", "user-enable", "user-revoke-sessions", "user-reset-password"}


def _subcommand(argv) -> Optional[str]:
    """The first non-option token before any engine-client command (global options such as --data-dir take a value)."""
    it = iter(argv)
    for tok in it:
        if tok == "--data-dir":
            next(it, None)
        elif not tok.startswith("-"):
            return tok
    return None


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if _subcommand(argv) in ("engine-submit", "engine-status", "engine-investigate"):
        try:
            from argus_client import cli as client_cli         # standalone package: argus_core itself contains no HTTP stack
        except ImportError:
            print(json.dumps({"error": "usage", "detail": "engine-submit/engine-status need the argus-client package: pip install packages/client"}),
                  file=sys.stderr)
            return 2
        return client_cli.main(argv[argv.index(_subcommand(argv)):])
    p = argparse.ArgumentParser(prog="argus-core")
    p.add_argument("--data-dir", help="development SQLite mode; omit to configure via ARGUS_* environment variables")
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--as", dest="as_user", help="username in the development identities file")
    sub = p.add_subparsers(dest="cmd", required=True)
    ba = sub.add_parser("bootstrap-admin"); ba.add_argument("--username", required=True)
    lg = sub.add_parser("login"); lg.add_argument("--username", required=True)
    sub.add_parser("logout", parents=[common]); sub.add_parser("whoami", parents=[common])
    sub.add_parser("passwd", parents=[common]); sub.add_parser("users", parents=[common])
    uc = sub.add_parser("user-create", parents=[common]); uc.add_argument("--username", required=True)
    uc.add_argument("--role", required=True, choices=["examiner", "admin", "service"])
    ur = sub.add_parser("user-role", parents=[common]); ur.add_argument("--subject", required=True)
    ur.add_argument("--role", required=True, choices=["examiner", "admin", "service"])
    for name in ("user-disable", "user-enable", "user-revoke-sessions", "user-reset-password"):
        x = sub.add_parser(name, parents=[common]); x.add_argument("--subject", required=True)
    c = sub.add_parser("case-create", parents=[common]); c.add_argument("--name", required=True)
    c.add_argument("--description", default="")
    i = sub.add_parser("ingest", parents=[common]); i.add_argument("--case", required=True); i.add_argument("--file", required=True)
    i.add_argument("--source-description", default="")
    i.add_argument("--declared-sha256"); i.add_argument("--max-bytes", type=int)
    v = sub.add_parser("verify", parents=[common]); v.add_argument("--evidence", required=True)
    cu = sub.add_parser("custody", parents=[common]); cu.add_argument("--evidence", required=True)
    vc = sub.add_parser("verify-chain", parents=[common]); vc.add_argument("--evidence")
    sub.add_parser("cases", parents=[common])
    el = sub.add_parser("evidence-list", parents=[common]); el.add_argument("--case", required=True)
    for name in ("grant-access", "revoke-access"):
        g = sub.add_parser(name, parents=[common]); g.add_argument("--case", required=True)
        g.add_argument("--subject", required=True, help="subject id of the user (not the username)")
    mb = sub.add_parser("members", parents=[common]); mb.add_argument("--case", required=True)
    sub.add_parser("tools", parents=[common])
    sub.add_parser("engine-agents", parents=[common]); sub.add_parser("engine-tools", parents=[common])
    er = sub.add_parser("engine-run", parents=[common]); er.add_argument("--max-requests", type=int, default=1)
    es = sub.add_parser("engine-serve", parents=[common]); es.add_argument("--max-requests", type=int, default=2); es.add_argument("--idle-poll", type=float, default=1.0)
    es.add_argument("--drain", type=float, default=30.0)
    an = sub.add_parser("analyze", parents=[common]); an.add_argument("--evidence", required=True)
    an.add_argument("--tool", default="exiftool")
    rn = sub.add_parser("runs", parents=[common]); rn.add_argument("--evidence", required=True)
    ob = sub.add_parser("observations", parents=[common]); ob.add_argument("--run", required=True)
    fc = sub.add_parser("finding-create", parents=[common]); fc.add_argument("--case", required=True)
    fc.add_argument("--title", required=True); fc.add_argument("--description", default="")
    fc.add_argument("--classification", required=True, choices=["observation", "hypothesis"])
    fc.add_argument("--observation", action="append", default=[], help="observation id (repeatable)")
    fr = sub.add_parser("finding-review", parents=[common]); fr.add_argument("--finding", required=True)
    fr.add_argument("--decision", required=True, choices=["confirmed", "rejected"]); fr.add_argument("--comment", default="")
    fl = sub.add_parser("findings", parents=[common]); fl.add_argument("--case", required=True)
    rp = sub.add_parser("report", parents=[common]); rp.add_argument("--case", required=True)
    rp.add_argument("--out", required=True, help="directory to write the report file(s) into")
    rp.add_argument("--format", choices=["json", "pdf", "both"], default="both")
    ce = sub.add_parser("case-export", parents=[common], help="signed export bundle of a case's records (ZIP; no evidence bytes)")
    ce.add_argument("--case", required=True); ce.add_argument("--out", required=True, help="file to create (never overwritten)")
    sub.add_parser("support-bundle", parents=[common], help="diagnostics without evidence, case content or secrets (admin); JSON on stdout")
    # `engine-submit` / `engine-status` are HTTP-API clients that live in the standalone `argus-client` package (argus_core has no network stack);
    # they are handed over BEFORE the database or the service is touched. Install it with `pip install packages/client` (docs/spec/ENGINE.md).
    a = p.parse_args(argv)
    try:
        cfg = None if a.data_dir else Config.from_env()  # configuration errors first, before any storage is touched
        env = os.environ.get("ARGUS_ENV", "development")
        settings = cfg.auth if cfg is not None else AuthSettings.from_env(os.environ, env)
        factory = _auth_factory(settings, env)
        if settings.mode == "session" and getattr(a, "as_user", None):
            raise ConfigError("--as is only valid in development identity mode; session mode never trusts a "
                              "caller-supplied identity")
        principal = None
        if settings.mode in ("none", "dev"):
            # Needs no repository: authenticate (or fail closed) BEFORE any storage or driver is touched.
            auth0 = factory(None)
            if a.cmd in ACCOUNT_CMDS and a.cmd != "whoami":
                raise ConfigError("account commands need ARGUS_AUTH=session")
            principal = auth0.authenticate({"username": getattr(a, "as_user", None) or ""})
            factory = lambda repo: auth0  # noqa: E731
        svc = EvidenceService.open(a.data_dir, factory) if cfg is None else EvidenceService.from_config(cfg, factory)
        if cfg is None and os.environ.get("ARGUS_EXPORT_SIGNING_KEY_FILE"):   # --data-dir mode: from_config is not used
            from .export import ExportSigner
            svc.export_signer = ExportSigner.from_file(os.environ["ARGUS_EXPORT_SIGNING_KEY_FILE"])
        auth = svc.authenticator
        if a.cmd in ACCOUNT_CMDS and not isinstance(auth, PasswordSessionAuthenticator) \
                and a.cmd not in ("whoami",):
            raise ConfigError("account commands need ARGUS_AUTH=session")
        if a.cmd == "bootstrap-admin":
            u = auth.bootstrap_admin(a.username, _secret("password"))
            _out({"subject_id": u.subject_id, "username": u.username, "roles": list(u.roles)})
            return 0
        if a.cmd == "login":
            from .session_auth import SecondFactorRequired
            pw = _secret("password")
            try:   # second factor: ARGUS_OTP (a code or recovery code), or a no-echo prompt on a terminal
                r = auth.login(a.username, pw, os.environ.get("ARGUS_OTP") or None)
            except SecondFactorRequired:
                if not sys.stdin.isatty():
                    raise AuthenticationError("this account needs a second factor: set ARGUS_OTP or run on a terminal") from None
                r = auth.login(a.username, pw, getpass.getpass("authenticator code: ").strip())
            _out({"session_file": _write_token(r.token), "expires_at": r.expires_at,
                  "username": r.principal.username, "roles": sorted(x.value for x in r.principal.roles)})
            return 0
        if principal is None:
            principal = auth.authenticate({"token": _read_token()})
        if a.cmd == "whoami":
            _out(svc.whoami(principal))
        elif a.cmd == "logout":
            svc.logout(principal)
            if not os.environ.get("ARGUS_SESSION_TOKEN") and os.path.lexists(_session_file()):
                os.unlink(_session_file())
            _out({"logged_out": True})
        elif a.cmd == "passwd":
            old = _secret("old-password")
            svc.change_password(principal, old, _secret("new-password"))
            if not os.environ.get("ARGUS_SESSION_TOKEN") and os.path.lexists(_session_file()):
                os.unlink(_session_file())
            _out({"password_changed": True, "note": "all sessions were revoked; log in again"})
        elif a.cmd == "users":
            _out(svc.list_users(principal))
        elif a.cmd == "user-create":
            _out(svc.create_user(principal, a.username, _secret("password"), a.role))
        elif a.cmd == "user-role":
            svc.set_user_role(principal, a.subject, a.role)
            _out({"subject_id": a.subject, "role": a.role})
        elif a.cmd in ("user-disable", "user-enable"):
            svc.set_user_disabled(principal, a.subject, a.cmd == "user-disable")
            _out({"subject_id": a.subject, "disabled": a.cmd == "user-disable"})
        elif a.cmd == "user-revoke-sessions":
            svc.revoke_user_sessions(principal, a.subject)
            _out({"subject_id": a.subject, "sessions": "revoked"})
        elif a.cmd == "user-reset-password":
            svc.reset_user_password(principal, a.subject, _secret("new-password"))
            _out({"subject_id": a.subject, "password": "reset", "sessions": "revoked"})
        elif a.cmd == "case-create":
            _out(svc.create_case(principal, a.name, a.description))
        elif a.cmd == "ingest":
            _out(svc.ingest(principal, a.case, a.file, source_description=a.source_description,
                            declared_sha256=a.declared_sha256, max_bytes=a.max_bytes))
        elif a.cmd == "verify":
            r = svc.verify(principal, a.evidence)
            _out(r)
            return 0 if r.result == "match" else 2
        elif a.cmd == "custody":
            _out([dataclasses.asdict(e) for e in svc.custody_log(principal, a.evidence)])
        elif a.cmd == "verify-chain":
            # with --evidence: that item's custody chain (custody.verify); without: the global audit chain (audit.verify, admin)
            reports = [svc.verify_custody_chain(principal, a.evidence) if a.evidence
                       else svc.verify_audit_chain(principal)]
            _out([dataclasses.asdict(r) for r in reports])
            return 0 if all(r.ok for r in reports) else 2
        elif a.cmd == "cases":
            _out(svc.list_cases(principal))
        elif a.cmd == "evidence-list":
            _out(svc.list_evidence(principal, a.case))
        elif a.cmd == "grant-access":
            svc.grant_case_access(principal, a.case, a.subject)
            _out({"case": a.case, "subject": a.subject, "access": "granted"})
        elif a.cmd == "revoke-access":
            svc.revoke_case_access(principal, a.case, a.subject)
            _out({"case": a.case, "subject": a.subject, "access": "revoked"})
        elif a.cmd == "members":
            _out(svc.case_members(principal, a.case))
        elif a.cmd == "tools":
            _out(svc.tool_status())
        elif a.cmd == "engine-agents":
            _out(svc.engine_list_agents(principal))
        elif a.cmd == "engine-tools":
            _out(svc.engine_list_tools(principal))
        elif a.cmd == "engine-serve":
            import signal
            import threading
            stop = threading.Event()
            for sig in (signal.SIGTERM, signal.SIGINT):
                signal.signal(sig, lambda *_: stop.set())           # graceful: drain, then release unfinished requests for the next runner
            _out(svc.engine_serve(principal, stop, max_requests=a.max_requests, idle_poll_s=a.idle_poll, drain_s=a.drain))
        elif a.cmd == "engine-run":
            done = svc.engine_run_pending(principal, a.max_requests)
            _out([{"id": r["id"], "status": r["status"]} for r in done])
            return 0 if all(r["status"] == "completed" for r in done) else 2
        elif a.cmd == "analyze":
            run = svc.run_analysis(principal, a.evidence, a.tool)
            _out(run)
            return 0 if run.status == "completed" else 2
        elif a.cmd == "runs":
            _out(svc.list_runs(principal, a.evidence))
        elif a.cmd == "observations":
            _out(svc.get_observations(principal, a.run))
        elif a.cmd == "finding-create":
            _out(svc.create_finding(principal, a.case, a.title, a.description, a.classification, a.observation))
        elif a.cmd == "finding-review":
            _out({"finding": a.finding, "status": svc.review_finding(principal, a.finding, a.decision, a.comment)})
        elif a.cmd == "findings":
            _out([{"finding": dataclasses.asdict(x["finding"]), "status": x["status"],
                   "reviews": [dataclasses.asdict(r) for r in x["reviews"]]} for x in svc.list_findings(principal, a.case)])
        elif a.cmd == "case-export":
            res = svc.export_case(principal, a.case)
            fd = os.open(a.out, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(res["bundle"])
            _out({"file": os.path.abspath(a.out), "manifest_sha256": res["manifest_sha256"], "fingerprint_sha256": res["fingerprint_sha256"]})
        elif a.cmd == "support-bundle":
            _out(svc.support_bundle(principal))
        elif a.cmd == "report":
            rec = svc.generate_report(principal, a.case)
            out_dir = os.path.abspath(a.out)
            os.makedirs(out_dir, exist_ok=True)
            written = []
            if a.format in ("json", "both"):
                path = os.path.join(out_dir, f"report-{rec.id}.json")
                with open(path, "x", encoding="utf-8") as f:
                    f.write(svc.get_report(principal, rec.id).content_json)
                written.append(path)
            if a.format in ("pdf", "both"):
                path = os.path.join(out_dir, f"report-{rec.id}.pdf")
                with open(path, "xb") as f:
                    f.write(svc.render_report_pdf(principal, rec.id))
                written.append(path)
            _out({"report_id": rec.id, "content_sha256": rec.content_sha256, "files": written})
        return 0
    except ToolUnavailableError as e:
        print(json.dumps({"error": "ToolUnavailableError", "detail": str(e)}), file=sys.stderr)
        return 6
    except AuthenticationError as e:
        print(json.dumps({"error": "AuthenticationError", "detail": str(e)}), file=sys.stderr)
        return 4
    except AuthorizationError as e:
        print(json.dumps({"error": "AuthorizationError", "detail": str(e)}), file=sys.stderr)
        return 5
    except NotFoundError as e:
        print(json.dumps({"error": "not_found", "detail": str(e)}), file=sys.stderr)
        return 3
    except ArgusError as e:
        print(json.dumps({"error": type(e).__name__, "detail": str(e)}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
