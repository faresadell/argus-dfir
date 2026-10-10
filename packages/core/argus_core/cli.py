"""Command line interface for the evidence workflow (DEVELOPMENT identity mode only).

    python -m argus_core.cli --data-dir DIR case-create --as USER --name N
    python -m argus_core.cli --data-dir DIR ingest --as USER --case ID --file PATH
    python -m argus_core.cli --data-dir DIR verify --as USER --evidence ID
    python -m argus_core.cli --data-dir DIR custody --as USER --evidence ID
    python -m argus_core.cli --data-dir DIR verify-chain --as USER [--evidence ID]

There is no `--actor`: the audit identity is derived from the authenticated principal.
Real authentication is NOT implemented. The only identity source is the development authenticator, enabled by
ARGUS_DEV_AUTH=1 plus ARGUS_DEV_IDENTITIES_FILE=<json file of users and roles>. It trusts `--as` (it asserts, it does
not authenticate) and is refused when ARGUS_ENV=production (exit 2). Without it every command fails with exit code 4.

Output is JSON on stdout. Exit codes: 0 ok, 2 integrity, validation or configuration failure, 3 not found,
4 not authenticated, 5 permission denied.
"""
from __future__ import annotations

import argparse
import dataclasses
import json
import os
import sys

from .auth import Authenticator, UnconfiguredAuthenticator
from .config import Config
from .devauth import DevIdentityAuthenticator
from .errors import (ArgusError, AuthenticationError, AuthorizationError, ConfigError, NotFoundError)
from .service import EvidenceService


def _out(obj) -> None:
    print(json.dumps(dataclasses.asdict(obj) if dataclasses.is_dataclass(obj) else obj,
                     indent=2, sort_keys=True, ensure_ascii=False))


def _authenticator() -> Authenticator:
    env = os.environ.get("ARGUS_ENV", "development")
    if os.environ.get("ARGUS_DEV_AUTH") != "1":
        return UnconfiguredAuthenticator()  # fail closed: nothing can authenticate
    path = os.environ.get("ARGUS_DEV_IDENTITIES_FILE")
    if not path:
        raise ConfigError("ARGUS_DEV_AUTH=1 requires ARGUS_DEV_IDENTITIES_FILE")
    auth = DevIdentityAuthenticator.from_file(path, env)  # raises ConfigError in production
    print("WARNING: development identity mode: identities are asserted, NOT authenticated", file=sys.stderr)
    return auth


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="argus-core")
    p.add_argument("--data-dir", help="development SQLite mode; omit to configure via ARGUS_* environment variables")
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--as", dest="as_user", help="username in the development identities file")
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("case-create", parents=[common]); c.add_argument("--name", required=True)
    c.add_argument("--description", default="")
    i = sub.add_parser("ingest", parents=[common]); i.add_argument("--case", required=True); i.add_argument("--file", required=True)
    i.add_argument("--source-description", default="")
    i.add_argument("--declared-sha256"); i.add_argument("--max-bytes", type=int)
    v = sub.add_parser("verify", parents=[common]); v.add_argument("--evidence", required=True)
    cu = sub.add_parser("custody", parents=[common]); cu.add_argument("--evidence", required=True)
    vc = sub.add_parser("verify-chain", parents=[common]); vc.add_argument("--evidence")
    a = p.parse_args(argv)

    try:
        cfg = None if a.data_dir else Config.from_env()  # configuration errors first, before any storage is touched
        auth = _authenticator()
        principal = auth.authenticate({"username": a.as_user or ""})
        svc = EvidenceService.open(a.data_dir, auth) if cfg is None else EvidenceService.from_config(cfg, auth)
        if a.cmd == "case-create":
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
        return 0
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
