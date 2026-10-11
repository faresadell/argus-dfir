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

There is no `--actor`: the audit identity is derived from the authenticated principal.
Real authentication is NOT implemented. The only identity source is the development authenticator, enabled by
ARGUS_DEV_AUTH=1 plus ARGUS_DEV_IDENTITIES_FILE=<json file of users and roles>. It trusts `--as` (it asserts, it does
not authenticate) and is refused when ARGUS_ENV=production (exit 2). Without it every command fails with exit code 4.

Output is JSON on stdout. Exit codes: 0 ok, 2 integrity, validation, configuration or failed-analysis, 3 not found,
4 not authenticated, 5 permission denied (also: unknown or not-a-member), 6 tool unavailable.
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
from .errors import (ArgusError, AuthenticationError, AuthorizationError, ConfigError, NotFoundError,
                     ToolUnavailableError)
from .service import EvidenceService


def _out(obj) -> None:
    def plain(x):
        if dataclasses.is_dataclass(x) and not isinstance(x, type):
            return dataclasses.asdict(x)
        if isinstance(x, (list, tuple)):
            return [plain(i) for i in x]
        return x
    print(json.dumps(plain(obj), indent=2, sort_keys=True, ensure_ascii=False))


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
    sub.add_parser("cases", parents=[common])
    el = sub.add_parser("evidence-list", parents=[common]); el.add_argument("--case", required=True)
    for name in ("grant-access", "revoke-access"):
        g = sub.add_parser(name, parents=[common]); g.add_argument("--case", required=True)
        g.add_argument("--subject", required=True, help="subject id of the user (not the username)")
    mb = sub.add_parser("members", parents=[common]); mb.add_argument("--case", required=True)
    sub.add_parser("tools", parents=[common])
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
