"""Command line interface for the evidence workflow.

    python -m argus_core.cli --data-dir DIR case-create --name N --actor A
    python -m argus_core.cli --data-dir DIR ingest --case ID --file PATH --actor A
    python -m argus_core.cli --data-dir DIR verify --evidence ID --actor A
    python -m argus_core.cli --data-dir DIR custody --evidence ID
    python -m argus_core.cli --data-dir DIR verify-chain [--evidence ID]

Output is JSON on stdout. Exit codes: 0 ok, 2 integrity, validation or configuration failure, 3 not found.
"""
from __future__ import annotations

import argparse
import dataclasses
import json
import sys

from .errors import ArgusError, EvidenceIntegrityError, NotFoundError, QuotaExceededError, ValidationError
from .config import Config
from .service import EvidenceService


def _out(obj) -> None:
    print(json.dumps(dataclasses.asdict(obj) if dataclasses.is_dataclass(obj) else obj,
                     indent=2, sort_keys=True, ensure_ascii=False))


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="argus-core")
    p.add_argument("--data-dir", help="development SQLite mode; omit to configure via ARGUS_* environment variables")
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("case-create"); c.add_argument("--name", required=True); c.add_argument("--actor", required=True)
    c.add_argument("--description", default="")
    i = sub.add_parser("ingest"); i.add_argument("--case", required=True); i.add_argument("--file", required=True)
    i.add_argument("--actor", required=True); i.add_argument("--source-description", default="")
    i.add_argument("--declared-sha256"); i.add_argument("--max-bytes", type=int)
    v = sub.add_parser("verify"); v.add_argument("--evidence", required=True); v.add_argument("--actor", required=True)
    cu = sub.add_parser("custody"); cu.add_argument("--evidence", required=True)
    vc = sub.add_parser("verify-chain"); vc.add_argument("--evidence")
    a = p.parse_args(argv)

    try:
        svc = EvidenceService.open(a.data_dir) if a.data_dir else EvidenceService.from_config(Config.from_env())
        if a.cmd == "case-create":
            _out(svc.create_case(a.name, a.actor, a.description))
        elif a.cmd == "ingest":
            _out(svc.ingest(a.case, a.file, a.actor, source_description=a.source_description,
                            declared_sha256=a.declared_sha256, max_bytes=a.max_bytes))
        elif a.cmd == "verify":
            r = svc.verify(a.evidence, a.actor)
            _out(r)
            return 0 if r.result == "match" else 2
        elif a.cmd == "custody":
            _out([dataclasses.asdict(e) for e in svc.custody_log(a.evidence)])
        elif a.cmd == "verify-chain":
            reports = [svc.verify_audit_chain()]
            if a.evidence:
                reports.append(svc.verify_custody_chain(a.evidence))
            _out([dataclasses.asdict(r) for r in reports])
            return 0 if all(r.ok for r in reports) else 2
        return 0
    except NotFoundError as e:
        print(json.dumps({"error": "not_found", "detail": str(e)}), file=sys.stderr)
        return 3
    except (EvidenceIntegrityError, ValidationError, QuotaExceededError, ArgusError) as e:
        print(json.dumps({"error": type(e).__name__, "detail": str(e)}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
