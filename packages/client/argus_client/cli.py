"""Entry points of the standalone ARGUS client: `argus-engine submit|status`, and the aliases `argus-engine-submit` / `argus-engine-status`.
Stdlib only; it talks to the authenticated HTTP API and never opens a database. The same parser serves `argus-core engine-submit|engine-status`
(argus_core hands those two commands over to this package)."""
from __future__ import annotations

import argparse
import sys
from typing import Optional

from . import engine_cli


def add_parsers(sub: argparse._SubParsersAction) -> None:
    net = argparse.ArgumentParser(add_help=False)
    net.add_argument("--api-url", help="API base URL, e.g. https://argus.example:8443 (or ARGUS_API_URL)")
    net.add_argument("--timeout", type=float, default=15.0, help="per-HTTP-call timeout in seconds (default 15)")
    es_ = sub.add_parser("engine-submit", parents=[net], help="submit an investigation request to the engine through the API",
                         description="Submit an investigation request for a case through the authenticated API. Give a full task graph with --request FILE "
                                     "(or - for stdin), or one task with --capability/--evidence. The request is reported as queued only when the server "
                                     "confirms it. Needs a session (argus-core login) in ARGUS_AUTH=session deployments.")
    es_.add_argument("--case", required=True)
    es_.add_argument("--request", metavar="FILE", help="JSON: {tasks:[...], evidence_ids:[...], ...} (docs/spec/ENGINE.md); - reads stdin")
    es_.add_argument("--capability", help="single-task shortcut: the capability to run (see `engine-agents`)")
    es_.add_argument("--evidence", action="append", help="evidence id (repeatable); the first becomes the task input evidence_id")
    es_.add_argument("--tool", action="append", help="tool the task may call (repeatable; default none)")
    es_.add_argument("--permission", action="append", help="permission delegated to the task (repeatable)")
    es_.add_argument("--input", action="append", metavar="KEY=VALUE", help="extra task input (value parsed as JSON when valid)")
    es_.add_argument("--node", default="t1", help="task name in the shortcut form (default t1)")
    es_.add_argument("--timeout-s", dest="timeout_s", type=float, help="task timeout in seconds (max 900)")
    es_.add_argument("--authorize-intrusive", action="store_true")
    es_.add_argument("--authorization-reason", default="")
    iv_ = sub.add_parser("engine-investigate", parents=[net], help="submit ONE investigation for evidence of a case; the engine plans the analyses by evidence type",
                         description="Submit one investigation for 1..3 evidence items of a case. The engine builds an evidence-aware task graph (integrity "
                                     "check, classification, then PDF triage or the disk partition pipeline as each item's type warrants) and records it. The "
                                     "request is reported as queued only when the server confirms it; `plan.unplanned` lists anything that could not be "
                                     "planned and why. Follow it with `engine-status`.")
    iv_.add_argument("--case", required=True)
    iv_.add_argument("--evidence", action="append", required=True, help="evidence id of the case (repeatable, 1..5)")
    st_ = sub.add_parser("engine-status", parents=[net], help="show an engine request: tasks, agents, errors, warnings, optionally the result",
                         description="Show the status of an engine request through the authenticated API. --events lists each task's recorded events "
                                     "(tool start/finish, adopted worker jobs ...), --result prints the consolidated structured result, --wait SECONDS "
                                     "polls (bounded) until the request is finished.")
    st_.add_argument("--request", dest="request_id", required=True)
    st_.add_argument("--events", action="store_true")
    st_.add_argument("--result", action="store_true")
    st_.add_argument("--wait", type=float, default=0.0, metavar="SECONDS")


def _parse(argv: list, prog: str):
    p = argparse.ArgumentParser(prog=prog, description="ARGUS engine client (HTTP API; session from `argus-core login`).")
    sub = p.add_subparsers(dest="cmd", required=True)
    add_parsers(sub)
    return p.parse_args(argv)


def main(argv: Optional[list] = None) -> int:
    """`argus-engine submit ...` / `argus-engine status ...` (also accepts the long names engine-submit / engine-status)."""
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] in ("submit", "status", "investigate"):
        argv[0] = "engine-" + argv[0]
    return engine_cli.run(_parse(argv, "argus-engine"))


def main_submit() -> int:
    return engine_cli.run(_parse(["engine-submit", *sys.argv[1:]], "argus-engine-submit"))


def main_status() -> int:
    return engine_cli.run(_parse(["engine-status", *sys.argv[1:]], "argus-engine-status"))


def main_investigate() -> int:
    return engine_cli.run(_parse(["engine-investigate", *sys.argv[1:]], "argus-engine-investigate"))
