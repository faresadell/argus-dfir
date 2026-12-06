"""python -m argus_billing serve [--host 127.0.0.1 --port 8090] | events [--limit N] | licences [--subscription ID] | licence LICENSE_ID

`licence` prints one signed licence document (JSON) for delivery to the customer; it contains no secret."""
from __future__ import annotations

import argparse
import json
import os
import sys


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m argus_billing")
    sp = ap.add_subparsers(dest="cmd", required=True)
    s = sp.add_parser("serve")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8090)
    e = sp.add_parser("events")
    e.add_argument("--limit", type=int, default=50)
    li = sp.add_parser("licences")
    li.add_argument("--subscription")
    one = sp.add_parser("licence")
    one.add_argument("license_id")
    a = ap.parse_args(argv)
    if a.cmd == "serve":
        import uvicorn

        from .app import create_app
        from .config import build
        provider, billing = build()
        uvicorn.run(create_app(provider, billing), host=a.host, port=a.port, proxy_headers=False, server_header=False)
        return 0
    from .store import Ledger
    path = os.environ.get("ARGUS_BILLING_DB")
    if not path or not os.path.exists(path):
        print("ARGUS_BILLING_DB is not set or does not exist", file=sys.stderr)
        return 2
    led = Ledger(path)
    if a.cmd == "events":
        print(json.dumps(led.events(a.limit), indent=1))
    elif a.cmd == "licences":
        print(json.dumps(led.licences(a.subscription), indent=1))
    else:
        doc = led.licence_document(a.license_id)
        if doc is None:
            print("no such licence", file=sys.stderr)
            return 1
        print(json.dumps(json.loads(doc), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
