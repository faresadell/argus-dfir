#!/usr/bin/env python3
"""VENDOR tool: create the licence-signing key pair and issue signed ARGUS licences.

It is never shipped to customers and never run by the product or CI against a real key.
- The private key is written once, encrypted (PKCS#8, a passphrase from ARGUS_LICENSE_KEY_PASSPHRASE or a prompt), mode 0600, to a path
  OUTSIDE this repository. The tool refuses to write it inside a git checkout.
- The private key is never printed. Only the public key line is printed: put it into
  packages/core/argus_core/license_keys.txt of a release build.

  license_issue.py keygen --key-id vendor-2027 --out ~/argus-vendor/license-signing.pem
  license_issue.py issue  --key ~/argus-vendor/license-signing.pem --key-id vendor-2027 \
                          --license-id L-0001 --customer "Example Corp" --plan team --days 365 [--seats 10] [--deployment self_hosted]
  license_issue.py trial  --key ... --key-id ... --license-id T-0001 --customer "Prospect Ltd"      (7 days, plan trial)
"""
from __future__ import annotations

import argparse
import getpass
import json
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "packages" / "core"))
from argus_core import licensing  # noqa: E402


def _passphrase(confirm: bool) -> bytes:
    p = os.environ.get("ARGUS_LICENSE_KEY_PASSPHRASE")
    if p is None:
        p = getpass.getpass("key passphrase: ")
        if confirm and getpass.getpass("repeat: ") != p:
            sys.exit("passphrases differ")
    if len(p) < 12:
        sys.exit("passphrase must be at least 12 characters")
    return p.encode()


def _inside_git(path: Path) -> bool:
    d = path.resolve().parent
    while not d.exists():
        d = d.parent
    r = subprocess.run(["git", "-C", str(d), "rev-parse", "--is-inside-work-tree"], capture_output=True, text=True)
    return r.returncode == 0 and r.stdout.strip() == "true"


def keygen(a) -> None:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    out = Path(a.out).expanduser()
    if out.exists():
        sys.exit(f"{out} exists; refusing to overwrite a signing key")
    if _inside_git(out):
        sys.exit("refusing to write a private signing key inside a git working tree")
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.BestAvailableEncryption(_passphrase(True)))
    out.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(pem)
    print(licensing.public_key_line(a.key_id, key.public_key()))


def _load(path: str):
    from cryptography.hazmat.primitives import serialization
    return serialization.load_pem_private_key(Path(path).expanduser().read_bytes(), password=_passphrase(False))


def issue(a, plan: str, days: float) -> None:
    now = datetime.now(timezone.utc).replace(microsecond=0)
    payload = {"license_id": a.license_id, "customer": a.customer, "plan": plan, "deployment": a.deployment,
               "issued_at": now.isoformat(), "not_before": now.isoformat(), "not_after": (now + timedelta(days=days)).isoformat()}
    if a.seats is not None:
        payload["seats"] = a.seats
    if getattr(a, "max_cases", None) is not None:
        payload["max_cases"] = a.max_cases
    key = _load(a.key)
    doc = licensing.sign(payload, key, a.key_id)
    licensing.verify(doc, {a.key_id: key.public_key()})          # never hand out a document that does not verify
    print(json.dumps(doc, indent=2, sort_keys=True))


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sp = ap.add_subparsers(dest="cmd", required=True)
    k = sp.add_parser("keygen")
    k.add_argument("--key-id", required=True)
    k.add_argument("--out", required=True)
    for name in ("issue", "trial"):
        p = sp.add_parser(name)
        p.add_argument("--key", required=True)
        p.add_argument("--key-id", required=True)
        p.add_argument("--license-id", required=True)
        p.add_argument("--customer", required=True)
        p.add_argument("--deployment", default="self_hosted", choices=licensing.DEPLOYMENTS)
        p.add_argument("--seats", type=int)
        if name == "issue":
            p.add_argument("--plan", required=True, choices=[x for x in licensing.PLANS if x != "trial"])
            p.add_argument("--days", type=float, required=True)
            p.add_argument("--max-cases", type=int)
    a = ap.parse_args()
    if a.cmd == "keygen":
        keygen(a)
    elif a.cmd == "trial":
        issue(a, "trial", 7)
    else:
        issue(a, a.plan, a.days)


if __name__ == "__main__":
    main()
