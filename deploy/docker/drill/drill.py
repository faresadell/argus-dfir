"""Backup-and-restore drill, run INSIDE the argus image by deploy/docker/restore_drill.sh (never against a production stack).

  seed    install an ephemeral-key trial licence, create a drill examiner and case, ingest synthetic files, verify them, and print
          the expected state as JSON on stdout (the shell script keeps it in a private temporary file).
  verify  read that JSON on stdin and check the restored stack against it: every evidence hash re-verified from the restored store,
          every custody chain and the audit chain intact, the store reconciler consistent with hashes verified.

The licence key is generated in memory and never leaves this process; only its PUBLIC half is printed. The drill evidence is
synthetic random bytes. Exit status 0 only when every check passed."""
import base64
import hashlib
import json
import os
import secrets
import sys
from datetime import datetime, timedelta, timezone
from io import BytesIO

from argus_core import licensing
from argus_core.cli import _auth_factory
from argus_core.config import Config
from argus_core.service import EvidenceService
from argus_core.storecheck import StoreChecker

KEY_ID = "restore-drill"


def service(pub_b64: str) -> EvidenceService:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    cfg = Config.from_env()
    pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(pub_b64))
    return EvidenceService.from_config(cfg, _auth_factory(cfg.auth, cfg.env), inprocess_analysis=False, license_keys={KEY_ID: pub})


def admin(svc):
    with open("/run/argus-secrets/admin_password", encoding="utf-8") as f:
        pw = f.read().strip()
    return svc.authenticator.login(os.environ.get("ARGUS_BOOTSTRAP_ADMIN", "admin"), pw).principal


def seed() -> int:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    key = Ed25519PrivateKey.generate()
    pub_b64 = base64.b64encode(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode()
    svc = service(pub_b64)
    adm = admin(svc)
    t = datetime.now(timezone.utc)
    payload = {"license_id": "L-restore-drill", "customer": "Restore drill", "plan": "team", "deployment": "self_hosted",
               "issued_at": t.isoformat(), "not_before": t.isoformat(), "not_after": (t + timedelta(days=2)).isoformat()}
    svc.install_license(adm, json.dumps(licensing.sign(payload, key, KEY_ID)))
    del key
    pw = "Drill-" + secrets.token_urlsafe(24) + "-7!"
    svc.create_user(adm, "drill-examiner", pw, "examiner")
    ex = svc.authenticator.login("drill-examiner", pw).principal
    case = svc.create_case(ex, "Restore drill", "synthetic evidence for the backup-and-restore drill")
    items = []
    for i, size in enumerate((4096, 1_048_576 + 17, 3 * 1_048_576)):
        data = secrets.token_bytes(size)
        rec = svc.ingest(ex, case.id, BytesIO(data), original_filename=f"drill-{i}.bin", source_description="restore drill")
        res = svc.verify(ex, rec.id, context="manual")
        if res.result != "match" or rec.sha256 != hashlib.sha256(data).hexdigest():
            print(f"seed: evidence {rec.id} did not verify before the backup", file=sys.stderr)
            return 1
        items.append({"id": rec.id, "sha256": rec.sha256, "size": size})
    audit = svc.verify_audit_chain(adm)
    if not audit.ok:
        print(f"seed: audit chain not intact before the backup: {audit.reason}", file=sys.stderr)
        return 1
    json.dump({"public_key": pub_b64, "examiner_password": pw, "case_id": case.id, "evidence": items,
               "audit_checked": audit.checked}, sys.stdout)
    return 0


def verify() -> int:
    exp = json.load(sys.stdin)
    svc = service(exp["public_key"])
    adm = admin(svc)
    ex = svc.authenticator.login("drill-examiner", exp["examiner_password"]).principal
    fails, checks = [], 0
    for it in exp["evidence"]:
        res = svc.verify(ex, it["id"], context="manual")
        checks += 1
        if res.result != "match" or res.computed_sha256 != it["sha256"]:
            fails.append(f"evidence {it['id']}: {res.result} ({res.detail})")
        cc = svc.verify_custody_chain(ex, it["id"])
        checks += 1
        if not cc.ok:
            fails.append(f"custody chain {it['id']}: {cc.reason}")
    audit = svc.verify_audit_chain(adm)
    checks += 1
    if not audit.ok:
        fails.append(f"audit chain: broken at {audit.broken_at_seq}: {audit.reason}")
    elif audit.checked < exp["audit_checked"]:
        fails.append(f"audit chain shorter than before the backup ({audit.checked} < {exp['audit_checked']})")
    rep = StoreChecker(svc).check(verify_hashes=True)
    checks += 1
    if not rep["consistent"]:
        fails.append("store reconciler: " + json.dumps([x for x in rep["findings"] if x.get("severity") != "info"])[:2000])
    print(json.dumps({"checks": checks, "failed": fails, "evidence_verified": len(exp["evidence"]),
                      "audit_entries": audit.checked, "audit_anchored": audit.anchored_entries,
                      "store_finding_counts": rep.get("counts")}, indent=1))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit({"seed": seed, "verify": verify}[sys.argv[1]]())
