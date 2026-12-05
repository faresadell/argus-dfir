"""Signed case export (export.py holds the bundle format). Examiners who are members of the case only.

Every record is read through the normal service methods with the caller's principal, so case membership and permissions apply to
each part exactly as they do in the console. A part that cannot be included is listed under `omitted` in the manifest with the
reason; nothing is left out silently. Evidence bytes are never included."""
from __future__ import annotations

import dataclasses
import json

from . import export as X
from .auth import Permission, Principal
from .authz_gate import requires
from .errors import ArgusError, ValidationError

VERIFY_TXT = """ARGUS signed case export
========================

This archive was produced by ARGUS. manifest.json lists every file with its SHA-256; manifest.sig is an Ed25519 signature over
manifest.json; signing-key.pub is the producer's public key.

To check it (Python 3 with the `cryptography` package; nothing in this archive is executed):

    python -m argus_core.export verify THIS_FILE.zip --fingerprint <FINGERPRINT FROM THE PRODUCER> [--evidence-dir <YOUR COPIES>]

A valid signature only proves the archive is unchanged since it was signed by the key inside it. Confirm that key's fingerprint
with the producing organisation through another channel. The fingerprint recorded at signing time is:

    {fingerprint}

Evidence files are not in this archive. evidence.json lists each item's SHA-256; --evidence-dir checks your copies against it.
"""


def _js(obj) -> bytes:
    return (json.dumps(obj, sort_keys=True, ensure_ascii=False, indent=1, default=str) + "\n").encode("utf-8")


def _asdict(x):
    return dataclasses.asdict(x) if dataclasses.is_dataclass(x) else x


class ExportServiceMixin:
    export_signer = None   # export.ExportSigner, from ARGUS_EXPORT_SIGNING_KEY_FILE

    def export_status(self) -> dict:
        s = self.export_signer
        return {"configured": s is not None, "fingerprint_sha256": s.fingerprint if s else None}

    @requires(Permission.CASE_EXPORT, "case", "case_id")
    def export_case(self, principal: Principal, case_id: str) -> dict:
        if self.export_signer is None:
            raise ValidationError("case export is not configured: set ARGUS_EXPORT_SIGNING_KEY_FILE (see docs/EXPORT.md)")
        files, omitted = {}, []
        state = self.get_case_state(principal, case_id)
        files["case.json"] = _js(state)
        evidence = [_asdict(e) for e in self.list_evidence(principal, case_id)]
        files["evidence.json"] = _js(evidence)
        for e in evidence:
            chain = self.verify_custody_chain(principal, e["id"])
            files[f"custody/{e['id']}.json"] = _js({"evidence_id": e["id"], "events": [_asdict(c) for c in self.custody_log(principal, e["id"])],
                                                    "chain_verification": _asdict(chain)})
        activity, before = [], None
        while True:
            page = self.case_activity(principal, case_id, limit=500, before_seq=before)
            activity += page
            if len(page) < 500:
                break
            before = page[-1]["seq"]
        files["activity.json"] = _js(activity)
        files["findings.json"] = _js([{"finding": _asdict(f["finding"]), "status": f["status"], "reviews": [_asdict(r) for r in f["reviews"]]}
                                      for f in self.list_findings(principal, case_id)])
        for rp in self.list_reports(principal, case_id):
            try:
                full = self.get_report(principal, rp.id)          # re-checks the stored report's SHA-256
                files[f"reports/{rp.id}.json"] = full.content_json.encode("utf-8")
            except ArgusError as ex:
                omitted.append({"path": f"reports/{rp.id}.json", "reason": f"{type(ex).__name__}: {ex}"})
        for inc in self.list_case_incidents(principal, case_id):
            files[f"incidents/{inc['id']}.json"] = _js(self.incident_report(principal, inc["id"]))
        for req in self.list_engine_requests(principal, case_id, limit=200):
            if req.get("status") not in ("completed", "partial", "failed"):
                omitted.append({"path": f"investigations/{req['id']}.json", "reason": f"investigation not finished (status {req.get('status')})"})
                continue
            try:
                files[f"investigations/{req['id']}.json"] = _js(self.engine_report(principal, req["id"], "json"))
            except ArgusError as ex:
                omitted.append({"path": f"investigations/{req['id']}.json", "reason": f"{type(ex).__name__}: {ex}"})
        files["VERIFY.txt"] = VERIFY_TXT.format(fingerprint=self.export_signer.fingerprint).encode("utf-8")
        at = self.clock()
        meta = {"case_id": case_id, "case_name": state.get("name"), "created_at": at, "created_by": principal.actor_id,
                "evidence_bytes_included": False, "omitted": omitted}
        data, manifest_sha = X.build(files, meta, self.export_signer)
        self._anchor(self.repo.append_audit(at, principal.actor_id, "case_exported", "case", case_id,
                                            {"manifest_sha256": manifest_sha, "fingerprint_sha256": self.export_signer.fingerprint,
                                             "files": len(files), "omitted": len(omitted), "bytes": len(data)}))
        return {"bundle": data, "manifest_sha256": manifest_sha, "fingerprint_sha256": self.export_signer.fingerprint,
                "filename": f"argus-case-{case_id}-{manifest_sha[:12]}.zip"}
