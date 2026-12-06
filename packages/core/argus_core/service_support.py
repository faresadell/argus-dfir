"""Support bundle: a diagnostic JSON document an administrator can send to the vendor.

It is built from an ALLOW-LIST of fields. It contains configuration states, counts, versions, schema and integrity checks, and tool
availability. It never contains evidence bytes, file names, hashes, case names or descriptions, findings, usernames, the licence's
customer, network addresses, host names, paths, tokens, passwords or keys. The administrator can read the whole document before sending
it: nothing is uploaded by ARGUS. Creating one is recorded in the audit log with the document's SHA-256."""
import hashlib
import json
import os
import platform
import re
from collections import Counter

from .auth import Permission, Principal
from .authz_gate import requires
from .errors import ValidationError

FORMAT = "argus-support-bundle/1"
EXCLUDED = ("evidence content, file names and hashes", "case names, descriptions and members", "findings, reports and timelines",
            "usernames and account identifiers", "licence customer name", "IP addresses, host names and file system paths",
            "tokens, passwords, keys and connection strings")
# Defence in depth: the bundle is built from allow-listed fields, and this scan refuses to emit one that looks like it carries a secret.
_SECRET_PATTERNS = re.compile(r"(postgres(ql)?://|-----BEGIN |Bearer\s|argus-recovery-v1:|password\s*[=:]|\bv1:[A-Za-z0-9+/]{20,})", re.I)


class SupportServiceMixin:
    @requires(Permission.SUPPORT_BUNDLE)
    def support_bundle(self, principal: Principal) -> dict:
        from .storecheck import StoreChecker, Unavailable
        users = self.repo.list_users()
        mfa = self.repo.mfa_statuses() if hasattr(self.repo, "mfa_statuses") else {}
        evidence = self.repo.all_evidence()
        lic = self.license_state()
        lic_doc = lic.get("license") or {}
        audit = self.repo.audit_chain()
        audit_rep = self._report("audit", audit)
        try:
            store = StoreChecker(self).check(verify_hashes=False)
            store_out = {"consistent": store["consistent"], "level": store["level"],
                         "findings": sorted(Counter(f"{x['severity']}:{x['code']}" for x in store["findings"]).items())}
        except Unavailable as e:
            store_out = {"consistent": None, "error": type(e).__name__}
        schema = {"backend": type(self.repo).__name__}
        if hasattr(self.repo, "_verify_schema"):
            try:
                self.repo._verify_schema()
                schema["matches_build"] = True
            except Exception as e:  # noqa: BLE001 - SchemaError lists migration numbers only
                schema["matches_build"], schema["error"] = False, str(e)[:500]
        tools = [{"tool": t.get("tool") or t.get("name"), "integrated": t.get("integrated"), "state": t.get("state"),
                  "available": t.get("available"), "version": t.get("version") or None} for t in self.tool_status()]
        oidc = getattr(self, "oidc", None)
        doc = {
            "format": FORMAT,
            "generated_at": self.clock(),
            "excluded": list(EXCLUDED),
            "runtime": {"python": platform.python_version(), "implementation": platform.python_implementation(),
                        "os": platform.system(), "os_release": platform.release(), "machine": platform.machine(),
                        "build_revision": os.environ.get("ARGUS_BUILD_REVISION") or None},
            "configuration": {"license_required": self.license_required, "retention_days": self.retention_days,
                              "max_upload_bytes": self.max_bytes, "engine_adapter_mode": self.engine_adapter_mode,
                              "inprocess_analysis": self.inprocess_analysis,
                              "second_factor_key_configured": getattr(self.authenticator, "mfa_box", None) is not None,
                              "single_sign_on_configured": oidc is not None,
                              "authenticator": type(self.authenticator).__name__},
            "schema": schema,
            "licence": {"state": lic.get("state"), "plan": lic_doc.get("plan"), "edition": lic_doc.get("edition"),
                        "deployment": lic_doc.get("deployment"), "license_id": lic_doc.get("license_id"),
                        "not_before": lic_doc.get("not_before"), "not_after": lic_doc.get("not_after"),
                        "seats": lic_doc.get("seats"), "max_cases": lic_doc.get("max_cases"), "error": lic.get("error"),
                        "document_sha256": lic.get("document_sha256")},
            "usage": {"accounts": {"total": len(users), "disabled": sum(1 for u in users if u.disabled),
                                   "by_role": dict(sorted(Counter(r for u in users for r in u.roles).items())),
                                   "second_factor_active": sum(1 for v in mfa.values() if v == "active")},
                      "cases": self.repo.count_cases(), "evidence_items": len(evidence),
                      "evidence_bytes": sum(r.size_bytes for r in evidence),
                      "evidence_by_state": dict(sorted(Counter(r.state for r in evidence).items()))},
            "integrity": {"audit_chain": {"ok": audit_rep.ok, "entries": audit_rep.checked, "anchored": audit_rep.anchored_entries,
                                          "broken_at_seq": audit_rep.broken_at_seq, "reason": audit_rep.reason},
                          "anchor_log_error": bool(getattr(self, "_anchor_last_error", None)),
                          "anchor_unjournaled": len(getattr(self, "_anchor_unjournaled", []) or []),
                          "store": store_out},
            "tools": tools,
        }
        body = json.dumps(doc, sort_keys=True, default=str)
        if _SECRET_PATTERNS.search(body):
            raise ValidationError("support bundle refused: a field looks like a credential (please report this as a bug)")
        digest = hashlib.sha256(body.encode()).hexdigest()
        self._anchor(self.repo.append_audit(self.clock(), principal.actor_id, "support_bundle_created", "system", "support-bundle",
                                            {"sha256": digest, "format": FORMAT}))
        return {"sha256": digest, "bundle": doc}
