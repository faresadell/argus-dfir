"""Legal hold, retention and disposal at the service level: eligibility, holds, the two-person rule, record-before-delete, refusal of disposed
evidence everywhere bytes are read, storecheck awareness and the certificate. Synthetic data only."""
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support import DEV_USERS, force_remove, write_synthetic  # noqa: E402

from argus_core.devauth import DevIdentityAuthenticator  # noqa: E402
from argus_core.errors import AuthorizationError, EvidenceDisposedError, ValidationError  # noqa: E402
from argus_core.service import EvidenceService  # noqa: E402
from argus_core.service_retention import certificate, disposal_state  # noqa: E402


class Clock:
    """Monotonic clock that can jump forward by days."""
    def __init__(self):
        self.t = datetime(2026, 1, 1, tzinfo=timezone.utc)

    def __call__(self):
        self.t += timedelta(microseconds=1)
        return self.t.isoformat(timespec="microseconds")

    def advance(self, days):
        self.t += timedelta(days=days)


class RetentionBase(unittest.TestCase):
    retention_days = 30

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="argus-ret-"))
        self.addCleanup(force_remove, self.tmp)
        users = [dict(u) for u in DEV_USERS] + [{"username": "admin2", "subject_id": "u-ad2", "roles": ["admin"]}]
        self.auth = DevIdentityAuthenticator(users)
        self.clock = Clock()
        self.svc = EvidenceService.open(self.tmp / "data", self.auth, clock=self.clock, retention_days=self.retention_days)
        a = self.auth.authenticate
        self.ex, self.ex2, self.ad1, self.ad2 = a({"username": "examiner1"}), a({"username": "examiner2"}), a({"username": "admin1"}), \
            a({"username": "admin2"})
        self.case = self.svc.create_case(self.ex, "Retention test")
        src = self.tmp / "s1.bin"
        write_synthetic(src, 4096)
        self.rec = self.svc.ingest(self.ex, self.case.id, src)
        src2 = self.tmp / "s2.bin"
        write_synthetic(src2, 2048)
        self.rec2 = self.svc.ingest(self.ex, self.case.id, src2)

    def close_and_age(self, days=31):
        self.svc.update_case(self.ex, self.case.id, status="closed", note="done")
        self.clock.advance(days)

    def view(self):
        return next(c for c in self.svc.retention_overview(self.ad1)["cases"] if c["case_id"] == self.case.id)

    def approved(self):
        r = self.svc.request_disposal(self.ad1, self.case.id, "retention period elapsed")
        self.svc.decide_disposal(self.ad2, r["id"], "approve", "checked")
        return r["id"]


class Eligibility(RetentionBase):
    def test_open_case_and_unelapsed_period_are_not_eligible(self):
        v = self.view()
        self.assertFalse(v["eligible"])
        self.assertIn("case is not closed", v["blocking_reasons"])
        self.svc.update_case(self.ex, self.case.id, status="closed")
        self.clock.advance(29)
        self.assertIn("retention period has not elapsed", self.view()["blocking_reasons"])
        with self.assertRaises(ValidationError):
            self.svc.request_disposal(self.ad1, self.case.id, "too early")
        self.clock.advance(2)
        self.assertTrue(self.view()["eligible"], self.view())

    def test_reopening_restarts_the_clock(self):
        self.close_and_age()
        self.svc.update_case(self.ex, self.case.id, status="in_progress", note="new lead")
        self.svc.update_case(self.ex, self.case.id, status="closed")
        self.assertIn("retention period has not elapsed", self.view()["blocking_reasons"])

    def test_open_incident_blocks(self):
        self.svc.create_incident(self.ex, self.case.id, "still open", "malware", "low", "p4")
        self.close_and_age()
        self.assertIn("1 open incident(s)", self.view()["blocking_reasons"])

    def test_overview_is_metadata_only(self):
        v = self.view()
        self.assertNotIn("name", v)
        self.assertNotIn("description", v)
        self.assertEqual((v["evidence_items"], v["evidence_bytes"]), (2, 4096 + 2048))


class NoRetentionConfigured(RetentionBase):
    retention_days = None

    def test_disposal_is_disabled(self):
        self.close_and_age(10000)
        o = self.svc.retention_overview(self.ad1)
        self.assertFalse(o["disposal_enabled"])
        with self.assertRaises(ValidationError) as cm:
            self.svc.request_disposal(self.ad1, self.case.id, "x")
        self.assertIn("no retention period", str(cm.exception))


class LegalHold(RetentionBase):
    def test_hold_blocks_at_request_approval_and_execution(self):
        self.close_and_age()
        self.svc.set_legal_hold(self.ad1, self.case.id, "place", "litigation expected", "MATTER-1")
        with self.assertRaises(ValidationError):
            self.svc.request_disposal(self.ad1, self.case.id, "x")
        self.svc.set_legal_hold(self.ad1, self.case.id, "release", "matter settled")
        r = self.svc.request_disposal(self.ad1, self.case.id, "x")
        self.svc.set_legal_hold(self.ad2, self.case.id, "place", "new subpoena")
        with self.assertRaises(ValidationError):
            self.svc.decide_disposal(self.ad2, r["id"], "approve")
        self.svc.set_legal_hold(self.ad2, self.case.id, "release", "subpoena withdrawn")
        self.svc.decide_disposal(self.ad2, r["id"], "approve")
        self.svc.set_legal_hold(self.ad1, self.case.id, "place", "hold again before execution")
        with self.assertRaises(ValidationError):
            self.svc.execute_disposal(self.ad1, r["id"])
        self.assertTrue(self.svc.store.path_for(self.rec.storage_relpath).is_file())

    def test_hold_history_is_append_only_and_visible_to_members(self):
        self.svc.set_legal_hold(self.ad1, self.case.id, "place", "litigation")
        with self.assertRaises(ValidationError):
            self.svc.set_legal_hold(self.ad1, self.case.id, "place", "twice")
        with self.assertRaises(ValidationError):
            self.svc.set_legal_hold(self.ad1, self.case.id, "place", "   ")
        h = self.svc.legal_hold(self.ex, self.case.id)
        self.assertTrue(h["on_hold"])
        self.assertEqual(h["events"][0]["matter_ref"], "")
        with self.assertRaises(AuthorizationError):
            self.svc.legal_hold(self.ex2, self.case.id)            # not a member
        with self.assertRaises(AuthorizationError):
            self.svc.set_legal_hold(self.ex, self.case.id, "release", "examiners cannot")


class TwoPersonDisposal(RetentionBase):
    def test_requester_cannot_approve_and_rejection_needs_reason(self):
        self.close_and_age()
        r = self.svc.request_disposal(self.ad1, self.case.id, "retention elapsed")
        with self.assertRaises(ValidationError) as cm:
            self.svc.decide_disposal(self.ad1, r["id"], "approve")
        self.assertIn("two-person", str(cm.exception))
        with self.assertRaises(ValidationError):
            self.svc.request_disposal(self.ad2, self.case.id, "duplicate")
        with self.assertRaises(ValidationError):
            self.svc.execute_disposal(self.ad1, r["id"])           # not approved
        with self.assertRaises(ValidationError):
            self.svc.decide_disposal(self.ad2, r["id"], "reject")
        d = self.svc.decide_disposal(self.ad2, r["id"], "reject", "case may be reopened")
        self.assertEqual(d["state"], "rejected")
        with self.assertRaises(ValidationError):
            self.svc.execute_disposal(self.ad1, r["id"])

    def test_execution_records_then_removes_and_refuses_reads(self):
        self.close_and_age()
        rid = self.approved()
        paths = [self.svc.store.path_for(r.storage_relpath) for r in (self.rec, self.rec2)]
        d = self.svc.execute_disposal(self.ad1, rid)
        self.assertEqual((d["state"], d["bytes_remaining"]), ("executed", []))
        for p in paths:
            self.assertFalse(p.exists())
        cert = d["certificate"]
        self.assertEqual(cert["format"], "argus-disposal-certificate/1")
        self.assertEqual({i["evidence_id"]: i["sha256"] for i in cert["items"]}, {self.rec.id: self.rec.sha256, self.rec2.id: self.rec2.sha256})
        self.assertEqual((cert["approved_by"], cert["executed_by"]), (self.ad2.actor_id, self.ad1.actor_id))
        self.assertEqual(cert["sha256"], self.svc.get_disposal(self.ad1, rid)["certificate"]["sha256"])   # deterministic
        # records stay; reads are refused with a disposal error (not an integrity failure, no quarantine)
        self.assertEqual(self.svc.get_evidence(self.ex, self.rec.id).sha256, self.rec.sha256)
        for call in (lambda: self.svc.verify(self.ex, self.rec.id), lambda: self.svc.open_for_analysis(self.ex, self.rec.id, "x"),
                     lambda: self.svc._classify_as(self.ex.actor_id, self.rec.id)):
            with self.assertRaises(EvidenceDisposedError):
                call()
        self.assertEqual(self.svc.get_evidence(self.ex, self.rec.id).state, "available")
        with self.assertRaises(ValidationError):
            src = self.tmp / "late.bin"
            write_synthetic(src, 10)
            self.svc.ingest(self.ex, self.case.id, src)
        acts = [e.payload["action"] for e in self.svc.repo.audit_chain()]
        for a in ("retention.disposal_requested", "retention.disposal_approved", "evidence.disposed", "retention.disposal_executed",
                  "retention.disposal_bytes_removed", "evidence_access_refused"):
            self.assertIn(a, acts)
        self.assertLess(acts.index("evidence.disposed"), acts.index("retention.disposal_bytes_removed"))
        self.assertTrue(self.svc.verify_audit_chain(self.ad1).ok)
        self.assertIn("already disposed of", self.view()["blocking_reasons"])

    def test_failed_removal_is_reported_and_retry_finishes(self):
        self.close_and_age()
        rid = self.approved()
        real = self.svc.store.dispose_object
        self.svc.store.dispose_object = lambda eid: (_ for _ in ()).throw(OSError("busy")) if eid == self.rec2.id else real(eid)
        d = self.svc.execute_disposal(self.ad1, rid)
        self.assertEqual(d["bytes_remaining"], [self.rec2.id])
        from argus_core.storecheck import StoreChecker
        codes = [f["code"] for f in StoreChecker(self.svc).check()["findings"]]
        self.assertIn("disposed_bytes_remain", codes)
        self.assertNotIn("missing_bytes", codes)                  # the removed item is not an integrity alarm
        self.svc.store.dispose_object = real
        d = self.svc.execute_disposal(self.ad1, rid)
        self.assertEqual(d["bytes_remaining"], [])
        self.assertNotIn("disposed_bytes_remain", [f["code"] for f in StoreChecker(self.svc).check()["findings"]])
        with self.assertRaises(ValidationError):
            self.svc.execute_disposal(self.ad1, rid)


class PureFunctions(unittest.TestCase):
    def test_state_and_certificate(self):
        evs = [{"kind": "approved", "actor": "a2", "at": "t1", "note": "", "detail": {}},
               {"kind": "executed", "actor": "a1", "at": "t2", "note": "", "detail": {"bytes_remaining": ["x"]}},
               {"kind": "bytes_removed", "actor": "a1", "at": "t3", "note": "", "detail": {"bytes_remaining": []}}]
        st = disposal_state(evs)
        self.assertEqual((st["state"], st["bytes_remaining"]), ("executed", []))
        req = {"id": "r", "case_id": "c", "reason": "x", "basis": {}, "requested_by": "a1", "requested_at": "t0"}
        c1 = certificate(req, st, [{"evidence_id": "e", "sha256": "a" * 64, "size_bytes": 1}])
        c2 = certificate(req, st, [{"evidence_id": "e", "sha256": "a" * 64, "size_bytes": 1}])
        self.assertEqual(c1["sha256"], c2["sha256"])
        self.assertIn("operator's responsibility", c1["statement"])


if __name__ == "__main__":
    unittest.main()
