"""Behavioural contract every EvidenceRepository backend must satisfy.

`RepositoryContract` is a mixin; concrete classes provide `make_repo()`.
SQLite runs always. The PostgreSQL class lives in test_postgres_repository.py and is reported as
skipped (or failed when ARGUS_REQUIRE_POSTGRES=1) if psycopg or a server is unavailable.
"""
import hashlib
import shutil
import sys
import tempfile
import threading
import unittest
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import support  # noqa: E402,F401  (adds packages/core to sys.path)

from argus_core.errors import AuthorizationError, NotFoundError, ValidationError  # noqa: E402
from argus_core.hashchain import verify_chain  # noqa: E402
from argus_core.models import (AnalysisRun, Case, EvidenceRecord, Finding, FindingReview, Observation,  # noqa: E402
                               ReportRecord, SessionRecord)
from argus_core.repository import SqliteRepository  # noqa: E402
from argus_core.repository_api import EvidenceRepository  # noqa: E402


def make_case(name="Synthetic case") -> Case:
    return Case(str(uuid.uuid4()), name, "desc", "tester", "2026-01-01T00:00:00.000001+00:00")


def make_evidence(case_id: str, n: int = 0, acquisition=None) -> EvidenceRecord:
    eid = str(uuid.uuid4())
    sha = hashlib.sha256(f"synthetic-{n}".encode()).hexdigest()
    return EvidenceRecord(eid, case_id, f"synthetic-{n}.bin", f"evidence/{eid}/original", 10 + n, sha,
                          hashlib.sha1(b"x").hexdigest(), hashlib.md5(b"x").hexdigest(), "synthetic source",
                          acquisition if acquisition is not None else {"tool": "none"}, "examiner1",
                          "2026-01-01T00:00:01.000001+00:00", "available")


class RepositoryContract:
    def make_repo(self):  # pragma: no cover - provided by concrete classes
        raise NotImplementedError

    def setUp(self):
        self.repo = self.make_repo()
        self.case = make_case()
        self.appended_case = self.repo.create_case(self.case)

    def register(self, n=0, **kw):
        rec = make_evidence(self.case.id, n, **kw)
        return rec, self.repo.register_evidence(rec)

    def verify(self, rec, result="match", quarantine=False, at="2026-01-01T00:00:02.000001+00:00"):
        return self.repo.record_verification(
            evidence_id=rec.id, expected=rec.sha256, computed=rec.sha256 if result == "match" else "0" * 64,
            result=result, context="manual", actor="examiner2", at=at, detail="", quarantine=quarantine)

    # ---- tests -----------------------------------------------------------------
    def test_implements_interface(self):
        self.assertIsInstance(self.repo, EvidenceRepository)

    def test_case_roundtrip_and_audit_chain(self):
        self.assertEqual(self.repo.get_case(self.case.id), self.case)
        chain = self.repo.audit_chain()
        self.assertEqual(len(chain), 1)
        self.assertTrue(verify_chain(chain).ok)
        self.assertEqual(self.appended_case, [("audit", 1, chain[0].entry_hash)])

    def test_unknown_ids_raise_not_found(self):
        with self.assertRaises(NotFoundError):
            self.repo.get_case(str(uuid.uuid4()))
        with self.assertRaises(NotFoundError):
            self.repo.get_evidence(str(uuid.uuid4()))

    def test_evidence_roundtrip_with_unicode_metadata(self):
        rec, appended = self.register(acquisition={"ملاحظة": "جمع تجريبي", "n": 3})
        self.assertEqual(self.repo.get_evidence(rec.id), rec)
        events = self.repo.custody_events(rec.id)
        self.assertEqual([e.action for e in events], ["uploaded"])
        self.assertTrue(verify_chain(self.repo.custody_chain(rec.id)).ok)
        self.assertIn((f"custody-{rec.id}", 1, events[0].entry_hash), appended)
        self.assertTrue(verify_chain(self.repo.audit_chain()).ok)

    def test_failed_registration_rolls_back_everything(self):
        before = len(self.repo.audit_chain())
        orphan = make_evidence(str(uuid.uuid4()))  # case does not exist -> FK violation
        with self.assertRaises(Exception):
            self.repo.register_evidence(orphan)
        self.assertEqual(len(self.repo.audit_chain()), before)
        with self.assertRaises(NotFoundError):
            self.repo.get_evidence(orphan.id)

    def test_duplicate_evidence_id_rolls_back(self):
        rec, _ = self.register()
        before_audit = len(self.repo.audit_chain())
        with self.assertRaises(Exception):
            self.repo.register_evidence(rec)
        self.assertEqual(len(self.repo.audit_chain()), before_audit)
        self.assertEqual(len(self.repo.custody_events(rec.id)), 1)

    def test_verification_match_does_not_change_state(self):
        rec, _ = self.register()
        appended = self.verify(rec)
        self.assertEqual(self.repo.get_evidence(rec.id).state, "available")
        self.assertEqual([e.action for e in self.repo.custody_events(rec.id)], ["uploaded", "verified"])
        checks = self.repo.integrity_checks(rec.id)
        self.assertEqual([c["result"] for c in checks], ["match"])
        self.assertEqual([a[0] for a in appended], [f"custody-{rec.id}", "audit"])

    def test_quarantine_once_and_state_is_sticky(self):
        rec, _ = self.register()
        self.verify(rec, "mismatch", quarantine=True)
        self.assertEqual(self.repo.get_evidence(rec.id).state, "quarantined")
        self.verify(rec, "mismatch", quarantine=True)  # already quarantined: no second 'quarantined' event
        self.assertEqual([e.action for e in self.repo.custody_events(rec.id)],
                         ["uploaded", "integrity_failure", "quarantined", "integrity_failure"])
        self.verify(rec, "match")  # a later match must not release quarantine
        self.assertEqual(self.repo.get_evidence(rec.id).state, "quarantined")
        self.assertTrue(verify_chain(self.repo.custody_chain(rec.id)).ok)

    def test_integrity_check_rows_preserve_order_and_fields(self):
        rec, _ = self.register()
        self.verify(rec, "match")
        self.verify(rec, "mismatch", quarantine=True)
        checks = self.repo.integrity_checks(rec.id)
        self.assertEqual([c["result"] for c in checks], ["match", "mismatch"])
        self.assertEqual(checks[1]["expected"], rec.sha256)
        self.assertEqual(checks[1]["computed"], "0" * 64)

    def test_audit_append_and_chain_continuity(self):
        self.repo.append_audit("2026-01-01T00:00:03.000001+00:00", "a", "x", "case", self.case.id, {"k": "v"})
        self.repo.append_audit("2026-01-01T00:00:04.000001+00:00", "a", "y", "case", self.case.id, {})
        chain = self.repo.audit_chain()
        self.assertEqual([e.seq for e in chain], [1, 2, 3])
        self.assertTrue(verify_chain(chain).ok)

    def test_concurrent_writers_keep_chains_valid(self):
        rec, _ = self.register()
        errors = []

        def work():
            try:
                for _ in range(5):
                    self.verify(rec)
            except Exception as e:  # noqa: BLE001
                errors.append(e)

        threads = [threading.Thread(target=work) for _ in range(6)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        self.assertEqual(errors, [])
        self.assertEqual(len(self.repo.custody_events(rec.id)), 31)
        self.assertTrue(verify_chain(self.repo.custody_chain(rec.id)).ok)
        self.assertTrue(verify_chain(self.repo.audit_chain()).ok)

    # ---- Phase 3: membership, analysis, findings, reports ----------------------------------------------------
    T = "2026-01-01T00:00:05.000001+00:00"

    def run_for(self, rec, n=1, status="completed", obs=1):
        rid = f"run-{uuid.uuid4()}"
        run = AnalysisRun(rid, rec.case_id, rec.id, "exiftool", "13.59", "/x/exiftool", "1", status, "user:u1", self.T,
                          self.T, rec.sha256, rec.sha256, ["exiftool", "-j", "input.jpg"], 0, {"kind": "jpeg"},
                          {"timeout_s": 5}, "", "", "f" * 64, obs, False)
        os_ = [Observation(f"obs-{uuid.uuid4()}", rid, rec.case_id, rec.id, "metadata", f"File:Key{i}", '"v"', self.T)
               for i in range(obs)]
        return run, os_

    def test_creator_is_a_member_and_access_events_are_latest_wins(self):
        self.assertTrue(self.repo.has_case_access(self.case.id, "tester"))
        self.assertFalse(self.repo.has_case_access(self.case.id, "user:u2"))
        kw = dict(case_id=self.case.id, subject="user:u2", by_actor="tester", at=self.T)
        self.repo.record_case_access(action="grant", **kw)
        self.assertTrue(self.repo.has_case_access(self.case.id, "user:u2"))
        self.repo.record_case_access(action="revoke", **kw)
        self.assertFalse(self.repo.has_case_access(self.case.id, "user:u2"))
        self.repo.record_case_access(action="grant", **kw)
        self.assertEqual(self.repo.case_members(self.case.id), ["tester", "user:u2"])
        self.assertEqual([c.id for c in self.repo.cases_for("user:u2")], [self.case.id])
        other = make_case("other")
        self.repo.create_case(other)
        self.assertEqual([c.id for c in self.repo.cases_for("user:u2")], [self.case.id])
        with self.assertRaises(NotFoundError):
            self.repo.record_case_access(action="grant", **{**kw, "case_id": "nope"})
        with self.assertRaises(ValidationError):
            self.repo.record_case_access(action="steal", **kw)
        self.assertTrue(verify_chain(self.repo.audit_chain()).ok)

    def test_record_analysis_roundtrip_custody_and_chain(self):
        rec, _ = self.register()
        run, obs = self.run_for(rec, obs=3)
        appended = self.repo.record_analysis(run, obs)
        self.assertEqual({a[0] for a in appended}, {f"custody-{rec.id}", "audit"})
        self.assertEqual(self.repo.get_run(run.id), run)
        self.assertEqual(self.repo.runs_for_evidence(rec.id), [run])
        self.assertEqual(sorted(o.id for o in self.repo.observations_for_run(run.id)), sorted(o.id for o in obs))
        self.assertEqual(self.repo.custody_events(rec.id)[-1].action, "analyzed")
        self.assertTrue(verify_chain(self.repo.custody_chain(rec.id)).ok)
        self.assertEqual([e.id for e in self.repo.list_evidence(self.case.id)], [rec.id])

    def test_record_analysis_is_all_or_nothing(self):
        rec, _ = self.register()
        run, obs = self.run_for(rec, obs=2)
        bad = Observation(obs[1].id, run.id, rec.case_id, rec.id, "metadata", "k", '"v"', self.T)
        dup = [obs[0], bad, bad]  # duplicate primary key on the last row
        with self.assertRaises(Exception):
            self.repo.record_analysis(AnalysisRun(**{**run.__dict__, "observation_count": 3}), dup)
        with self.assertRaises(NotFoundError):
            self.repo.get_run(run.id)
        self.assertEqual(self.repo.observations_for_run(run.id), [])
        self.assertEqual([e.action for e in self.repo.custody_events(rec.id)], ["uploaded"])
        with self.assertRaises(ValidationError):  # count mismatch
            self.repo.record_analysis(run, obs[:1])
        foreign = Observation("x", "other-run", rec.case_id, rec.id, "m", "k", "1", self.T)
        with self.assertRaises(ValidationError):
            self.repo.record_analysis(AnalysisRun(**{**run.__dict__, "observation_count": 1}), [foreign])

    def test_findings_reviews_and_self_review_is_refused(self):
        rec, _ = self.register()
        run, obs = self.run_for(rec)
        self.repo.record_analysis(run, obs)
        f = Finding(f"f-{uuid.uuid4()}", rec.case_id, "Title", "Desc", "observation", "user:u1", self.T, (obs[0].id,))
        self.repo.create_finding(f)
        self.assertEqual(self.repo.get_finding(f.id), f)
        self.assertEqual([x.id for x in self.repo.findings_for_case(rec.case_id)], [f.id])
        with self.assertRaises(AuthorizationError):
            self.repo.review_finding(FindingReview("", f.id, "user:u1", "confirmed", "", self.T))
        self.repo.review_finding(FindingReview("", f.id, "user:u2", "confirmed", "ok", self.T))
        revs = self.repo.reviews_for_finding(f.id)
        self.assertEqual([(r.reviewer, r.decision) for r in revs], [("user:u2", "confirmed")])
        with self.assertRaises(NotFoundError):
            self.repo.review_finding(FindingReview("", "nope", "user:u2", "confirmed", "", self.T))

    def test_finding_cannot_cite_observation_from_another_case(self):
        rec, _ = self.register()
        run, obs = self.run_for(rec)
        self.repo.record_analysis(run, obs)
        other = make_case("other")
        self.repo.create_case(other)
        bad = Finding(f"f-{uuid.uuid4()}", other.id, "T", "D", "observation", "user:u1", self.T, (obs[0].id,))
        with self.assertRaises(ValidationError):
            self.repo.create_finding(bad)
        missing = Finding(f"f-{uuid.uuid4()}", rec.case_id, "T", "D", "observation", "user:u1", self.T, ("ghost",))
        with self.assertRaises(ValidationError):
            self.repo.create_finding(missing)
        self.assertEqual(self.repo.findings_for_case(rec.case_id), [])

    def test_reports_roundtrip(self):
        rp = ReportRecord(f"rp-{uuid.uuid4()}", self.case.id, "user:u1", self.T, '{"a":1}', "a" * 64)
        self.repo.record_report(rp)
        self.assertEqual(self.repo.get_report(rp.id), rp)
        self.assertEqual(self.repo.reports_for_case(self.case.id), [rp])
        with self.assertRaises(NotFoundError):
            self.repo.get_report("nope")


    # ---- Phase 4: authentication store -----------------------------------------------------------------------
    def make_user(self, name="alice", sid=None, bootstrap=False):
        sid = sid or f"s-{uuid.uuid4()}"
        self.repo.create_user(subject_id=sid, username=name, username_norm=name.lower(), roles=("examiner",),
                              password_hash="argon2id$v=1$m=64,t=1,p=1$AAAA$AAAA", at=self.T, by_actor="admin",
                              bootstrap=bootstrap)
        return sid

    def test_user_state_is_derived_from_events_last_wins(self):
        sid = self.make_user("Alice")
        u = self.repo.get_user(sid)
        self.assertEqual((u.username, u.roles, u.disabled), ("Alice", ("examiner",), False))
        self.assertEqual(self.repo.get_user_by_name("alice").subject_id, sid)
        self.repo.append_user_event(subject_id=sid, action="set_roles", by_actor="a", at=self.T, roles=("admin",))
        self.repo.append_user_event(subject_id=sid, action="disable", by_actor="a", at=self.T)
        self.repo.append_user_event(subject_id=sid, action="set_password", by_actor="a", at=self.T, password_hash="new")
        u = self.repo.get_user(sid)
        self.assertEqual((u.roles, u.disabled, u.password_hash), (("admin",), True, "new"))
        self.repo.append_user_event(subject_id=sid, action="enable", by_actor="a", at=self.T)
        self.assertFalse(self.repo.get_user(sid).disabled)
        self.assertEqual([x.subject_id for x in self.repo.list_users()], [sid])
        with self.assertRaises(NotFoundError):
            self.repo.get_user("nope")
        with self.assertRaises(ValidationError):
            self.repo.append_user_event(subject_id=sid, action="promote", by_actor="a", at=self.T)
        with self.assertRaises(NotFoundError):
            self.repo.append_user_event(subject_id="ghost", action="disable", by_actor="a", at=self.T)

    def test_bootstrap_and_duplicates_are_refused_atomically(self):
        self.make_user("first", bootstrap=True)
        with self.assertRaises(ValidationError):
            self.make_user("second", bootstrap=True)
        with self.assertRaises(ValidationError):
            self.make_user("FIRST")
        self.assertEqual(len(self.repo.list_users()), 1)

    def test_audit_never_contains_password_hashes(self):
        sid = self.make_user("carol")
        self.repo.append_user_event(subject_id=sid, action="set_password", by_actor="a", at=self.T, password_hash="SECRETHASH")
        self.assertNotIn("SECRETHASH", repr([e.payload for e in self.repo.audit_chain()]))
        self.assertNotIn("argon2id", repr([e.payload for e in self.repo.audit_chain()]))

    def test_sessions_revocation_and_invalidating_events(self):
        sid = self.make_user("dave")
        wm = self.repo.get_user(sid).last_event_id
        sess = SessionRecord("c" * 64, sid, self.T, self.T, wm)
        self.repo.record_login(username_norm="dave", subject_id=sid, success=True, at=self.T, detail="ok", session=sess)
        self.assertEqual(self.repo.get_session("c" * 64), sess)
        self.assertEqual(self.repo.invalidating_events_since(sid, wm), 0)
        self.repo.append_user_event(subject_id=sid, action="enable", by_actor="a", at=self.T)
        self.assertEqual(self.repo.invalidating_events_since(sid, wm), 0)  # enable does not invalidate
        self.repo.append_user_event(subject_id=sid, action="revoke_sessions", by_actor="a", at=self.T)
        self.assertEqual(self.repo.invalidating_events_since(sid, wm), 1)
        self.assertFalse(self.repo.get_session("c" * 64).revoked)
        self.repo.revoke_session(token_hash="c" * 64, at=self.T, reason="logout", actor="u")
        self.assertTrue(self.repo.get_session("c" * 64).revoked)
        self.assertEqual(self.repo.revoke_session(token_hash="c" * 64, at=self.T, reason="logout", actor="u"), [])
        with self.assertRaises(NotFoundError):
            self.repo.get_session("d" * 64)
        with self.assertRaises(ValidationError):
            self.repo.record_login(username_norm="dave", subject_id=sid, success=True, at=self.T, detail="ok")

    def test_login_attempts_order_and_unknown_users_stay_out_of_the_audit_chain(self):
        sid = self.make_user("erin")
        before = len(self.repo.audit_chain())
        self.repo.record_login(username_norm="ghost", subject_id=None, success=False, at=self.T, detail="unknown_user")
        self.assertEqual(len(self.repo.audit_chain()), before)
        self.repo.record_login(username_norm="erin", subject_id=sid, success=False, at=self.T, detail="wrong_password")
        self.assertEqual(len(self.repo.audit_chain()), before + 1)
        self.assertEqual(self.repo.recent_logins("ghost", 5), [(False, self.T)])
        self.repo.record_login(username_norm="erin", subject_id=sid, success=False, at=self.T, detail="wrong_password")
        self.assertEqual([ok for ok, _ in self.repo.recent_logins("erin", 1)], [False])
        self.assertTrue(verify_chain(self.repo.audit_chain()).ok)


class SqliteContractTests(RepositoryContract, unittest.TestCase):
    def make_repo(self):
        tmp = tempfile.mkdtemp(prefix="argus-contract-")
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        return SqliteRepository(Path(tmp) / "t.sqlite3")


if __name__ == "__main__":
    unittest.main()
