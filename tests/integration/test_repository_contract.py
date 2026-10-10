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

from argus_core.errors import NotFoundError  # noqa: E402
from argus_core.hashchain import verify_chain  # noqa: E402
from argus_core.models import Case, EvidenceRecord  # noqa: E402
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


class SqliteContractTests(RepositoryContract, unittest.TestCase):
    def make_repo(self):
        tmp = tempfile.mkdtemp(prefix="argus-contract-")
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        return SqliteRepository(Path(tmp) / "t.sqlite3")


if __name__ == "__main__":
    unittest.main()
