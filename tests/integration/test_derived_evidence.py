"""Derived evidence (preserved deleted-file content) through the REAL service: same ingest path as any evidence, re-checked authorization, idempotence, provenance. No tool is needed."""
import hashlib
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import support  # noqa: E402
import support_files  # noqa: E402

from argus_core.errors import AuthorizationError, ValidationError  # noqa: E402
from argus_core.hashchain import verify_chain  # noqa: E402


class Derived(support.ServiceTestCase):
    def setUp(self):
        super().setUp()
        self.parent = self.svc.ingest(self.examiner, self.case.id, support_files.make_pdf(self.src / "doc.pdf"))
        self.data = b"MZ recovered content " * 20
        self.prov = {"method": "test", "inode": 7, "path": "a/b.exe", "derivation_key": "icat:0:7"}
        self.actor = f"engine:{self.examiner.actor_id}"

    def test_ingested_through_the_normal_path_with_provenance_custody_and_audit(self):
        rec, reused = self.svc._ingest_derived_as(self.actor, self.case.id, self.data, filename="recovered-b.exe", parent=self.parent, provenance=self.prov)
        self.assertFalse(reused)
        self.assertEqual(rec.sha256, hashlib.sha256(self.data).hexdigest())
        self.assertEqual((rec.acquisition["derived_from"], rec.acquisition["parent_sha256"], rec.acquisition["inode"]), (self.parent.id, self.parent.sha256, 7))
        self.assertEqual(self.svc.verify(self.examiner, rec.id).result, "match")                                                         # stored bytes re-hash to the recorded digest
        self.assertTrue(self.svc.verify_custody_chain(self.examiner, rec.id).ok)
        self.assertEqual(self.svc.get_evidence(self.examiner, self.parent.id).sha256, self.parent.sha256)               # the parent is untouched
        self.assertTrue(self.svc.verify_audit_chain(self.admin).ok)

    def test_idempotent_per_parent_and_key(self):
        a, _ = self.svc._ingest_derived_as(self.actor, self.case.id, self.data, filename="x", parent=self.parent, provenance=self.prov)
        b, reused = self.svc._ingest_derived_as(self.actor, self.case.id, self.data, filename="x", parent=self.parent, provenance=self.prov)
        self.assertEqual((a.id, reused), (b.id, True))
        c, reused2 = self.svc._ingest_derived_as(self.actor, self.case.id, self.data, filename="x", parent=self.parent, provenance={**self.prov, "derivation_key": "icat:0:8"})
        self.assertNotEqual(c.id, a.id)
        self.assertFalse(reused2)

    def test_authorization_is_rechecked_for_the_user_the_engine_acts_for(self):
        with self.assertRaises(AuthorizationError):                                   # admin may not add evidence (separation of duties)
            self.svc._ingest_derived_as(f"engine:{self.admin.actor_id}", self.case.id, self.data, filename="x", parent=self.parent, provenance=self.prov)
        with self.assertRaises(AuthorizationError):                                   # not a user actor
            self.svc._ingest_derived_as("engine:service:x", self.case.id, self.data, filename="x", parent=self.parent, provenance=self.prov)
        other = self.svc.create_case(self.examiner, "other case")
        with self.assertRaises(AuthorizationError):                                   # the parent must belong to the case it is ingested into
            self.svc._ingest_derived_as(self.actor, other.id, self.data, filename="x", parent=self.parent, provenance=self.prov)

    def test_empty_content_is_refused(self):
        with self.assertRaises(ValidationError):
            self.svc._ingest_derived_as(self.actor, self.case.id, b"", filename="x", parent=self.parent, provenance=self.prov)

    def test_a_user_without_case_access_cannot_have_content_preserved_into_the_case(self):
        self.svc._ingest_derived_as(f"engine:{self.examiner2.actor_id}", self.case.id, self.data, filename="x", parent=self.parent, provenance=self.prov)     # member: allowed
        self.svc.revoke_case_access(self.examiner, self.case.id, "u-ex2")
        with self.assertRaises(AuthorizationError):
            self.svc._ingest_derived_as(f"engine:{self.examiner2.actor_id}", self.case.id, self.data, filename="y", parent=self.parent, provenance={**self.prov, "derivation_key": "k2"})


if __name__ == "__main__":
    unittest.main()
