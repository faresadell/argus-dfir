import sqlite3
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support import ServiceTestCase  # noqa: E402


class DatabaseTamperTests(ServiceTestCase):
    def db(self):
        return sqlite3.connect(self.svc.repo.db_path, isolation_level=None)

    def test_triggers_block_update_and_delete_of_append_only_tables(self):
        rec, _, _ = self.ingest()
        self.svc.verify(self.examiner2, rec.id)  # ensures integrity_checks has a row so its triggers can fire
        c = self.db()
        for sql in ("UPDATE custody_events SET actor='x'", "DELETE FROM custody_events",
                    "UPDATE audit_log SET actor='x'", "DELETE FROM audit_log",
                    "UPDATE integrity_checks SET result='match'", "DELETE FROM integrity_checks",
                    "DELETE FROM evidence_items"):
            with self.assertRaises(sqlite3.IntegrityError, msg=sql):
                c.execute(sql)
        c.close()

    def test_evidence_hash_and_path_are_immutable_and_quarantine_is_sticky(self):
        rec, _, _ = self.ingest()
        c = self.db()
        for sql in ("UPDATE evidence_items SET sha256='%s'" % ("a" * 64),
                    "UPDATE evidence_items SET size_bytes=1",
                    "UPDATE evidence_items SET storage_relpath='evidence/x/original'",
                    "UPDATE evidence_items SET uploaded_by='someone-else'"):
            with self.assertRaises(sqlite3.IntegrityError, msg=sql):
                c.execute(sql)
        c.execute("UPDATE evidence_items SET state='quarantined'")  # allowed transition
        with self.assertRaises(sqlite3.IntegrityError):
            c.execute("UPDATE evidence_items SET state='available'")  # not allowed back
        c.close()

    def test_lineage_columns_are_all_or_nothing(self):
        rec, _, _ = self.ingest()
        c = self.db()
        with self.assertRaises(sqlite3.IntegrityError):
            c.execute("INSERT INTO evidence_items(id,case_id,parent_evidence_id,original_filename,storage_relpath,"
                      "size_bytes,sha256,sha1,md5,source_description,acquisition_json,uploaded_by,uploaded_at,state)"
                      " VALUES ('d1',?,?, 'f','evidence/d1/original',0,?, 'a','b','', '{}','u','t','available')",
                      (self.case.id, rec.id, "0" * 64))
        c.close()

    def _drop_triggers(self, c):
        for name in ("custody_no_update", "custody_no_delete", "audit_no_update", "audit_no_delete"):
            c.execute(f"DROP TRIGGER {name}")

    def test_edit_with_triggers_removed_is_caught_by_chain_verification(self):
        rec, _, _ = self.ingest()
        self.svc.verify(self.examiner2, rec.id)
        c = self.db()
        self._drop_triggers(c)
        c.execute("UPDATE custody_events SET actor='forged' WHERE seq=1")
        c.close()
        rep = self.svc.verify_custody_chain(self.examiner, rec.id)
        self.assertFalse(rep.ok)
        self.assertEqual(rep.broken_at_seq, 1)

    def test_forged_row_with_valid_recomputed_hash_is_caught_by_anchor(self):
        from argus_core.hashchain import compute_entry_hash
        from argus_core.repository import custody_payload
        rec, _, _ = self.ingest()
        self.svc.verify(self.examiner2, rec.id)
        ev = self.svc.repo.custody_events(rec.id)
        c = self.db()
        self._drop_triggers(c)
        # attacker rewrites entry 2 and recomputes its hash: internally consistent chain...
        forged_details = {**ev[1].details, "result": "match", "detail": "forged"}
        h = compute_entry_hash(2, ev[0].entry_hash,
                               custody_payload(rec.id, "verified", "attacker", ev[1].at, forged_details))
        import json
        c.execute("UPDATE custody_events SET actor='attacker', details_json=?, entry_hash=? WHERE seq=2",
                  (json.dumps(forged_details, sort_keys=True, separators=(",", ":"), ensure_ascii=False), h))
        c.close()
        rep = self.svc.verify_custody_chain(self.examiner, rec.id)
        self.assertFalse(rep.ok)
        self.assertIn("anchored hash differs", rep.reason)

    def test_tail_truncation_is_detected_via_external_anchor(self):
        rec, _, _ = self.ingest()
        self.svc.verify(self.examiner2, rec.id)
        self.svc.verify(self.examiner2, rec.id)
        c = self.db()
        self._drop_triggers(c)
        c.execute("DELETE FROM custody_events WHERE seq>=3")
        c.close()
        rep = self.svc.verify_custody_chain(self.examiner, rec.id)
        self.assertFalse(rep.ok)
        self.assertIn("anchored entry missing", rep.reason)

    def test_wiped_anchor_log_fails_closed(self):
        rec, _, _ = self.ingest()
        for f in self.svc.anchors.dir.glob("*.anchor"):
            f.unlink()
        self.assertFalse(self.svc.verify_custody_chain(self.examiner, rec.id).ok)
        self.assertFalse(self.svc.verify_audit_chain(self.admin).ok)

    def test_corrupt_anchor_log_fails_closed(self):
        rec, _, _ = self.ingest()
        (self.svc.anchors.dir / f"custody-{rec.id}.anchor").write_text("garbage\n")
        rep = self.svc.verify_custody_chain(self.examiner, rec.id)
        self.assertFalse(rep.ok)
        self.assertIn("anchor log corrupt", rep.reason)

    def test_tampered_storage_path_cannot_escape_store(self):
        from argus_core.errors import ValidationError
        with self.assertRaises(ValidationError):
            self.svc.store.path_for("../../../etc/passwd")


if __name__ == "__main__":
    unittest.main()
