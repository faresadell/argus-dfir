import hashlib
import os
import stat
import sys
import threading
import tracemalloc
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support import ServiceTestCase, tamper_byte, write_synthetic  # noqa: E402

from argus_core.errors import (EvidenceIntegrityError, NotFoundError, QuotaExceededError,  # noqa: E402
                               ValidationError)
from argus_core.service import EvidenceService, sanitize_filename  # noqa: E402


class IngestTests(ServiceTestCase):
    def test_ingest_records_correct_hashes_and_metadata(self):
        rec, p, digest = self.ingest(source_description="synthetic unit test", acquisition={"tool": "none"})
        data = p.read_bytes()
        self.assertEqual(rec.sha256, digest)
        self.assertEqual(rec.sha256, hashlib.sha256(data).hexdigest())
        self.assertEqual(rec.sha1, hashlib.sha1(data).hexdigest())
        self.assertEqual(rec.md5, hashlib.md5(data).hexdigest())
        self.assertEqual(rec.size_bytes, len(data))
        self.assertEqual(rec.state, "available")
        got = self.svc.repo.get_evidence(rec.id)
        self.assertEqual(got, rec)
        self.assertEqual(got.acquisition, {"tool": "none"})
        self.assertEqual(got.uploaded_by, "examiner1")

    def test_stored_copy_identical_and_read_only_and_source_untouched(self):
        p, digest = self.make_source()
        before = (p.stat().st_mtime_ns, p.stat().st_size)
        rec = self.svc.ingest(self.case.id, p, "examiner1")
        stored = self.stored_path(rec)
        self.assertEqual(hashlib.sha256(stored.read_bytes()).hexdigest(), digest)
        self.assertEqual(stat.S_IMODE(stored.stat().st_mode), 0o444)
        self.assertEqual(stat.S_IMODE(stored.parent.stat().st_mode), 0o555)
        self.assertEqual((p.stat().st_mtime_ns, p.stat().st_size), before)
        self.assertEqual(hashlib.sha256(p.read_bytes()).hexdigest(), digest)
        if os.geteuid() != 0:  # root bypasses permission bits; see store.py limitation note
            with self.assertRaises(PermissionError):
                open(stored, "r+b")

    def test_storage_path_never_uses_user_filename(self):
        rec, _, _ = self.ingest(name="evil name.bin")
        self.assertNotIn("evil", rec.storage_relpath)
        self.assertRegex(rec.storage_relpath, r"^evidence/[0-9a-f-]{36}/original$")

    def test_stream_ingest_from_file_object(self):
        p, digest = self.make_source()
        with open(p, "rb") as f:
            rec = self.svc.ingest(self.case.id, f, "examiner1", original_filename="../../etc/passwd")
        self.assertEqual(rec.sha256, digest)
        self.assertEqual(rec.original_filename, "passwd")

    def test_empty_file_is_accepted_with_correct_hash(self):
        rec, _, _ = self.ingest(name="synthetic-empty.bin", size=0)
        self.assertEqual(rec.size_bytes, 0)
        self.assertEqual(rec.sha256, hashlib.sha256(b"").hexdigest())

    def test_ingest_memory_is_bounded_by_chunk_size(self):
        p = self.src / "synthetic-big.bin"
        digest = write_synthetic(p, 24 * 1024 * 1024)
        svc = EvidenceService.open(self.tmp / "data2", chunk_size=1024 * 1024)
        case = svc.create_case("mem", "tester")
        tracemalloc.start()
        rec = svc.ingest(case.id, p, "examiner1")
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        self.assertEqual(rec.sha256, digest)
        self.assertLess(peak, 8 * 1024 * 1024, f"peak python allocation {peak} bytes for a 24 MiB file")

    def test_declared_hash_mismatch_rejected_and_nothing_stored(self):
        p, _ = self.make_source()
        with self.assertRaises(EvidenceIntegrityError):
            self.svc.ingest(self.case.id, p, "examiner1", declared_sha256="0" * 64)
        self.assertEqual(list(self.svc.store.objects.iterdir()), [])
        self.assertEqual(list(self.svc.store.incoming.iterdir()), [])
        actions = [e.payload["action"] for e in self.svc.repo.audit_chain()]
        self.assertIn("ingest_rejected", actions)

    def test_declared_hash_match_accepted(self):
        p, digest = self.make_source()
        rec = self.svc.ingest(self.case.id, p, "examiner1", declared_sha256=digest.upper(), declared_size=300_000)
        self.assertEqual(rec.sha256, digest)

    def test_declared_size_mismatch_rejected(self):
        p, _ = self.make_source()
        with self.assertRaises(EvidenceIntegrityError):
            self.svc.ingest(self.case.id, p, "examiner1", declared_size=1)
        self.assertEqual(list(self.svc.store.incoming.iterdir()), [])

    def test_quota_enforced_and_cleaned_up(self):
        p, _ = self.make_source(size=500_000)
        with self.assertRaises(QuotaExceededError):
            self.svc.ingest(self.case.id, p, "examiner1", max_bytes=100_000)
        self.assertEqual(list(self.svc.store.objects.iterdir()), [])
        self.assertEqual(list(self.svc.store.incoming.iterdir()), [])

    def test_invalid_sources_rejected(self):
        with self.assertRaises(ValidationError):
            self.svc.ingest(self.case.id, self.src / "does-not-exist", "examiner1")
        with self.assertRaises(ValidationError):
            self.svc.ingest(self.case.id, self.src, "examiner1")  # directory
        p, _ = self.make_source()
        link = self.src / "link.bin"
        link.symlink_to(p)
        with self.assertRaises(ValidationError):
            self.svc.ingest(self.case.id, link, "examiner1")
        fifo = self.src / "fifo"
        os.mkfifo(fifo)
        with self.assertRaises(ValidationError):
            self.svc.ingest(self.case.id, fifo, "examiner1")
        self.assertEqual(list(self.svc.store.incoming.iterdir()), [])

    def test_invalid_actor_and_unknown_case(self):
        p, _ = self.make_source()
        for bad in ("", "   ", None, "a\nb", "x" * 300):
            with self.assertRaises(ValidationError):
                self.svc.ingest(self.case.id, p, bad)
        with self.assertRaises(NotFoundError):
            self.svc.ingest("00000000-0000-0000-0000-000000000000", p, "examiner1")
        self.assertEqual(list(self.svc.store.objects.iterdir()), [])

    def test_sanitize_filename(self):
        self.assertEqual(sanitize_filename("..\\..\\win\\sys.dll"), "sys.dll")
        self.assertEqual(sanitize_filename("a\x00b\x1f.txt"), "ab.txt")
        self.assertEqual(sanitize_filename(".."), "unnamed")
        self.assertEqual(len(sanitize_filename("x" * 1000)), 255)

    def test_arabic_filename_and_metadata_roundtrip(self):
        rec, _, _ = self.ingest(original_filename="دليل-تجريبي.bin", source_description="وصف تجريبي")
        got = self.svc.repo.get_evidence(rec.id)
        self.assertEqual(got.original_filename, "دليل-تجريبي.bin")
        self.assertEqual(got.source_description, "وصف تجريبي")
        self.assertTrue(self.svc.verify_custody_chain(rec.id).ok)


class CustodyAndVerifyTests(ServiceTestCase):
    def test_ingest_creates_custody_event_and_valid_anchored_chains(self):
        rec, _, _ = self.ingest()
        log = self.svc.custody_log(rec.id)
        self.assertEqual([e.action for e in log], ["uploaded"])
        self.assertEqual(log[0].details["sha256"], rec.sha256)
        rep = self.svc.verify_custody_chain(rec.id)
        self.assertTrue(rep.ok, rep)
        self.assertEqual(rep.anchored_entries, 1)
        self.assertTrue(self.svc.verify_audit_chain().ok)

    def test_verify_match_appends_custody_and_integrity_check(self):
        rec, _, _ = self.ingest()
        res = self.svc.verify(rec.id, "examiner2", "periodic")
        self.assertEqual(res.result, "match")
        self.assertEqual(res.state_after, "available")
        self.assertEqual([e.action for e in self.svc.custody_log(rec.id)], ["uploaded", "verified"])
        checks = self.svc.repo.integrity_checks(rec.id)
        self.assertEqual(checks[0]["result"], "match")
        self.assertEqual(checks[0]["context"], "periodic")
        self.assertTrue(self.svc.verify_custody_chain(rec.id).ok)

    def test_single_byte_modification_detected_and_quarantined(self):
        rec, _, digest = self.ingest()
        tamper_byte(self.stored_path(rec), 1234)
        res = self.svc.verify(rec.id, "examiner2")
        self.assertEqual(res.result, "mismatch")
        self.assertNotEqual(res.computed_sha256, digest)
        self.assertEqual(res.state_after, "quarantined")
        self.assertEqual([e.action for e in self.svc.custody_log(rec.id)],
                         ["uploaded", "integrity_failure", "quarantined"])
        self.assertTrue(self.svc.verify_custody_chain(rec.id).ok)  # the log itself is intact

    def test_truncation_detected(self):
        rec, _, _ = self.ingest()
        os.chmod(self.stored_path(rec).parent, 0o700)
        os.chmod(self.stored_path(rec), 0o644)
        with open(self.stored_path(rec), "r+b") as f:
            f.truncate(10)
        res = self.svc.verify(rec.id, "examiner2")
        self.assertEqual(res.result, "mismatch")
        self.assertIn("size 10", res.detail)

    def test_missing_file_detected(self):
        rec, _, _ = self.ingest()
        os.chmod(self.stored_path(rec).parent, 0o700)
        os.unlink(self.stored_path(rec))
        res = self.svc.verify(rec.id, "examiner2")
        self.assertEqual(res.result, "missing")
        self.assertEqual(res.state_after, "quarantined")

    def test_open_for_analysis_gate(self):
        rec, _, _ = self.ingest()
        path = self.svc.open_for_analysis(rec.id, "worker", "unit-test")
        self.assertEqual(path, self.stored_path(rec))
        tamper_byte(path)
        with self.assertRaises(EvidenceIntegrityError):
            self.svc.open_for_analysis(rec.id, "worker", "unit-test")
        # once quarantined it stays denied even if the bytes are restored
        tamper_byte(path)
        with self.assertRaises(EvidenceIntegrityError):
            self.svc.open_for_analysis(rec.id, "worker", "unit-test")
        actions = [e.payload["action"] for e in self.svc.repo.audit_chain()]
        self.assertIn("analysis_access_granted", actions)
        self.assertEqual(actions.count("analysis_access_denied"), 2)

    def test_invalid_context_and_unknown_evidence(self):
        rec, _, _ = self.ingest()
        with self.assertRaises(ValidationError):
            self.svc.verify(rec.id, "examiner", "whenever")
        with self.assertRaises(NotFoundError):
            self.svc.verify("00000000-0000-0000-0000-000000000000", "examiner")

    def test_state_survives_reopen(self):
        rec, _, _ = self.ingest()
        svc2 = EvidenceService.open(self.data)
        self.assertEqual(svc2.repo.get_evidence(rec.id), rec)
        self.assertTrue(svc2.verify_custody_chain(rec.id).ok)

    def test_concurrent_verifications_keep_chain_valid(self):
        rec, _, _ = self.ingest()
        errors = []

        def work():
            try:
                for _ in range(5):
                    self.svc.verify(rec.id, "examiner-t")
            except Exception as e:  # noqa: BLE001
                errors.append(e)

        threads = [threading.Thread(target=work) for _ in range(6)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        self.assertEqual(errors, [])
        self.assertEqual(len(self.svc.custody_log(rec.id)), 31)
        self.assertTrue(self.svc.verify_custody_chain(rec.id).ok)
        self.assertTrue(self.svc.verify_audit_chain().ok)


if __name__ == "__main__":
    unittest.main()
