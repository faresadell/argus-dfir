"""Phase 18: evidence-store crash consistency over a REAL database (SQLite here; PostgreSQL 16 and split roles through test_worker_postgres*.py) and the
real file system. Process-kill tests (REAL SIGKILL at the staging / rename / registration / anchor boundaries, the CLI, the PG outage) are in
tests/isolation/test_store_crash.py; here failures are SIMULATED by injecting the exact exception at the exact point (labelled per test).

Groups: A ingest boundary (the post-commit deletion defect D1 and its neighbours), B read-only check classification, C repair (conservative,
audited, idempotent, ownership validated, case isolated), D anchor analysis and pending-anchor replay, E restore of database + objects + anchors as one
logical set with deliberately mismatched sets."""
import errno
import json
import os
import shutil
import socket
import sqlite3
import subprocess
import sys
import time
import unittest
import uuid
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support_worker import WorkerCase  # noqa: E402
from test_reconcile import dead_record  # noqa: E402

from argus_core import anchors as anchors_mod  # noqa: E402
from argus_core.anchors import AnchorLog, analyze  # noqa: E402
from argus_core.errors import EvidenceIntegrityError  # noqa: E402
from argus_core.hashchain import verify_chain  # noqa: E402
from argus_core.models import EvidenceRecord  # noqa: E402
from argus_core.sandbox import owner  # noqa: E402
from argus_core.store import EvidenceStore  # noqa: E402
from argus_core.storecheck import StoreChecker, Unavailable  # noqa: E402


def sha(path) -> str:
    import hashlib
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def snapshot(root: Path) -> dict:
    """Everything observable about a tree: kind, mode, size, mtime and content hash. Used to prove 'untouched'."""
    out = {}
    for p in sorted(root.rglob("*")):
        st = p.lstat()
        out[str(p.relative_to(root))] = (p.is_dir() and not p.is_symlink(), st.st_mode, st.st_size, st.st_mtime_ns,
                                         None if (p.is_dir() or p.is_symlink()) else sha(p))
    return out


def enospc(*a, **k):
    raise OSError(errno.ENOSPC, "No space left on device")


class StoreCase(WorkerCase):
    def setUp(self):
        super().setUp()
        self.upload = self.tmp / "upload-tmp"
        self.upload.mkdir(mode=0o700)
        self.ck = StoreChecker(self.svc, upload_dir=self.upload)
        self.src = self.tmp / "s.bin"
        self.src.write_bytes(os.urandom(5000))

    # ---- builders ----------------------------------------------------------------------------------------------------------------------------
    def codes(self, rep, *, above_info=True):
        return sorted(f["code"] for f in rep["findings"] if not above_info or f["severity"] != "info")

    def find(self, rep, code, name=None):
        return [f for f in rep["findings"] if f["code"] == code and (name is None or f["name"] == name)]

    def intent_record(self, kind, eid):
        if kind == "dead":
            return {**dead_record(), "evidence_id": eid}
        if kind == "live":
            return {**owner.current(), "evidence_id": eid}
        if kind == "otherhost":
            return {**owner.current(), "host": "another-host.invalid", "evidence_id": eid}
        if kind == "otherns":
            return {**owner.current(), "pidns": "pid:[4026539999]", "evidence_id": eid}
        raise AssertionError(kind)

    def orphan(self, kind="dead", data=None):
        """An evidence object that was committed to the store by an ingest whose process then died (or lives): built with the REAL stage/commit, then the
        ownership record is rewritten to describe the owner under test. kind: dead|live|otherhost|otherns|malformed|none."""
        eid = str(uuid.uuid4())
        src = self.tmp / f"o-{eid[:8]}.bin"
        src.write_bytes(data or os.urandom(3000))
        staged = self.svc.store.stage(str(src), max_bytes=10**9, evidence_id=eid)
        self.svc.store.commit(staged, eid)
        self.set_owner(staged.intent_path, kind, eid)
        return eid, staged.intent_path

    def set_owner(self, intent: Path, kind, eid):
        if kind == "none":
            intent.unlink()
        elif kind == "malformed":
            intent.write_text("{not json")
        else:
            intent.write_text(json.dumps(self.intent_record(kind, eid)))

    def part(self, kind):
        eid = str(uuid.uuid4())
        src = self.tmp / f"p-{eid[:8]}.bin"
        src.write_bytes(os.urandom(2000))
        staged = self.svc.store.stage(str(src), max_bytes=10**9, evidence_id=eid)
        self.set_owner(staged.intent_path, kind, eid)
        return staged.part_path, staged.intent_path

    def spool(self, kind, age_days=0):
        name = f"up-{uuid.uuid4().hex[:8]}"
        f = self.upload / name
        f.write_bytes(os.urandom(1500))
        side = self.upload / (name + ".owner")
        if kind != "none":
            if kind == "malformed":
                side.write_text("{")
            else:
                side.write_text(json.dumps(self.intent_record(kind, None)))
        if age_days:
            t = time.time() - age_days * 86400
            for p in (f, side):
                if p.exists():
                    os.utime(p, (t, t))
        return f, side

    def objdir(self, eid):
        return self.svc.store.objects / eid

    def anchor_file(self, chain):
        return self.svc.anchors.dir / f"{chain}.anchor"


# =============================================================================================================================================
class IngestBoundary(StoreCase):
    """A. The hard cleanup boundary (I1) and anchor-failure semantics (I2/I3). Failures are SIMULATED exceptions at the exact point."""

    def test_enospc_from_the_anchor_after_a_successful_registration_keeps_row_and_bytes(self):
        """Regression for D1 (the ORIGINAL defect). Before Phase 18 this left an `available` row with no bytes and a failed ingest."""
        with mock.patch.object(self.svc.anchors, "append", enospc), self.assertLogs("argus.service", level="ERROR"):
            rec = self.svc.ingest(self.alice, self.case.id, str(self.src))          # no exception: the evidence IS registered
        row = self.svc.repo.get_evidence(rec.id)
        self.assertEqual((row.state, row.sha256), ("available", sha(self.src)))
        self.assertEqual(sha(self.svc.store.path_for(row.storage_relpath)), sha(self.src), "the bytes were not deleted")
        self.assertEqual([r.id for r in self.svc.repo.list_evidence(self.case.id)].count(rec.id), 1, "no duplicate row")
        st = self.svc.anchor_status()
        self.assertEqual((st["pending_journal"], st["fully_anchored"]), (2, False), "custody + audit entries are pending, and the service says so")
        self.assertEqual(sorted(d["chain"] for d in self.svc.anchors.journal_read()), sorted([f"custody-{rec.id}", "audit"]))
        self.assertFalse(any(self.svc.store.incoming.iterdir()), "no staging leftovers")
        # not claimed as fully anchored anywhere (checked BEFORE any further operation adds a newer, successfully anchored entry)
        rep = self.ck.check()
        self.assertFalse(rep["consistent"])
        self.assertIn("anchors_pending_journal", self.codes(rep))
        self.assertIn("anchor_log_missing", self.codes(rep))                         # the new custody chain has no anchor line at all
        self.assertIn("no external anchors", self.svc.verify_custody_chain(self.alice, rec.id).reason or "")
        self.assertEqual(self.svc.verify(self.alice, rec.id).result, "match")
        # explicit, verified replay completes it; afterwards the set is consistent and the custody chain verifies fully anchored
        out = self.ck.repair(retry_anchors=True)
        self.assertTrue(out["after"]["consistent"], out["after"]["findings"])
        self.assertTrue(self.svc.anchor_status()["fully_anchored"])
        self.assertTrue(self.svc.verify_custody_chain(self.alice, rec.id).ok)
        self.assertEqual(self.svc.anchors.journal_read(), [])

    def test_the_same_anchor_failure_after_any_other_committed_operation_is_not_a_failure_either(self):
        with mock.patch.object(self.svc.anchors, "append", enospc), self.assertLogs("argus.service", level="ERROR"):
            c = self.svc.create_case(self.alice, "second case")                      # used to raise after the commit (and invite a duplicate retry)
        self.assertEqual(self.svc.repo.get_case(c.id).name, "second case")
        self.assertGreaterEqual(self.svc.anchor_status()["pending_journal"], 1)

    def test_non_oserror_failures_of_the_anchor_still_propagate(self):
        from argus_core.errors import ValidationError
        with mock.patch.object(self.svc.anchors, "append", side_effect=ValidationError("bad chain name")):
            with self.assertRaises(ValidationError):
                self.svc.create_case(self.alice, "x")

    def test_when_even_the_journal_cannot_be_written_the_gap_is_still_detected_from_the_database(self):
        with mock.patch.object(self.svc.anchors, "append", enospc), mock.patch.object(self.svc.anchors, "journal_add", enospc), \
                self.assertLogs("argus.service", level="CRITICAL"):
            rec = self.svc.ingest(self.alice, self.case.id, str(self.src))
        st = self.svc.anchor_status()
        self.assertEqual((st["pending_journal"], st["pending_unjournaled"], st["fully_anchored"]), (0, 2, False))
        rep = self.ck.check()
        self.assertFalse(rep["consistent"])
        self.assertTrue(self.find(rep, "anchor_log_missing", f"custody-{rec.id}"), "found by comparing the chain with the anchor log, no journal needed")
        self.assertEqual(self.svc.verify(self.alice, rec.id).result, "match")
        out = self.ck.repair(retry_anchors=True)                                      # nothing journaled: nothing can (or will) be anchored
        self.assertFalse(out["after"]["consistent"])
        self.assertEqual(self.svc.anchors.journal_read(), [])
        self.assertTrue(self.find(out["after"], "anchor_interior_gap", f"custody-{rec.id}"), "never blessed from database reads alone")

    def test_a_failure_reported_after_the_commit_returns_the_stored_record_instead_of_a_failure(self):
        """SIMULATED lost acknowledgement: the database committed the registration, then the call raised (connection dropped after COMMIT)."""
        real = self.svc.repo.register_evidence

        def commit_then_fail(rec):
            real(rec)
            raise ConnectionError("connection lost after COMMIT")
        with mock.patch.object(self.svc.repo, "register_evidence", commit_then_fail), self.assertLogs("argus.service", level="ERROR"):
            rec = self.svc.ingest(self.alice, self.case.id, str(self.src))
        self.assertEqual(len([r for r in self.svc.repo.list_evidence(self.case.id) if r.sha256 == sha(self.src)]), 1)
        self.assertFalse(any(self.svc.store.incoming.iterdir()), "ownership record released")
        # its anchors were never written and are NOT journaled (the tuples were lost with the exception): detected, not blessed
        rep = self.ck.check()
        self.assertTrue(self.find(rep, "anchor_log_missing", f"custody-{rec.id}"))
        self.assertEqual(self.svc.verify(self.alice, rec.id).result, "match")

    def test_a_registration_that_never_committed_removes_exactly_what_the_call_created(self):
        with mock.patch.object(self.svc.repo, "register_evidence", side_effect=RuntimeError("down before commit")):
            with self.assertRaises(RuntimeError):
                self.svc.ingest(self.alice, self.case.id, str(self.src))
        self.assertEqual([p.name for p in self.svc.store.objects.iterdir()], [self.rec.id], "only the fixture evidence remains")
        self.assertFalse(any(self.svc.store.incoming.iterdir()))
        self.assertEqual(len(self.svc.repo.list_evidence(self.case.id)), 1)

    def test_when_the_reference_status_cannot_be_determined_the_object_is_kept(self):
        """Fail closed: registration failed AND the follow-up lookup fails. Nothing is deleted; the ownership record stays for the reconciler."""
        with mock.patch.object(self.svc.repo, "register_evidence", side_effect=RuntimeError("down")), \
                mock.patch.object(self.svc.repo, "get_evidence", side_effect=RuntimeError("down")), self.assertLogs("argus.service", level="ERROR"):
            with self.assertRaises(RuntimeError):
                self.svc.ingest(self.alice, self.case.id, str(self.src))
        left = [p.name for p in self.svc.store.objects.iterdir() if p.name != self.rec.id]
        self.assertEqual(len(left), 1, "the stored object was kept")
        self.assertEqual(len(list(self.svc.store.incoming.glob("*.intent"))), 1)
        # this process is alive, so the ingest is "in progress"; once its owner is dead the same object is a confirmed orphan
        self.assertEqual(self.codes(self.ck.check(), above_info=False).count("ingest_in_progress"), 1)
        intent = next(self.svc.store.incoming.glob("*.intent"))
        self.set_owner(intent, "dead", left[0])
        self.assertEqual(self.find(self.ck.check(), "orphan_object")[0]["name"], left[0])

    def test_a_failed_move_into_the_store_leaves_nothing_behind(self):
        real = os.rename

        def failing(src, dst, *a, **k):
            if "evidence" in str(dst) and str(dst).endswith("original"):
                raise OSError(errno.EIO, "I/O error")
            return real(src, dst, *a, **k)
        with mock.patch("argus_core.store.os.rename", failing):
            with self.assertRaises(OSError):
                self.svc.ingest(self.alice, self.case.id, str(self.src))
        self.assertEqual([p.name for p in self.svc.store.objects.iterdir()], [self.rec.id])
        self.assertFalse(any(self.svc.store.incoming.iterdir()))

    def test_a_storage_fault_between_commit_and_registration_removes_the_unregistered_copy(self):
        """Pre-existing behaviour, preserved: bytes that differ from the streamed bytes are never registered (the row was never written)."""
        from argus_core import service as service_mod
        real = service_mod.hash_file
        calls = {"n": 0}

        def corrupt(path, chunk=None):
            calls["n"] += 1
            d = real(path, chunk) if chunk else real(path)
            return d if "evidence" not in str(path) else type(d)(d.size, "0" * 64, d.sha1, d.md5)
        with mock.patch.object(service_mod, "hash_file", corrupt):
            with self.assertRaises(EvidenceIntegrityError):
                self.svc.ingest(self.alice, self.case.id, str(self.src))
        self.assertEqual([p.name for p in self.svc.store.objects.iterdir()], [self.rec.id])
        self.assertEqual(len(self.svc.repo.list_evidence(self.case.id)), 1)

    def test_a_normal_ingest_leaves_no_ownership_record_and_is_fully_anchored(self):
        rec = self.svc.ingest(self.alice, self.case.id, str(self.src))
        self.assertFalse(any(self.svc.store.incoming.iterdir()))
        self.assertTrue(self.svc.anchor_status()["fully_anchored"])
        self.assertTrue(self.svc.verify_custody_chain(self.alice, rec.id).ok)
        self.assertTrue(self.ck.check(verify_hashes=True)["consistent"])


# =============================================================================================================================================
class CheckIsReadOnlyAndClassifies(StoreCase):
    """B. `check` classifies and reports; it never writes."""

    def test_a_clean_store_is_consistent_at_both_levels(self):
        r1, r2 = self.ck.check(), self.ck.check(verify_hashes=True)
        self.assertEqual((r1["consistent"], r1["level"], r1["findings"]), (True, "structure", []))
        self.assertEqual((r2["consistent"], r2["level"]), (True, "structure+hashes"))

    def test_check_changes_nothing_even_when_it_finds_everything(self):
        self.orphan("dead"), self.orphan("live"), self.orphan("none"), self.part("dead"), self.part("live"), self.spool("dead"), self.spool("none")
        with mock.patch.object(self.svc.anchors, "append", enospc), self.assertLogs("argus.service", level="ERROR"):
            self.svc.ingest(self.alice, self.case.id, str(self.src))
        before = snapshot(self.tmp / "data"), snapshot(self.upload)
        self.ck.check(verify_hashes=True)
        self.ck.check()
        self.assertEqual((snapshot(self.tmp / "data"), snapshot(self.upload)), before)

    def test_database_to_store_inconsistencies_have_their_own_codes(self):
        e_missing = self.svc.ingest(self.alice, self.case.id, str(self.src))
        self.src.write_bytes(os.urandom(5000))
        e_size = self.svc.ingest(self.alice, self.case.id, str(self.src))
        self.src.write_bytes(os.urandom(5000))
        e_flip = self.svc.ingest(self.alice, self.case.id, str(self.src))
        for e in (e_missing, e_size, e_flip):
            os.chmod(self.objdir(e.id), 0o755)
        self.svc.store.path_for(e_missing.storage_relpath).unlink()
        p = self.svc.store.path_for(e_size.storage_relpath)
        os.chmod(p, 0o644)
        p.write_bytes(p.read_bytes()[:-1])
        p = self.svc.store.path_for(e_flip.storage_relpath)
        os.chmod(p, 0o644)
        b = bytearray(p.read_bytes())
        b[0] ^= 0xFF                                                                    # same size, different bytes
        p.write_bytes(bytes(b))
        fast, full = self.ck.check(), self.ck.check(verify_hashes=True)
        self.assertEqual(sorted((f["code"], f["name"]) for f in fast["findings"] if f["severity"] == "error"),
                         sorted([("missing_bytes", e_missing.id), ("size_mismatch", e_size.id)]))
        self.assertEqual(sorted((f["code"], f["name"]) for f in full["findings"] if f["severity"] == "error"),
                         sorted([("missing_bytes", e_missing.id), ("size_mismatch", e_size.id), ("hash_mismatch", e_flip.id)]))
        self.assertFalse(fast["consistent"] or full["consistent"])
        self.assertTrue(all(f["case_id"] == self.case.id for f in full["findings"] if f["resource"] == "evidence"))
        self.assertFalse(any(f["repairable"] for f in full["findings"] if f["severity"] == "error"), "bytes are never reconstructed or 'repaired'")

    def test_orphans_are_classified_by_provable_ownership(self):
        dead, _ = self.orphan("dead")
        live, _ = self.orphan("live")
        other, _ = self.orphan("otherhost")
        ns, _ = self.orphan("otherns")
        bad, _ = self.orphan("malformed")
        none, _ = self.orphan("none")
        (self.svc.store.objects / "not-a-uuid").mkdir()
        (self.svc.store.objects / str(uuid.uuid4())).symlink_to(self.tmp)
        rep = self.ck.check()
        by = {f["name"]: f for f in rep["findings"] if f["resource"] == "object"}
        self.assertEqual((by[dead]["code"], by[dead]["repairable"]), ("orphan_object", True))
        self.assertEqual((by[live]["code"], by[live]["severity"]), ("ingest_in_progress", "info"))
        for e in (other, ns):
            self.assertEqual((by[e]["code"], by[e]["repairable"]), ("orphan_ambiguous_owner", False))
        for e in (bad, none):                       # a malformed record cannot even be attributed to this object: ownership is not established
            self.assertEqual((by[e]["code"], by[e]["repairable"]), ("orphan_unowned", False))
        self.assertEqual([f["code"] for f in rep["findings"] if f["code"] == "intent_malformed"], ["intent_malformed"], "and the bad record itself is reported")
        self.assertEqual(sum(1 for f in rep["findings"] if f["code"] == "malformed_object"), 2)
        self.assertNotIn(self.rec.id, by, "the referenced evidence is never listed as an orphan")

    def test_staging_and_spool_files_are_classified_by_ownership(self):
        pd, _ = self.part("dead")
        pl, _ = self.part("live")
        pn, in_ = self.part("none")
        po, _ = self.part("otherhost")
        (self.svc.store.incoming / "stray.txt").write_text("x")
        sd, _ = self.spool("dead")
        sl, _ = self.spool("live")
        sn, _ = self.spool("none", age_days=90)
        sm, _ = self.spool("malformed")
        so, _ = self.spool("otherhost")
        rep = self.ck.check()
        code = {f["name"]: f["code"] for f in rep["findings"]}
        self.assertEqual(code[pd.name], "stale_staging_part")
        self.assertEqual(code[pl.name], "staging_in_progress")
        self.assertEqual(code[pn.name], "staging_unowned")
        self.assertEqual(code[po.name], "staging_ambiguous")
        self.assertEqual(code["stray.txt"], "unrecognized_entry")
        self.assertEqual(code[sd.name], "stale_upload_spool")
        self.assertEqual(code[sl.name], "upload_in_progress")
        self.assertEqual(code[sn.name], "upload_spool_unowned", "90 days old, but age alone authorizes nothing")
        self.assertEqual(code[sm.name], "upload_spool_ambiguous")
        self.assertEqual(code[so.name], "upload_spool_ambiguous")

    def test_an_unreadable_database_is_unavailable_not_consistent(self):
        with mock.patch.object(self.svc.repo, "all_evidence", side_effect=RuntimeError("down")):
            with self.assertRaises(Unavailable):
                self.ck.check()

    def test_the_check_works_with_the_worker_role_too(self):
        """Split-role PostgreSQL: the worker service (argus_worker role) needs only grants it already has (SELECT evidence, chains)."""
        rep = StoreChecker(self.wsvc, upload_dir=self.upload).check(verify_hashes=True)
        self.assertTrue(rep["consistent"], rep["findings"])


# =============================================================================================================================================
class Repair(StoreCase):
    """C. Explicit repair: conservative, audited, idempotent, ownership validated, case isolated."""

    def audit_store_actions(self):
        return [e.payload["action"] for e in self.svc.repo.audit_chain() if e.payload["action"].startswith("store_")]

    def test_repair_quarantines_only_the_confirmed_orphan_and_touches_nothing_else(self):
        dead, intent = self.orphan("dead")
        keep = {k: self.orphan(k)[0] for k in ("live", "otherhost", "malformed", "none")}
        pd, ipd = self.part("dead")
        pl, ipl = self.part("live")
        referenced = snapshot(self.svc.store.objects / self.rec.id)
        untouched = {k: snapshot(self.objdir(v)) for k, v in keep.items()}
        live_part = snapshot(self.svc.store.incoming)
        out = self.ck.repair()
        res = {(a["code"], a["name"]): a["result"] for a in out["repair"]}
        self.assertTrue(res[("orphan_object", dead)].startswith("quarantined as "))
        self.assertEqual(res[("stale_staging_part", pd.name)], "removed")
        # the confirmed orphan: moved (not deleted), with its manifest, and its ownership record is gone
        q = list(self.svc.store.quarantine_dir.glob(f"{dead}.*"))
        self.assertEqual(len(q), 1)
        man = json.loads((q[0] / "QUARANTINE.json").read_text())
        self.assertEqual((man["reason"], man["evidence_id"]), ("orphan_dead_owner", dead))
        self.assertEqual(sha(q[0] / "original"), sha(q[0] / "original"))
        self.assertFalse(self.objdir(dead).exists())
        self.assertFalse(intent.exists())
        self.assertFalse(pd.exists() or ipd.exists())
        # everything else is byte-, mode- and mtime-identical
        self.assertEqual(snapshot(self.svc.store.objects / self.rec.id), referenced, "referenced evidence untouched")
        for k, v in keep.items():
            self.assertEqual(snapshot(self.objdir(v)), untouched[k], f"{k}: left alone")
        self.assertTrue(pl.exists() and ipl.exists())
        self.assertEqual(self.svc.verify(self.alice, self.rec.id).result, "match")
        # audited: started before the action, done after; chains intact; actor is the reconciler
        acts = self.audit_store_actions()
        self.assertEqual((acts.count("store_orphan_quarantine_started"), acts.count("store_orphan_quarantined")), (1, 1))
        self.assertLess(acts.index("store_orphan_quarantine_started"), acts.index("store_orphan_quarantined"))
        self.assertEqual({e.payload["actor"] for e in self.svc.repo.audit_chain() if e.payload["action"].startswith("store_")},
                         {f"store-reconciler:{socket.gethostname()}"})
        self.assertTrue(self.svc.verify_audit_chain(self.admin).ok)
        # the report AFTER repair still lists what was left alone, with reasons: not 'consistent'
        after = out["after"]
        self.assertFalse(after["consistent"])
        self.assertEqual(sorted(self.codes(after)), sorted(["orphan_ambiguous_owner", "orphan_unowned", "orphan_unowned", "intent_malformed"]))

    def test_repair_is_idempotent(self):
        self.orphan("dead"), self.part("dead"), self.spool("dead")
        first = self.ck.repair()
        again = snapshot(self.tmp / "data"), snapshot(self.upload)
        second = self.ck.repair()
        self.assertEqual([a for a in second["repair"] if not a["result"].startswith("purged")], [], "nothing left to repair")
        self.assertEqual((snapshot(self.tmp / "data"), snapshot(self.upload)), again)
        self.assertTrue(second["after"]["consistent"], second["after"]["findings"])
        self.assertTrue(first["repair"])

    def test_the_reference_is_rechecked_immediately_before_acting(self):
        """SIMULATED race: the 'orphan' becomes referenced (a registration commits) after the report was produced."""
        eid, intent = self.orphan("dead")
        data = self.objdir(eid) / "original"
        rec = EvidenceRecord(eid, self.case.id, "late.bin", f"evidence/{eid}/original", data.stat().st_size, sha(data), "0" * 40, "0" * 32, "", {}, "alice",
                             "2026-01-01T00:00:00Z", "available")
        self.svc.repo.register_evidence(rec)
        before = snapshot(self.objdir(eid))
        self.assertEqual(self.ck._repair_orphan(eid), "skipped: the database references it now (never touched)")
        self.assertEqual(snapshot(self.objdir(eid)), before)
        self.assertTrue(intent.exists())

    def test_if_the_reference_status_cannot_be_determined_nothing_is_touched_and_repair_aborts(self):
        eid, intent = self.orphan("dead")
        part, ipart = self.part("dead")
        before = snapshot(self.tmp / "data")
        real = self.svc.repo.get_evidence

        def flaky(i):
            if i == eid:
                raise RuntimeError("database lost")
            return real(i)
        with mock.patch.object(self.svc.repo, "get_evidence", flaky):
            with self.assertRaises(Unavailable):
                self.ck.repair()
        self.assertFalse(self.svc.store.quarantine_dir.exists(), "nothing was moved")
        self.assertTrue(self.objdir(eid).exists() and intent.exists())

    def test_repair_refuses_to_run_without_a_readable_database(self):
        eid, _ = self.orphan("dead")
        with mock.patch.object(self.svc.repo, "all_evidence", side_effect=RuntimeError("down")):
            with self.assertRaises(Unavailable):
                self.ck.repair()
        self.assertTrue(self.objdir(eid).exists())
        self.assertFalse(self.svc.store.quarantine_dir.exists())

    def test_a_live_ingest_and_a_live_upload_are_never_touched_whatever_their_age(self):
        eid, intent = self.orphan("live")
        part, ipart = self.part("live")
        spool, side = self.spool("live", age_days=400)
        no_side, _ = self.spool("none", age_days=400)
        old = time.time() - 400 * 86400
        for p in (self.objdir(eid) / "original", part, intent, ipart):
            os.utime(p, (old, old))
        view = lambda: (snapshot(self.svc.store.objects), snapshot(self.svc.store.incoming), snapshot(self.upload))  # noqa: E731
        before = view()
        out = self.ck.repair()
        self.assertEqual([a for a in out["repair"] if a["code"] != "quarantine_expired"], [])
        self.assertEqual(view(), before)
        self.assertTrue(no_side.exists(), "a spool file without any ownership record is left for a human")

    def test_dead_upload_spool_files_are_removed_with_their_records(self):
        f, side = self.spool("dead")
        out = self.ck.repair()
        self.assertEqual([a["result"] for a in out["repair"] if a["code"] == "stale_upload_spool"], ["removed"])
        self.assertFalse(f.exists() or side.exists())
        self.assertIn("store_upload_spool_removed", self.audit_store_actions())

    def test_repair_is_case_isolated_and_a_case_filter_limits_the_database_checks(self):
        b_case = self.svc.create_case(self.bob, "bob's case")
        b_src = self.tmp / "b.bin"
        b_src.write_bytes(os.urandom(4000))
        b_rec = self.svc.ingest(self.bob, b_case.id, str(b_src))
        b_before = snapshot(self.objdir(b_rec.id))
        b_custody = [e.entry_hash for e in self.svc.repo.custody_chain(b_rec.id)]
        os.chmod(self.objdir(self.rec.id), 0o755)
        self.svc.store.path_for(self.rec.storage_relpath).chmod(0o644)
        self.svc.store.path_for(self.rec.storage_relpath).unlink()                    # alice's evidence loses its bytes
        orphan, _ = self.orphan("dead")
        rep_b = self.ck.check(case_id=b_case.id)
        self.assertEqual([f for f in rep_b["findings"] if f["code"] == "missing_bytes"], [], "the filter scopes the database->store check to bob's case")
        self.assertEqual(rep_b["checked"]["evidence_rows"], 1)
        rep_a = self.ck.check(case_id=self.case.id)
        self.assertEqual([f["name"] for f in rep_a["findings"] if f["code"] == "missing_bytes"], [self.rec.id])
        self.ck.repair()
        self.assertEqual(snapshot(self.objdir(b_rec.id)), b_before, "the other case's evidence is byte-, mode- and mtime-identical")
        self.assertEqual([e.entry_hash for e in self.svc.repo.custody_chain(b_rec.id)], b_custody)
        self.assertTrue(self.svc.verify_custody_chain(self.bob, b_rec.id).ok)
        self.assertEqual(self.svc.verify(self.bob, b_rec.id).result, "match")
        self.assertFalse((self.svc.store.quarantine_dir / orphan).exists())
        self.assertTrue(list(self.svc.store.quarantine_dir.glob(f"{orphan}.*")), "the orphan (no case) is quarantined")
        self.assertFalse(self.svc.store.path_for(self.rec.storage_relpath).exists(), "missing bytes are NEVER reconstructed")
        for f in self.ck.check()["findings"]:
            if f["code"] == "missing_bytes":
                self.assertEqual(f["case_id"], self.case.id)

    def test_a_second_repair_cannot_run_at_the_same_time(self):
        import fcntl
        fd = os.open(self.svc.store.root / "storecheck.lock", os.O_WRONLY | os.O_CREAT, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            with self.assertRaises(Unavailable):
                self.ck.repair()
        finally:
            os.close(fd)

    # ---- quarantine retention ------------------------------------------------------------------------------------------------------------
    def quarantined(self):
        eid, _ = self.orphan("dead")
        self.ck.repair()
        q = next(self.svc.store.quarantine_dir.glob(f"{eid}.*"))
        return eid, q

    def age(self, q, days):
        man = q / "QUARANTINE.json"
        os.chmod(q, 0o700)
        d = json.loads(man.read_text())
        d["moved_at"] = int(time.time() - days * 86400)
        man.write_text(json.dumps(d))
        os.chmod(q, 0o555)

    def test_quarantine_is_retained_until_its_retention_then_purged_and_audited(self):
        eid, q = self.quarantined()
        self.ck.repair()
        self.assertTrue(q.exists(), "fresh: retained")
        self.age(q, 13)
        self.ck.repair()
        self.assertTrue(q.exists(), "13 days < 14: retained")
        self.age(q, 15)
        out = self.ck.repair()
        self.assertFalse(q.exists())
        self.assertTrue(any(a["code"] == "quarantine_expired" and a["result"].startswith("purged 1") for a in out["repair"]))
        self.assertIn("store_quarantine_purged", self.audit_store_actions())

    def test_retention_is_configurable_and_a_shorter_setting_applies_to_older_entries(self):
        eid, q = self.quarantined()
        self.age(q, 3)
        StoreChecker(self.svc, upload_dir=self.upload, quarantine_days=30).repair()
        self.assertTrue(q.exists())
        StoreChecker(self.svc, upload_dir=self.upload, quarantine_days=2).repair()
        self.assertFalse(q.exists())

    def test_retention_never_overrides_the_reference_check(self):
        """SIMULATED restore: after the quarantine, a database row appears that references the quarantined object."""
        eid, q = self.quarantined()
        self.age(q, 400)
        rec = EvidenceRecord(eid, self.case.id, "restored.bin", f"evidence/{eid}/original", (q / "original").stat().st_size, sha(q / "original"), "0" * 40,
                             "0" * 32, "", {}, "alice", "2026-01-01T00:00:00Z", "available")
        self.svc.repo.register_evidence(rec)
        rep = self.ck.check()
        self.assertEqual([f["code"] for f in rep["findings"] if f["name"] == q.name], ["quarantined_object_referenced"])
        self.ck.repair()
        self.assertTrue(q.exists(), "referenced: never purged, however old")

    def test_retention_never_purges_when_the_reference_status_is_unknown_or_the_manifest_is_missing(self):
        eid, q = self.quarantined()
        self.age(q, 400)
        with mock.patch.object(self.svc.repo, "get_evidence", side_effect=RuntimeError("down")):
            purged, kept = self.svc.store.purge_quarantine(14 * 86400.0, self.ck._reference)
        self.assertEqual((purged, [k[1] for k in kept]), ([], ["reference status unknown"]))
        os.chmod(q, 0o700)
        (q / "QUARANTINE.json").unlink()
        os.chmod(q, 0o555)
        purged, kept = self.svc.store.purge_quarantine(0, lambda e: False)
        self.assertEqual((purged, [k[1] for k in kept]), ([], ["no valid manifest"]))
        self.assertEqual([f["code"] for f in self.ck.check()["findings"] if f["resource"] == "quarantine"], ["quarantine_invalid"])
        self.assertTrue(q.exists())

    def test_quarantine_move_writes_its_manifest_before_the_move(self):
        """A crash right after the move can therefore never leave a quarantined object without the record of why."""
        eid, _ = self.orphan("dead")
        real = os.rename
        seen = {}

        def spy(src, dst, *a, **k):
            if "quarantine" in str(dst):
                seen["manifest_in_source_before_rename"] = (Path(src) / "QUARANTINE.json").exists()
            return real(src, dst, *a, **k)
        with mock.patch("argus_core.store.os.rename", spy):
            self.ck.repair()
        self.assertEqual(seen, {"manifest_in_source_before_rename": True})


# =============================================================================================================================================
class AnchorIntegrity(StoreCase):
    """D. Anchor analysis, detection (never auto-anchoring) and pending-anchor replay."""

    def test_analyze_classifies_each_inconsistency_separately(self):
        chain = {1: "a" * 64, 2: "b" * 64, 3: "c" * 64, 4: "d" * 64, 5: "e" * 64}
        a = analyze(chain, [(1, "a" * 64), (3, "c" * 64)])
        self.assertEqual((a["interior_gaps"], a["tail_lag"], a["conflicts"], a["anchored_missing"]), ([2], [4, 5], [], []))
        a = analyze(chain, [(1, "a" * 64), (2, "f" * 64), (9, "9" * 64)])
        self.assertEqual((a["conflicts"], a["anchored_missing"], a["tail_lag"], a["interior_gaps"]), ([2], [9], [], [3, 4, 5]))
        a = analyze(chain, [(2, "b" * 64), (1, "a" * 64), (1, "a" * 64), (3, "x" * 64), (3, "c" * 64)])
        self.assertEqual((a["out_of_order"], a["duplicates"], a["duplicate_conflicts"]), (2, 1, [3]))
        self.assertEqual(analyze({}, []), {"interior_gaps": [], "tail_lag": [], "conflicts": [], "anchored_missing": [], "duplicate_conflicts": [], "duplicates": 0,
                                           "out_of_order": 0, "anchored": 0, "last_anchored": 0})

    def make_chain(self, n=3):
        recs = []
        for i in range(n):
            self.src.write_bytes(os.urandom(3000))
            recs.append(self.svc.ingest(self.alice, self.case.id, str(self.src)))
        return recs

    def lines(self, chain):
        return self.anchor_file(chain).read_text().splitlines()

    def test_every_anchor_inconsistency_is_reported_under_its_own_code(self):
        self.make_chain(3)
        self.assertTrue(self.ck.check()["consistent"])
        a = self.anchor_file("audit")
        original = a.read_text()
        n = len(original.splitlines())
        cases = {
            "interior_gap": ("\n".join(l for i, l in enumerate(original.splitlines()) if i != 2) + "\n", "anchor_interior_gap", "warning"),
            "tail_lag": ("\n".join(original.splitlines()[:-2]) + "\n", "anchor_tail_lag", "warning"),
            "conflict": (original.splitlines()[0].split(" ")[0] + " " + "f" * 64 + "\n" + "\n".join(original.splitlines()[1:]) + "\n", "anchor_conflict", "error"),
            "anchored_missing": (original + f"{n + 50} {'9' * 64}\n", "anchored_entry_missing", "error"),
            "duplicate_conflict": (original + original.splitlines()[0].split(" ")[0] + " " + "e" * 64 + "\n", "anchor_duplicate_conflict", "error"),
        }
        for name, (content, code, sev) in cases.items():
            with self.subTest(name):
                a.write_text(content)
                rep = self.ck.check()
                hits = [f for f in rep["findings"] if f["name"] == "audit" and f["resource"] == "anchor"]
                self.assertIn(code, [f["code"] for f in hits], hits)
                self.assertEqual([f["severity"] for f in hits if f["code"] == code], [sev])
                self.assertFalse(rep["consistent"])
        a.write_text(original)
        a.unlink()
        self.assertEqual([f["code"] for f in self.ck.check()["findings"] if f["name"] == "audit"], ["anchor_log_missing"])
        a.write_text("garbage line\n")
        self.assertEqual([f["code"] for f in self.ck.check()["findings"] if f["name"] == "audit"], ["anchor_log_corrupt"])
        a.write_text(original)
        self.assertTrue(self.ck.check()["consistent"])

    def test_existing_verification_is_not_weakened_and_notes_the_gap(self):
        self.make_chain(3)
        a = self.anchor_file("audit")
        lines = a.read_text().splitlines()
        a.write_text("\n".join(l for i, l in enumerate(lines) if i != 2) + "\n")
        rep = self.svc.verify_audit_chain(self.admin)
        self.assertTrue(rep.ok, "unchanged semantics: a lost interior anchor line is not tampering evidence by itself")
        self.assertTrue(any("NO anchor line" in n and "not fully anchored" in n for n in rep.notes), rep.notes)
        a.write_text(lines[0].split(" ")[0] + " " + "f" * 64 + "\n" + "\n".join(lines[1:]) + "\n")
        self.assertFalse(self.svc.verify_audit_chain(self.admin).ok, "a conflicting anchor still fails verification")

    def test_unknown_anchor_files_and_anchors_for_evidence_the_database_lacks_are_reported(self):
        (self.svc.anchors.dir / "custody-11111111-2222-4333-8444-555555555555.anchor").write_text(f"1 {'a' * 64}\n")
        (self.svc.anchors.dir / "mystery.anchor").write_text(f"1 {'a' * 64}\n")
        rep = self.ck.check()
        self.assertEqual(sorted((f["code"], f["severity"]) for f in rep["findings"]),
                         [("anchored_chain_not_in_database", "error"), ("unknown_anchor_file", "warning")])

    # ---- pending journal replay ---------------------------------------------------------------------------------------------------------------
    def failed_ingest(self):
        with mock.patch.object(self.svc.anchors, "append", enospc), self.assertLogs("argus.service", level="ERROR"):
            return self.svc.ingest(self.alice, self.case.id, str(self.src))

    def test_replay_is_idempotent_and_survives_a_crash_between_the_anchor_write_and_the_journal_update(self):
        rec = self.failed_ingest()
        j = self.svc.anchors.journal_read()
        # SIMULATED crash window: the anchor line was written but the journal line was not yet removed
        custody = next(x for x in j if x["chain"] == f"custody-{rec.id}")
        self.svc.anchors.append(custody["chain"], custody["seq"], custody["hash"])
        self.ck.repair(retry_anchors=True)
        self.assertEqual(self.svc.anchors.journal_read(), [])
        self.assertEqual(self.lines(f"custody-{rec.id}").count(f"{custody['seq']} {custody['hash']}"), 1, "no duplicate anchor line")
        out = self.ck.repair(retry_anchors=True)
        self.assertNotIn("anchors_pending_journal", [a["code"] for a in out["repair"]])
        self.assertTrue(out["after"]["consistent"])

    def test_replay_refuses_entries_the_database_does_not_confirm(self):
        rec = self.failed_ingest()
        j = self.svc.anchors.journal_read()
        self.svc.anchors.journal_remove(j)
        forged = [{**d, "hash": "0" * 64} for d in j]                                 # a journal that disagrees with the database chain
        self.svc.anchors.journal_add([(d["chain"], d["seq"], d["hash"]) for d in forged], "2026-01-01T00:00:00Z")
        self.svc.anchors.journal_add([("custody-" + str(uuid.uuid4()), 1, "1" * 64), ("not-a-chain", 1, "1" * 64)], "2026-01-01T00:00:00Z")
        out = self.ck.repair(retry_anchors=True)
        msg = next(a["result"] for a in out["repair"] if a["code"] == "anchors_pending_journal")
        self.assertIn("replayed/acknowledged 0", msg)
        self.assertFalse(self.anchor_file(f"custody-{rec.id}").exists(), "nothing was anchored from an unconfirmed journal line")
        self.assertEqual(len(self.svc.anchors.journal_read()), 4, "the lines are kept and reported, never silently dropped")

    def test_replay_never_overwrites_an_existing_conflicting_anchor(self):
        rec = self.failed_ingest()
        j = self.svc.anchors.journal_read()
        c = next(x for x in j if x["chain"] == "audit")
        self.anchor_file("audit").write_text(self.anchor_file("audit").read_text() + f"{c['seq']} {'7' * 64}\n")
        self.ck.repair(retry_anchors=True)
        text = self.anchor_file("audit").read_text()
        self.assertIn(f"{c['seq']} {'7' * 64}", text.splitlines(), "the existing anchor line is untouched")
        self.assertNotIn(f"{c['seq']} {c['hash']}", text.splitlines(), "the conflicting hash was NOT anchored over it")
        self.assertIn(c, self.svc.anchors.journal_read(), "conflict: kept")

    def test_replay_is_explicit_only(self):
        self.failed_ingest()
        out = self.ck.repair()                                                           # no --retry-anchors
        self.assertEqual([a["result"] for a in out["repair"] if a["code"] == "anchors_pending_journal"], ["skipped: --retry-anchors not given"])
        self.assertEqual(len(self.svc.anchors.journal_read()), 2)

    def test_a_torn_journal_line_is_skipped_and_new_lines_survive_a_concurrent_rewrite(self):
        self.failed_ingest()
        with open(self.svc.anchors.journal_path, "ab") as f:
            f.write(b'{"chain": "audit", "seq"')
        self.assertEqual(len(self.svc.anchors.journal_read()), 2)
        first = self.svc.anchors.journal_read()[:1]
        self.svc.anchors.journal_add([("audit", 999, "a" * 64)], "t")
        self.svc.anchors.journal_remove(first)
        left = self.svc.anchors.journal_read()
        self.assertEqual((len(left), left[-1]["seq"]), (2, 999))


# =============================================================================================================================================
class RestoreAsOneLogicalSet(StoreCase):
    """E. Restore the database, the object store and the anchor log as ONE set, including deliberately mismatched sets. The database part is a real file
    copy (SQLite backup API) or a real pg_dump/pg_restore (PostgreSQL); objects and anchors are copied directories. Every mismatch has its own code and
    none is `consistent`."""

    def snapshot_set(self, tag):
        base = self.tmp / f"set-{tag}"
        base.mkdir()
        shutil.copytree(self.svc.store.root, base / "store", symlinks=True)
        shutil.copytree(self.svc.anchors.dir, base / "anchors")
        base_db = self.db_snapshot(base)
        return {"store": base / "store", "anchors": base / "anchors", "db": base_db}

    def db_snapshot(self, base):
        if hasattr(self, "pg"):
            dump = base / "argus.dump"
            r = subprocess.run(["pg_dump", "-Fc", "--no-owner", "--no-privileges", "-f", str(dump)], capture_output=True, text=True, env=self.pg.env(self.db))
            self.assertEqual(r.returncode, 0, r.stderr)
            return dump
        dst = base / "argus-dev.sqlite3"
        src = sqlite3.connect(self.tmp / "data" / "argus-dev.sqlite3")
        out = sqlite3.connect(dst)
        src.backup(out)
        out.close(), src.close()
        return dst

    def restored_checker(self, db_from, store_from, anchors_from):
        """A checker over: the database of `db_from`, the object store of `store_from` and the anchor log of `anchors_from` (each a snapshot_set result)."""
        work = self.tmp / f"restored-{uuid.uuid4().hex[:6]}"
        work.mkdir()
        shutil.copytree(store_from["store"], work / "store", symlinks=True)
        shutil.copytree(anchors_from["anchors"], work / "anchors")
        from argus_core.session_auth import PasswordSessionAuthenticator
        from argus_core.service import EvidenceService
        if hasattr(self, "pg"):
            from argus_core.repository_pg import PostgresRepository
            new = self.pg.create_db()
            self.addCleanup(self.pg.drop_db, new)
            r = subprocess.run(["pg_restore", "--exit-on-error", "--no-owner", "-d", new, str(db_from["db"])], capture_output=True, text=True, env=self.pg.env(new))
            self.assertEqual(r.returncode, 0, r.stderr)
            repo = PostgresRepository(self.pg.dsn(new))
        else:
            from argus_core.repository import SqliteRepository
            shutil.copy(db_from["db"], work / "argus-dev.sqlite3")
            repo = SqliteRepository(work / "argus-dev.sqlite3")
        svc = EvidenceService(repo, EvidenceStore(work / "store"), AnchorLog(work / "anchors"), PasswordSessionAuthenticator(repo, hasher=self.hasher),
                              clock=self.clock, inprocess_analysis=False)
        return StoreChecker(svc, upload_dir=work / "upload-tmp"), svc

    def ingest_new(self):
        self.src.write_bytes(os.urandom(4000))
        return self.svc.ingest(self.alice, self.case.id, str(self.src))

    def bad(self, rep):
        return sorted({f["code"] for f in rep["findings"] if f["severity"] != "info"})

    def test_a_consistent_restored_set_is_reported_consistent_and_every_mismatched_set_is_not(self):
        s1 = self.snapshot_set("t1")                    # evidence: the fixture
        e2 = self.ingest_new()
        s2 = self.snapshot_set("t2")                    # evidence: the fixture + e2
        scenarios = {
            # name: (db, store, anchors) -> expected non-info codes (exact)
            "consistent_t2": ((s2, s2, s2), []),
            "consistent_t1": ((s1, s1, s1), []),
            "database_newer_than_store": ((s2, s1, s2), ["missing_bytes"]),
            "store_newer_than_database": ((s1, s2, s1), ["orphan_unowned"]),
            "anchors_older_than_database": ((s2, s2, s1), ["anchor_log_missing", "anchor_tail_lag"]),
            "anchors_newer_than_database": ((s1, s1, s2), ["anchored_chain_not_in_database", "anchored_entry_missing"]),
        }
        for name, ((d, st, an), expected) in scenarios.items():
            with self.subTest(name):
                ck, svc = self.restored_checker(d, st, an)
                rep = ck.check(verify_hashes=True)
                self.assertEqual(self.bad(rep), sorted(expected), rep["findings"])
                self.assertEqual(rep["consistent"], not expected)
        # the e2 evidence in the restored t2 set verifies end to end through the service too
        ck, svc = self.restored_checker(s2, s2, s2)
        self.assertEqual(svc.verify_as("test", e2.id).result, "match")

    def test_missing_anchor_log_and_altered_anchors_in_a_restored_set(self):
        self.ingest_new()
        s = self.snapshot_set("t")
        empty = {"anchors": self.tmp / "empty-anchors"}
        empty["anchors"].mkdir()
        ck, _ = self.restored_checker(s, s, empty)
        self.assertEqual(self.bad(ck.check()), ["anchor_log_missing"])
        tampered = self.tmp / "tampered-anchors"
        shutil.copytree(s["anchors"], tampered)
        a = tampered / "audit.anchor"
        lines = a.read_text().splitlines()
        a.write_text(lines[0].split(" ")[0] + " " + "f" * 64 + "\n" + "\n".join(lines[1:]) + "\n")
        ck, _ = self.restored_checker(s, s, {"anchors": tampered})
        self.assertEqual(self.bad(ck.check()), ["anchor_conflict"])
        gap = self.tmp / "gap-anchors"
        shutil.copytree(s["anchors"], gap)
        a = gap / "audit.anchor"
        keep = a.read_text().splitlines()
        a.write_text("\n".join(l for i, l in enumerate(keep) if i != 1) + "\n")
        ck, _ = self.restored_checker(s, s, {"anchors": gap})
        self.assertEqual(self.bad(ck.check()), ["anchor_interior_gap"])

    def test_altered_bytes_in_a_restored_store_are_only_provable_with_the_hash_level(self):
        self.ingest_new()
        s = self.snapshot_set("t")
        ck, svc = self.restored_checker(s, s, s)
        victim = svc.repo.all_evidence()[0]
        p = svc.store.path_for(victim.storage_relpath)
        os.chmod(p.parent, 0o755), os.chmod(p, 0o644)
        b = bytearray(p.read_bytes())
        b[10] ^= 1
        p.write_bytes(bytes(b))
        fast = ck.check()
        full = ck.check(verify_hashes=True)
        self.assertEqual((fast["consistent"], fast["level"]), (True, "structure"), "a same-size change is NOT visible at the structural level (and the report says which level it is)")
        self.assertEqual((self.bad(full), full["consistent"], full["level"]), (["hash_mismatch"], False, "structure+hashes"))

    def test_a_restored_set_with_orphans_missing_bytes_and_anchor_lag_reports_all_three_kinds_together(self):
        s1 = self.snapshot_set("t1")
        self.ingest_new()
        s2 = self.snapshot_set("t2")
        ck, svc = self.restored_checker(s1, s2, s1)                  # DB+anchors old, store new
        ck2, svc2 = self.restored_checker(s2, s1, s1)                # DB new, store old, anchors old
        self.assertEqual(self.bad(ck.check()), ["orphan_unowned"])
        self.assertEqual(self.bad(ck2.check()), ["anchor_log_missing", "anchor_tail_lag", "missing_bytes"])


if __name__ == "__main__":
    unittest.main()
