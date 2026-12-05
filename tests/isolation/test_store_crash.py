"""Phase 18: evidence-store crash consistency with REAL OS PROCESSES. A real ingesting process (tests/isolation/mp_ingest_main.py, calling the real
`EvidenceService.ingest`) is SIGKILLed at six points (staging, pre-rename, post-rename, post-registration, mid-anchor, post-anchor); the real
reconciler (`python -m argus_core.storecheck`, a separate process) then classifies and repairs what is left; a real reconciler process is itself
SIGKILLed mid-repair and re-run; a LIVE ingest is protected from a concurrent repair; dead and live spool owners are real processes. SQLite and PostgreSQL 16
with split roles (test_store_crash_pg.py: ingest as `argus_api`, the reconciler as `argus_worker`).

REAL: processes, SIGKILL, the file system, the database, the anchor files (an anchor write that really fails: its file is replaced by a directory),
the audit chain. SIMULATED (labelled): the database being unavailable for the reconciler (SQLite: an unusable data directory; PostgreSQL: the role's LOGIN is
really withdrawn), the age of a quarantine entry (not used here: see tests/worker/test_store_consistency.py).
Not covered: power loss / fsync durability, several hosts, a real reboot."""
import json
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import support  # noqa: E402,F401
from support_worker import PW, upw, force_remove  # noqa: E402

from argus_core.hashchain import verify_chain  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
PSYCOPG = os.environ.get("ARGUS_PSYCOPG_PATH", "/home/claude/thirdparty/psycopg/psycopg")
INGEST = ROOT / "tests" / "isolation" / "mp_ingest_main.py"
CHECK = ROOT / "tests" / "isolation" / "mp_storecheck_main.py"


def sha(p) -> str:
    import hashlib
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


class StoreProcCase(unittest.TestCase):
    max_attempts = 3
    BACKEND = "sqlite"
    POINTS = ("stage", "pre_rename", "post_rename", "post_register", "mid_anchor", "post_anchor")

    # ---- database hooks (the PostgreSQL variant overrides) -----------------------------------------------------------------------------
    def open_api_service(self):
        from argus_core.passwords import Argon2idHasher, Argon2Params
        from argus_core.service import EvidenceService
        from argus_core.session_auth import PasswordSessionAuthenticator
        hasher = Argon2idHasher(Argon2Params(64, 1, 1), production=False)
        return EvidenceService.open(self.data, lambda repo: PasswordSessionAuthenticator(repo, hasher=hasher), inprocess_analysis=False)

    def db_env(self) -> dict:
        return {"ARGUS_DB_BACKEND": "sqlite"}

    def api_db_env(self) -> dict:
        return self.db_env()

    def unavailable_run(self, *args):
        """The reconciler, with the database unavailable. SIMULATED for SQLite (an unusable data directory); PostgreSQL overrides with a real outage."""
        blocker = self.tmp / "file-not-dir"
        blocker.write_text("x")
        return self.storecheck(*args, ARGUS_DATA_DIR=str(blocker / "data"))

    # ---- setup -------------------------------------------------------------------------------------------------------------------------------------
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="argus-store-crash-"))
        self.addCleanup(force_remove, self.tmp)
        self.procs = []
        self.addCleanup(self.reap)
        self.data = self.tmp / "data"
        self.upload = self.tmp / "upload"
        self.upload.mkdir()
        self.svc = self.open_api_service()
        self.svc.authenticator.bootstrap_admin("root.admin", PW)
        admin = self.svc.authenticator.login("root.admin", PW).principal
        for n in ("alice", "bob"):
            self.svc.create_user(admin, n, upw(n), "examiner")
        self.alice = self.svc.authenticator.login("alice", upw("alice")).principal
        self.bob = self.svc.authenticator.login("bob", upw("bob")).principal
        self.case = self.svc.create_case(self.alice, "crash case")
        self.src = self.tmp / "src.bin"
        self.new_source()

    def reap(self):
        for p in self.procs:
            if p.poll() is None:
                p.kill()
                p.wait(timeout=20)

    def new_source(self, size=6000):
        self.src.write_bytes(os.urandom(size))
        return sha(self.src)

    def env(self, *, api=False, **extra) -> dict:
        e = {k: v for k, v in os.environ.items() if not k.startswith("ARGUS_")}
        e.update({"ARGUS_ENV": "development", "ARGUS_DATA_DIR": str(self.data), "ARGUS_AUTH": "session", "ARGUS_API_UPLOAD_TMP_DIR": str(self.upload),
                  "ARGUS_TEST_USER": "alice", "ARGUS_TEST_PASS": upw("alice"), "ARGUS_PSYCOPG_PATH": PSYCOPG,
                  "PYTHONPATH": os.pathsep.join([str(ROOT / "packages" / "core"), str(ROOT / "tests"), PSYCOPG])})
        e.update(self.api_db_env() if api else self.db_env())
        e.update({k: str(v) for k, v in extra.items()})
        return e

    # ---- processes -----------------------------------------------------------------------------------------------------------------------------------
    def ingest(self, point=None, **extra) -> subprocess.CompletedProcess:
        e = self.env(api=True, **extra)
        if point:
            e["ARGUS_TEST_INGEST_KILL"] = point
        return subprocess.run([sys.executable, "-I", str(INGEST), self.case.id, str(self.src)], env=e, capture_output=True, text=True, timeout=120,
                              cwd=str(self.tmp), stdin=subprocess.DEVNULL)

    def start_ingest(self, point, **extra) -> subprocess.Popen:
        e = self.env(api=True, **extra)
        e["ARGUS_TEST_INGEST_KILL"] = point
        p = subprocess.Popen([sys.executable, "-I", str(INGEST), self.case.id, str(self.src)], env=e, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                             cwd=str(self.tmp), stdin=subprocess.DEVNULL)
        self.procs.append(p)
        return p

    def storecheck(self, *args, kill=None, **extra) -> subprocess.CompletedProcess:
        e = self.env(**extra)
        if kill:
            e["ARGUS_TEST_STORECHECK_KILL"] = kill
        argv = [sys.executable, "-I", str(CHECK), *args] if kill else [sys.executable, "-m", "argus_core.storecheck", *args]
        env = dict(e)
        return subprocess.run(argv, env=env, capture_output=True, text=True, timeout=180, cwd=str(self.tmp), stdin=subprocess.DEVNULL)

    def report(self, cp, key=None):
        self.assertIn(cp.returncode, (0, 1), cp.stdout[-600:] + cp.stderr[-1200:])
        self.assertTrue(cp.stdout.strip(), "no report on stdout: " + cp.stderr[-1200:])
        doc = json.loads(cp.stdout)
        return doc["after"] if "after" in doc else doc

    def codes(self, rep):
        return sorted(f["code"] for f in rep["findings"] if f["severity"] != "info")

    def all_codes(self, rep):
        return sorted(f["code"] for f in rep["findings"])

    def evidence_rows(self):
        return self.svc.repo.list_evidence(self.case.id)

    def objects(self):
        return sorted(p.name for p in (self.data / "store" / "evidence").iterdir())

    def quarantined(self):
        q = self.data / "store" / "quarantine"
        return sorted(p.name for p in q.iterdir()) if q.is_dir() else []

    def incoming(self):
        return sorted(p.name for p in (self.data / "store" / "incoming").iterdir())

    def store_actions(self):
        return [e.payload["action"] for e in self.svc.repo.audit_chain() if e.payload["action"].startswith("store_")]


class Boundaries:
    """The six real kill points. One test per point (each has its own database and store)."""

    def check_invariants(self, src_sha):
        # every committed row retains its bytes, whatever happened
        for r in self.evidence_rows():
            self.assertEqual(sha(self.svc.store.path_for(r.storage_relpath)), r.sha256)
            self.assertEqual(self.svc.verify(self.alice, r.id).result, "match")

    def killed_then_repaired(self, point):
        src_sha = sha(self.src)
        cp = self.ingest(point)
        self.assertEqual(cp.returncode, -signal.SIGKILL, f"{point}: the process must really have been killed\n{cp.stderr[-800:]}")
        first = self.report(self.storecheck())                       # read-only
        rows = self.evidence_rows()
        return src_sha, first, rows

    def test_kill_during_staging(self):
        src_sha, first, rows = self.killed_then_repaired("stage")
        self.assertEqual((rows, self.objects()), ([], []))
        self.assertEqual(self.codes(first), ["stale_staging_part"])
        self.assertEqual(sorted(self.incoming())[0][-5:] in (".part", "ntent"), True)
        out = json.loads(self.storecheck("--repair").stdout)
        self.assertEqual([a["result"] for a in out["repair"]], ["removed"])
        self.assertEqual((self.incoming(), out["after"]["consistent"]), ([], True))
        self.assertEqual(self.store_actions(), ["store_staging_removed"])

    def test_kill_before_the_rename(self):
        src_sha, first, rows = self.killed_then_repaired("pre_rename")
        self.assertEqual(rows, [])
        self.assertEqual(self.codes(first), ["orphan_object", "stale_staging_part"])
        out = json.loads(self.storecheck("--repair").stdout)
        self.assertEqual(sorted(a["code"] for a in out["repair"]), ["orphan_object", "stale_staging_part"])
        self.assertEqual((self.objects(), self.incoming(), len(self.quarantined()), out["after"]["consistent"]), ([], [], 1, True))

    def test_kill_after_the_rename_quarantines_the_unregistered_object_and_keeps_its_bytes(self):
        src_sha, first, rows = self.killed_then_repaired("post_rename")
        self.assertEqual(rows, [])
        self.assertEqual(self.codes(first), ["orphan_object"])
        eid = self.objects()[0]
        out = json.loads(self.storecheck("--repair").stdout)
        self.assertEqual(self.objects(), [])
        q = self.data / "store" / "quarantine" / self.quarantined()[0]
        self.assertEqual(sha(q / "original"), src_sha, "the bytes were MOVED, never deleted")
        man = json.loads((q / "QUARANTINE.json").read_text())
        self.assertEqual((man["reason"], man["evidence_id"]), ("orphan_dead_owner", eid))
        self.assertEqual((self.incoming(), out["after"]["consistent"]), ([], True))
        self.assertEqual(self.store_actions(), ["store_orphan_quarantine_started", "store_orphan_quarantined"])
        self.assertTrue(self.svc.verify_audit_chain(self.svc.authenticator.login("root.admin", PW).principal).ok)

    def test_kill_after_the_registration_never_loses_the_committed_evidence(self):
        src_sha, first, rows = self.killed_then_repaired("post_register")
        self.assertEqual(len(rows), 1, "the registration committed")
        self.assertEqual(sha(self.svc.store.path_for(rows[0].storage_relpath)), src_sha)
        # the process died before it could anchor or release: a stale intent (info) and an anchor gap (warning) are what is left; nothing is a loss
        self.assertIn("anchor_log_missing", self.codes(first))
        self.assertIn("stale_intent", self.all_codes(first))
        out = json.loads(self.storecheck("--repair", "--retry-anchors").stdout)
        self.assertEqual(self.objects(), [rows[0].id], "referenced evidence is never touched by repair")
        self.assertEqual(self.incoming(), [], "the stale ownership record is gone")
        self.assertFalse(out["after"]["consistent"], "the unanchored entries are NOT blessed: no journal line existed for them")
        self.assertIn("anchor_log_missing", self.codes(out["after"]))
        self.check_invariants(src_sha)

    def test_kill_between_the_two_anchors_leaves_a_reported_tail_gap(self):
        src_sha, first, rows = self.killed_then_repaired("mid_anchor")
        self.assertEqual(len(rows), 1)
        self.assertIn("anchor_tail_lag", self.codes(first))
        self.assertNotIn("anchor_log_missing", self.codes(first), "the custody anchor WAS written")
        self.assertFalse(first["consistent"])
        self.check_invariants(src_sha)

    def test_kill_after_both_anchors_leaves_a_fully_consistent_set(self):
        src_sha, first, rows = self.killed_then_repaired("post_anchor")
        self.assertEqual(len(rows), 1)
        self.assertEqual((first["consistent"], first["findings"]), (True, []))
        self.check_invariants(src_sha)
        full = self.report(self.storecheck("--verify-hashes"))
        self.assertEqual((full["consistent"], full["level"]), (True, "structure+hashes"))

    def test_every_discovered_leftover_is_classified_or_left_untouched_with_a_reason(self):
        """Across all six kill points at once: nothing is unclassified, nothing is unexplained."""
        for point in self.POINTS:
            self.new_source()
            self.assertEqual(self.ingest(point).returncode, -signal.SIGKILL)
        rep = self.report(self.storecheck("--verify-hashes"))
        names = {f["name"] for f in rep["findings"]}
        for o in self.objects():
            self.assertTrue(o in names or o in {r.id for r in self.evidence_rows()}, f"object {o} neither a row nor classified")
        for i in self.incoming():
            self.assertTrue(i in names or any(f["name"].startswith(i[:5]) for f in rep["findings"]) or i.endswith(".intent"), i)
        for f in rep["findings"]:
            self.assertTrue(f["detail"], "every finding states its reason")
        out = json.loads(self.storecheck("--repair").stdout)
        for a in out["repair"]:
            self.assertFalse(a["result"].startswith("error"), a)
        for r in self.evidence_rows():
            self.assertEqual(sha(self.svc.store.path_for(r.storage_relpath)), r.sha256)
        self.assertEqual(self.objects(), sorted(r.id for r in self.evidence_rows()), "only registered objects remain in the live store")
        self.assertEqual(self.incoming(), [])


class RepairProcess:
    def orphan_by_kill(self):
        self.assertEqual(self.ingest("post_rename").returncode, -signal.SIGKILL)
        return self.objects()[0]

    def test_a_live_ingest_is_never_touched_by_a_concurrent_repair_and_then_completes(self):
        go = self.tmp / "go"
        p = self.start_ingest("hold_stage", ARGUS_TEST_GO=str(go))
        self.assertEqual(p.stdout.readline().strip(), "STAGING")
        before = self.incoming()
        self.assertEqual(len(before), 2, "a part and its intent")
        for n in before:
            t = time.time() - 365 * 86400
            os.utime(self.data / "store" / "incoming" / n, (t, t))     # old: age alone must not matter
        rep = self.report(self.storecheck())
        self.assertIn("staging_in_progress", self.all_codes(rep))
        out = json.loads(self.storecheck("--repair").stdout)
        self.assertEqual([a for a in out["repair"]], [])
        self.assertEqual(self.incoming(), before)
        go.write_text("go")
        o, e = p.communicate(timeout=120)
        self.assertEqual(p.returncode, 0, e[-800:])
        eid = json.loads(o.strip().splitlines()[-1])["evidence_id"]
        self.assertEqual(self.svc.verify(self.alice, eid).result, "match")
        self.assertEqual(self.incoming(), [])
        self.assertTrue(self.report(self.storecheck("--verify-hashes"))["consistent"])

    def test_a_repair_killed_after_it_moved_the_object_is_finished_by_the_next_run(self):
        eid = self.orphan_by_kill()
        cp = self.storecheck("--repair", kill="after_quarantine_rename")
        self.assertEqual(cp.returncode, -signal.SIGKILL, cp.stderr[-600:])
        self.assertEqual(self.objects(), [], "moved")
        q = self.data / "store" / "quarantine" / self.quarantined()[0]
        self.assertTrue((q / "QUARANTINE.json").exists(), "the manifest was written before the move")
        self.assertEqual(len(self.incoming()), 1, "its ownership record is still there")
        self.assertEqual(self.store_actions(), ["store_orphan_quarantine_started"])
        out = json.loads(self.storecheck("--repair").stdout)
        self.assertEqual(self.incoming(), [])
        self.assertEqual(len(self.quarantined()), 1)
        self.assertTrue(out["after"]["consistent"], out["after"]["findings"])
        again = json.loads(self.storecheck("--repair").stdout)
        self.assertEqual([a for a in again["repair"] if a["code"] != "quarantine_expired"], [], "idempotent")
        self.assertEqual(self.store_actions().count("store_orphan_quarantine_started"), 1)

    def test_a_repair_killed_before_it_acted_is_redone_and_the_audit_shows_both_attempts(self):
        eid = self.orphan_by_kill()
        cp = self.storecheck("--repair", kill="after_audit_started")
        self.assertEqual(cp.returncode, -signal.SIGKILL)
        self.assertEqual(self.objects(), [eid], "nothing was moved yet")
        out = json.loads(self.storecheck("--repair").stdout)
        self.assertEqual((self.objects(), len(self.quarantined()), out["after"]["consistent"]), ([], 1, True))
        acts = self.store_actions()
        self.assertEqual((acts.count("store_orphan_quarantine_started"), acts.count("store_orphan_quarantined")), (2, 1), "the interruption is visible, not hidden")

    def test_the_cli_is_read_only_by_default_and_has_distinct_exit_codes(self):
        self.orphan_by_kill()
        snap = lambda: sorted((str(p.relative_to(self.data / "store")), p.stat().st_mtime_ns) for p in (self.data / "store").rglob("*"))  # noqa: E731
        before = snap()
        cp = self.storecheck()
        self.assertEqual(cp.returncode, 1)
        self.assertEqual(snap(), before, "no write of any kind without --repair")
        self.assertEqual(self.storecheck("--retry-anchors").returncode, 2, "--retry-anchors needs --repair")
        self.assertEqual(self.storecheck("--quarantine-days", "0").returncode, 2)
        self.assertEqual(self.storecheck("--repair").returncode, 0)
        self.assertEqual(self.storecheck().returncode, 0)

    def test_without_a_readable_database_nothing_is_repaired_and_the_exit_code_says_so(self):
        eid = self.orphan_by_kill()
        cp = self.unavailable_run("--repair")
        self.assertEqual(cp.returncode, 2, cp.stdout[-400:] + cp.stderr[-400:])
        self.assertIn("database unreadable", cp.stderr)
        self.assertEqual(self.objects(), [eid])
        self.assertEqual(self.quarantined(), [])

    def test_a_real_failed_anchor_write_is_journaled_and_replayed_by_the_reconciler(self):
        """REAL OSError, no mock: the audit anchor file is replaced by a directory while a real ingest process runs."""
        self.assertEqual(self.ingest().returncode, 0)             # creates anchors/audit.anchor
        a = self.data / "anchors" / "audit.anchor"
        keep = a.read_text()
        a.rename(self.data / "anchors" / "audit.anchor.moved")
        a.mkdir()
        self.new_source()
        cp = self.ingest()
        self.assertEqual(cp.returncode, 0, cp.stderr[-800:])
        self.assertIn("anchor write failed after commit", cp.stderr)
        eid = json.loads(cp.stdout.strip().splitlines()[-1])["evidence_id"]
        self.assertEqual(self.svc.verify(self.alice, eid).result, "match", "the evidence is intact although the anchor write failed")
        journal = [json.loads(x) for x in (self.data / "anchor-pending.jsonl").read_text().splitlines()]
        self.assertTrue(journal and {j["chain"] for j in journal} == {"audit"}, "only the audit chain's anchors failed (login + ingest entries)")
        a.rmdir()
        (self.data / "anchors" / "audit.anchor.moved").rename(a)
        rep = self.report(self.storecheck())
        self.assertFalse(rep["consistent"])
        self.assertIn("anchors_pending_journal", self.codes(rep))
        # the read-only default did not replay; the explicit flag does
        self.assertEqual(len((self.data / "anchor-pending.jsonl").read_text().splitlines()), len(journal))
        out = json.loads(self.storecheck("--repair", "--retry-anchors").stdout)
        self.assertTrue(out["after"]["consistent"], out["after"]["findings"])
        self.assertEqual((self.data / "anchor-pending.jsonl").read_text(), "")
        self.assertTrue(verify_chain(self.svc.repo.audit_chain()).ok)
        self.assertGreater(len(a.read_text().splitlines()), len(keep.splitlines()))

    def test_spool_files_of_real_dead_and_live_processes(self):
        helper = ("import sys,os,time\nsys.path[:0]=[%r]\nfrom argus_core.sandbox import owner\nfrom pathlib import Path\nd=Path(sys.argv[1])\n"
                  "f=d/('up-'+sys.argv[2]); f.write_bytes(b'x'*1000); owner.write_to(d/(f.name+'.owner'),{'kind':'api_upload_spool'})\nprint('READY',flush=True)\n"
                  "time.sleep(300)\n" % str(ROOT / "packages" / "core"))
        procs = {}
        for tag in ("dead", "live"):
            p = subprocess.Popen([sys.executable, "-c", helper, str(self.upload), tag], stdout=subprocess.PIPE, text=True)
            self.procs.append(p)
            self.assertEqual(p.stdout.readline().strip(), "READY")
            procs[tag] = p
        procs["dead"].kill()
        procs["dead"].wait(timeout=20)
        (self.upload / "up-nosidecar").write_bytes(b"y" * 100)
        t = time.time() - 400 * 86400
        for n in ("up-dead", "up-live", "up-nosidecar"):
            os.utime(self.upload / n, (t, t))
        rep = self.report(self.storecheck())
        code = {f["name"]: f["code"] for f in rep["findings"]}
        self.assertEqual((code["up-dead"], code["up-live"], code["up-nosidecar"]), ("stale_upload_spool", "upload_in_progress", "upload_spool_unowned"))
        self.storecheck("--repair")
        self.assertEqual(sorted(p.name for p in self.upload.iterdir()), ["up-live", "up-live.owner", "up-nosidecar"])


class SqliteBoundaries(Boundaries, StoreProcCase):
    pass


class SqliteRepairProcess(RepairProcess, StoreProcCase):
    pass


if __name__ == "__main__":
    unittest.main()
