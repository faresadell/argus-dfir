"""UNIT tests of the ownership records (Phase 16, hardened in Phase 17) and of `RuncBackend.reconcile_bundles`. The reconciliation tests use a SCRIPTED stand-in
for the `runc` binary (a Python script that records its arguments and answers `state` from a table): they verify WHICH directories are reclaimed, which
commands would be issued and what is validated first, not that a container is really stopped. The real
behaviour (a real SIGKILLed worker with a live container) is tests/isolation/test_multiprocess_reliability.py."""
import json
import os
import socket
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import support  # noqa: E402,F401
from support import force_remove  # noqa: E402

from argus_core.sandbox import owner  # noqa: E402
from argus_core.sandbox.runc import RuncBackend  # noqa: E402


def dead_process_record() -> dict:
    p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    rec = {"host": socket.gethostname(), "pid": p.pid, "start": owner._starttime(p.pid)}
    p.kill()
    p.wait()
    return rec


class OwnerRecords(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp(prefix="argus-owner-"))
        self.addCleanup(force_remove, self.d)

    def test_a_record_of_this_process_is_alive_and_round_trips(self):
        owner.write(self.d, {"cid": "argus-0123456789abcdef"})
        rec = owner.read(self.d)
        self.assertEqual((rec["pid"], rec["host"], rec["cid"]), (os.getpid(), socket.gethostname(), "argus-0123456789abcdef"))
        self.assertTrue(rec["start"])
        self.assertFalse(owner.is_dead(rec))

    def test_a_process_that_no_longer_exists_is_dead(self):
        self.assertTrue(owner.is_dead(dead_process_record()))

    def test_a_reused_pid_with_a_different_start_time_is_dead_but_the_real_owner_is_not(self):
        rec = {"host": socket.gethostname(), "pid": os.getpid(), "start": "1"}      # same pid, other incarnation
        self.assertTrue(owner.is_dead(rec))
        self.assertFalse(owner.is_dead({**rec, "start": owner._starttime(os.getpid())}))

    def test_a_record_of_another_host_is_never_judged(self):
        self.assertFalse(owner.is_dead({"host": "some-other-host", "pid": 2 ** 22 + 1, "start": "1"}))

    def test_malformed_or_missing_records_are_not_records(self):
        self.assertIsNone(owner.read(self.d))
        for bad in ("not json", "[]", json.dumps({"host": "h", "pid": "x", "start": "1"}), json.dumps({"host": "h", "pid": 1}),
                    json.dumps({"host": 1, "pid": 1, "start": "1"})):
            (self.d / owner.OWNER_FILE).write_text(bad)
            self.assertIsNone(owner.read(self.d), bad)

    def test_a_zombie_counts_as_dead(self):
        p = subprocess.Popen([sys.executable, "-c", "pass"])
        try:
            deadline = __import__("time").monotonic() + 10
            while owner._starttime(p.pid) is not None and Path(f"/proc/{p.pid}/stat").read_text().rsplit(")", 1)[1].split()[0] != "Z":
                self.assertLess(__import__("time").monotonic(), deadline)
            rec = {"host": socket.gethostname(), "pid": p.pid, "start": owner._starttime(p.pid)}
            self.assertTrue(owner.is_dead(rec))                       # exited, not yet waited for
        finally:
            p.wait()


FAKE_RUNC = """#!%(py)s
import json, sys
args = sys.argv[1:]
open(%(calls)r, "a").write(" ".join(args) + "\\n")
table = json.load(open(%(table)r))
cmd = args[2]
if cmd == "state":
    cid = args[3]
    if cid in table:
        print(json.dumps({"id": cid, "status": "running", "bundle": table[cid]}))
        sys.exit(0)
    sys.stderr.write('level=error msg="container does not exist"\\n')
    sys.exit(1)
if cmd == "list":
    print(json.dumps([{"id": c, "bundle": b, "status": "running"} for c, b in table.items()]))
sys.exit(0)
"""


class ReconcileBundles(unittest.TestCase):
    def setUp(self):
        self.t = Path(tempfile.mkdtemp(prefix="argus-reap-"))
        self.addCleanup(force_remove, self.t)
        self.calls, self.table = self.t / "calls", self.t / "table.json"
        self.table.write_text("{}")
        fake = self.t / "runc"
        fake.write_text(FAKE_RUNC % {"py": sys.executable, "calls": str(self.calls), "table": str(self.table)})
        fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
        self.state = self.t / "state"
        self.b = RuncBackend(base_dir=str(self.t / "base"), state_dir=str(self.state), runc=str(fake))
        self.b._prepare_state()

    def job(self, name, rec, cid="argus-0123456789abcdef", register=True, bundle=None):
        d = self.state / name
        d.mkdir(mode=0o700)
        (d / "bundle").mkdir()
        (d / "bundle" / "config.json").write_text("{}")
        if rec is not None:
            (d / owner.OWNER_FILE).write_text(json.dumps({**rec, "cid": cid}))
        if register:
            t = json.loads(self.table.read_text())
            t[cid] = str(bundle or d / "bundle")
            self.table.write_text(json.dumps(t))
        return d

    def issued(self):
        return self.calls.read_text().splitlines() if self.calls.exists() else []

    def mutating(self):
        return [c for c in self.issued() if " kill " in c or " delete " in c]

    def test_only_directories_of_provably_dead_owners_are_reclaimed(self):
        me = owner.current()
        dead = self.job("job-dead", dead_process_record(), "argus-aaaaaaaaaaaaaaaa")
        alive = self.job("job-alive", me, "argus-bbbbbbbbbbbbbbbb")
        other = self.job("job-otherhost", {"host": "elsewhere", "pid": 1, "start": "1"}, "argus-cccccccccccccccc")
        norec = self.job("job-norecord", None, "argus-eeeeeeeeeeeeeeee")
        reused = self.job("job-reused", {"host": me["host"], "pid": me["pid"], "start": "1"}, "argus-dddddddddddddddd")
        got = {i["name"]: i for i in self.b.reconcile_bundles()}
        self.assertEqual({n: i["action"] for n, i in got.items()},
                         {"job-dead": "reclaimed", "job-reused": "reclaimed", "job-otherhost": "left_alone_ambiguous", "job-norecord": "left_alone_ambiguous"})
        self.assertFalse(dead.exists() or reused.exists())
        self.assertTrue(alive.exists() and other.exists() and norec.exists())
        r = f"--root {self.state / 'root'}"
        self.assertEqual(sorted(self.mutating()), sorted([f"{r} kill {c} KILL" for c in ("argus-aaaaaaaaaaaaaaaa", "argus-dddddddddddddddd")] +
                                                         [f"{r} delete --force {c}" for c in ("argus-aaaaaaaaaaaaaaaa", "argus-dddddddddddddddd")]))
        self.assertEqual(self.b.reap_orphans(), [], "idempotent: nothing left to reclaim")

    def test_a_container_that_belongs_to_another_bundle_is_never_killed(self):
        """a forged/stale record names somebody else's container: runc reports a different bundle, so nothing is killed or deleted"""
        victim = self.t / "somebody-elses" / "bundle"
        victim.mkdir(parents=True)
        d = self.job("job-forged", dead_process_record(), "argus-aaaaaaaaaaaaaaaa", bundle=victim)
        got = self.b.reconcile_bundles()
        self.assertEqual([(i["name"], i["action"]) for i in got], [("job-forged", "left_alone_bundle_mismatch")])
        self.assertEqual(self.mutating(), [])
        self.assertTrue(d.exists() and (d / owner.OWNER_FILE).exists())

    def test_a_dead_owner_whose_container_is_already_gone_just_loses_its_directory(self):
        d = self.job("job-gone", dead_process_record(), "argus-aaaaaaaaaaaaaaaa", register=False)
        self.assertEqual([i["action"] for i in self.b.reconcile_bundles()], ["reclaimed"])
        self.assertFalse(d.exists())
        self.assertEqual(self.mutating(), [], "no container: no kill/delete is issued")

    def test_a_record_naming_something_that_is_not_one_of_our_containers_is_ignored(self):
        for i, cid in enumerate(("../../etc", "argus-short", "other-0123456789abcdef", "argus-0123456789ABCDEF", "argus-0123456789abcdef; rm -rf /")):
            self.job(f"job-bad{i}", dead_process_record(), cid, register=False)
        got = self.b.reconcile_bundles()
        self.assertEqual({i["action"] for i in got}, {"left_alone_invalid_container_id"})
        self.assertEqual(self.issued(), [])
        self.assertEqual(len(list(self.state.glob("job-bad*"))), 5)

    def test_symlinked_and_foreign_entries_are_never_followed_or_removed(self):
        target = self.t / "precious"
        target.mkdir()
        (target / owner.OWNER_FILE).write_text(json.dumps({**dead_process_record(), "cid": "argus-0123456789abcdef"}))
        (self.state / "job-link").symlink_to(target)
        (self.state / "not-a-job").mkdir()
        (self.state / "job-file").write_text("x")
        self.assertEqual(self.b.reconcile_bundles(), [])
        self.assertTrue(target.exists() and (self.state / "not-a-job").exists() and (self.state / "job-file").exists())

    def test_the_directory_of_a_live_owner_is_untouched(self):
        d = self.job("job-mine", owner.current())
        self.assertEqual(self.b.reconcile_bundles(), [])
        self.assertTrue(d.exists())
        self.assertEqual(self.mutating(), [])

    def test_a_crash_after_the_kill_is_finished_by_the_next_pass(self):
        """simulated crash of the reconciler right after `runc kill`: the record is still there, so the next pass completes the job (idempotent)"""
        d = self.job("job-resume", dead_process_record(), "argus-aaaaaaaaaaaaaaaa")

        class Crash(Exception):
            pass

        def boom(cid):
            raise Crash
        with self.assertRaises(Crash):
            self.b.reconcile_bundles(hooks={"after_kill": boom})
        self.assertTrue((d / owner.OWNER_FILE).exists() and d.exists(), "the record survives a crash")
        self.assertEqual([i["action"] for i in self.b.reconcile_bundles()], ["reclaimed"])
        self.assertFalse(d.exists())

    def test_a_crash_in_the_middle_of_removal_keeps_the_record_until_the_end(self):
        d = self.job("job-partial", dead_process_record(), "argus-aaaaaaaaaaaaaaaa", register=False)
        (d / "extra").mkdir()
        (d / "extra" / "f").write_text("x")
        real = owner.shutil.rmtree
        calls = []

        def flaky(path, *a, **k):
            calls.append(path)
            if len(calls) == 1:
                raise OSError("simulated I/O error")
            return real(path, *a, **k)
        owner.shutil.rmtree = flaky
        try:
            first = self.b.reconcile_bundles()
        finally:
            owner.shutil.rmtree = real
        self.assertEqual([i["action"] for i in first], ["partial"])
        self.assertTrue((d / owner.OWNER_FILE).exists(), "the record is the last thing to go: the directory stays reclaimable")
        self.assertEqual([i["action"] for i in self.b.reconcile_bundles()], ["reclaimed"])
        self.assertFalse(d.exists())

    def test_containers_without_a_verifiable_bundle_are_reported_never_killed(self):
        t = json.loads(self.table.read_text())
        t["argus-ffffffffffffffff"] = str(self.state / "job-vanished" / "bundle")        # its directory no longer exists
        t["somebody-else"] = "/x/bundle"
        self.table.write_text(json.dumps(t))
        self.assertEqual([c["cid"] for c in self.b.unmatched_containers()], ["argus-ffffffffffffffff"])
        self.assertEqual(self.mutating(), [])


class DirectoriesAndRecords(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp(prefix="argus-dirs-"))
        self.addCleanup(force_remove, self.d)

    def test_a_directory_is_born_with_its_record_and_a_crash_in_between_leaves_only_a_hidden_dir(self):
        d = owner.make_dir(self.d, "job-", {"x": 1})
        self.assertTrue(d.name.startswith("job-") and (d.stat().st_mode & 0o777) == 0o700)
        self.assertEqual(owner.read(d)["x"], 1)
        self.assertEqual([p.name for p in self.d.iterdir()], [d.name])             # no hidden leftovers after success

    def test_removal_removes_the_record_last_and_never_follows_symlinks(self):
        d = owner.make_dir(self.d, "job-")
        outside = self.d / "outside"
        outside.mkdir()
        (outside / "keep").write_text("k")
        (d / "link").symlink_to(outside)
        (d / "sub").mkdir()
        (d / "sub" / "f").write_text("x")
        self.assertTrue(owner.remove_tree(d))
        self.assertFalse(d.exists())
        self.assertTrue((outside / "keep").exists(), "a symlink is removed, never followed")

    def test_classification_distinguishes_boot_and_pid_namespace(self):
        me = owner.current()
        self.assertEqual(owner.classify(me), "alive")
        self.assertEqual(owner.classify({**me, "boot": "00000000-0000-0000-0000-000000000000"}), "dead", "a previous boot: nothing survives a reboot")
        self.assertEqual(owner.classify({**me, "pidns": "pid:[1]"}), "ambiguous", "another PID namespace: the pid means nothing here")
        self.assertEqual(owner.classify({**me, "host": "elsewhere"}), "ambiguous")
        legacy = {k: v for k, v in me.items() if k not in ("boot", "pidns")}
        self.assertEqual(owner.classify(legacy), "alive", "Phase 16 records still work")
        self.assertEqual(owner.classify({**legacy, "start": "1"}), "dead")

    def test_a_boot_mismatch_is_dead_even_if_the_pid_is_alive_here(self):
        """after a reboot the same pid number may belong to an unrelated live process: the boot id decides first"""
        me = owner.current()
        self.assertEqual(owner.classify({**me, "boot": "11111111-1111-1111-1111-111111111111"}), "dead")


if __name__ == "__main__":
    unittest.main()
