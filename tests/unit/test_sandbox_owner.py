"""UNIT tests of the Phase 16 ownership records and of `RuncBackend.reap_orphans`. The reaper tests use a SCRIPTED stand-in for the `runc` binary (it only
records its arguments): they verify WHICH directories are reclaimed and which commands would be issued, not that a container is really stopped. The real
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


class ReapOrphans(unittest.TestCase):
    def setUp(self):
        self.t = Path(tempfile.mkdtemp(prefix="argus-reap-"))
        self.addCleanup(force_remove, self.t)
        self.calls = self.t / "calls"
        fake = self.t / "runc"
        fake.write_text(f'#!/bin/sh\necho "$@" >> {self.calls}\nexit 0\n')
        fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
        self.state = self.t / "state"
        self.b = RuncBackend(base_dir=str(self.t / "base"), state_dir=str(self.state), runc=str(fake))
        self.b._prepare_state()

    def job(self, name, rec, cid="argus-0123456789abcdef"):
        d = self.state / name
        d.mkdir(mode=0o700)
        if rec is not None:
            (d / owner.OWNER_FILE).write_text(json.dumps({**rec, "cid": cid}))
        return d

    def issued(self):
        return self.calls.read_text().splitlines() if self.calls.exists() else []

    def test_only_directories_of_provably_dead_owners_are_reclaimed(self):
        me = owner.current()
        dead = self.job("job-dead", dead_process_record(), "argus-aaaaaaaaaaaaaaaa")
        alive = self.job("job-alive", me, "argus-bbbbbbbbbbbbbbbb")
        other = self.job("job-otherhost", {"host": "elsewhere", "pid": 1, "start": "1"}, "argus-cccccccccccccccc")
        norec = self.job("job-norecord", None)
        reused = self.job("job-reused", {"host": me["host"], "pid": me["pid"], "start": "1"}, "argus-dddddddddddddddd")
        self.assertEqual(sorted(self.b.reap_orphans()), ["argus-aaaaaaaaaaaaaaaa", "argus-dddddddddddddddd"])
        self.assertFalse(dead.exists() or reused.exists())
        self.assertTrue(alive.exists() and other.exists() and norec.exists())
        cmds = self.issued()
        self.assertEqual(sorted(c for c in cmds if " kill " in c or " delete " in c), sorted(
            [f"--root {self.state / 'root'} kill {c} KILL" for c in ("argus-aaaaaaaaaaaaaaaa", "argus-dddddddddddddddd")] +
            [f"--root {self.state / 'root'} delete --force {c}" for c in ("argus-aaaaaaaaaaaaaaaa", "argus-dddddddddddddddd")]))

    def test_a_record_naming_something_that_is_not_one_of_our_containers_is_ignored(self):
        for i, cid in enumerate(("../../etc", "argus-short", "other-0123456789abcdef", "argus-0123456789ABCDEF", "argus-0123456789abcdef; rm -rf /")):
            d = self.job(f"job-bad{i}", dead_process_record(), cid)
        self.assertEqual(self.b.reap_orphans(), [])
        self.assertEqual(self.issued(), [])
        self.assertEqual(len(list(self.state.glob("job-bad*"))), 5)

    def test_symlinked_and_foreign_entries_are_never_followed_or_removed(self):
        target = self.t / "precious"
        target.mkdir()
        (target / owner.OWNER_FILE).write_text(json.dumps({**dead_process_record(), "cid": "argus-0123456789abcdef"}))
        (self.state / "job-link").symlink_to(target)
        (self.state / "not-a-job").mkdir()
        (self.state / "job-file").write_text("x")
        self.assertEqual(self.b.reap_orphans(), [])
        self.assertTrue(target.exists() and (self.state / "not-a-job").exists() and (self.state / "job-file").exists())

    def test_the_directory_of_a_live_owner_is_untouched_even_when_its_container_is_unknown_to_runc(self):
        d = self.job("job-mine", owner.current())
        self.assertEqual(self.b.reap_orphans(), [])
        self.assertTrue(d.exists())
        self.assertEqual(self.issued(), [])


if __name__ == "__main__":
    unittest.main()
