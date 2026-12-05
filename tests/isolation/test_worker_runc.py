"""WORKER + REAL runc, end to end. Each test runs a whole job through the queue and the real container backend; the
tool inside is the real ExifTool or a scripted perl "tool" in the same rootfs. Skips LOUDLY when runc is unusable (the
boundary is then NOT verified). Per-control boundary tests live in test_runc_boundaries.py."""
import json
import os
import subprocess
import sys
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support_sandbox import require_runc  # noqa: E402
from support_worker import WorkerCase  # noqa: E402
import support_files  # noqa: E402

from argus_core.analysis import AdapterRegistry  # noqa: E402
from argus_core.analysis.adapter import ObservationData, ParsedOutput, ToolAdapter, ToolInfo  # noqa: E402
from argus_core.analysis.exiftool import ExifToolAdapter  # noqa: E402
from argus_core.analysis.runner import Limits  # noqa: E402

MiB = 1024**2


class PerlAdapter(ToolAdapter):
    """TEST adapter: runs a perl one-liner in the real container. Never registered in production code."""
    adapter_version = "test"
    supported_kinds = frozenset({"jpeg"})
    license_note = "test"

    def __init__(self, name, code, limits):
        self.name, self.code, self.limits, self.profile = name, code, limits, f"test-{name}"

    def probe(self): raise NotImplementedError
    def build_argv(self, info, p): raise NotImplementedError

    def container_argv(self, input_path):
        return ["/usr/bin/perl", "-e", self.code, input_path]

    def container_version_argv(self):
        return ["/usr/bin/perl", "-e", 'print "1.0\\n"']

    def parse(self, result):
        try:
            doc = json.loads(result.stdout.decode("utf-8", "replace"))
            return ParsedOutput([ObservationData("metadata", k, json.dumps(v)) for k, v in doc.items()])
        except ValueError as e:
            return ParsedOutput([], True, f"not json: {e}")


class RuncWorkerCase(WorkerCase):
    adapters: list = []

    def setUp(self):
        self.backend = None
        super().setUp()
        self.backend = require_runc(user_namespace=getattr(self, "userns", False), seccomp_mode=getattr(self, "seccomp_mode", "denylist"))
        if self.adapters:
            self.svc.registry = AdapterRegistry([ExifToolAdapter(), *self.adapters])

    def job(self, tool="exiftool"):
        return self.submit(tool=tool)

    def containers(self):
        r = subprocess.run(["runc", "--root", str(self.backend.state / "root"), "list", "-q"], capture_output=True, text=True)
        return r.stdout.split()


class RealExifTool(RuncWorkerCase):
    def test_real_job_in_real_container(self):
        v = self.job()
        w = self.worker()
        self.assertTrue(w.run_once())
        j = self.state(v.job.id)
        self.assertEqual(j.state, "succeeded", j.detail)
        run = self.svc.repo.get_run(j.run_id)
        self.assertEqual((run.status, run.evidence_sha256_before, run.evidence_sha256_after),
                         ("completed", self.rec.sha256, self.rec.sha256))
        obs = {o.key: json.loads(o.value) for o in self.svc.repo.observations_for_run(run.id)}
        self.assertEqual(obs["IFD0:Make"], "ARGUS-REAL")
        prov = self.svc.repo.get_provenance(run.id)
        self.assertEqual(prov.backend, "runc")
        self.assertEqual(len(prov.rootfs_sha256), 64)
        iso = prov.isolation
        self.assertEqual((iso["user"]["uid"], iso["no_new_privileges"], iso["rootfs_readonly"]), (65534, True, True))
        self.assertEqual(iso["capabilities"]["effective"], [])
        self.assertIn("network", iso["namespaces"])
        self.assertEqual(self.containers(), [])                                         # container removed
        self.assertEqual(list(w.cfg.work_dir.iterdir()), [])                            # workspace removed
        self.assertEqual(list(self.backend.state.glob("job-*")), [])                    # bundle removed

    def test_tool_status_reports_sandboxed_runc(self):
        self.worker()
        row = [r for r in self.svc.tool_status() if r["tool"] == "exiftool"][0]
        self.assertEqual((row["state"], row["sandboxed"], row["backend"]), ("available", True, "runc"))
        self.assertRegex(row["version"], r"^\d+\.\d+$")

    def test_malformed_evidence_does_not_break_the_worker(self):
        samples = {
            "trunc.jpg": b"\xff\xd8\xff\xe1\x00\x10Exif\x00\x00" + b"\x00" * 10,       # JPEG magic, truncated EXIF
            "lie.jpg": b"\xff\xd8\xff\xe0" + b"\xff" * 4000,                              # nonsense segments
            "bomb.jpg": b"\xff\xd8\xff\xe1\xff\xff" + b"A" * 70000,                        # oversize segment length
        }
        for name, data in samples.items():
            with self.subTest(name=name):
                p = self.tmp / name
                p.write_bytes(data)
                rec = self.svc.ingest(self.alice, self.case.id, p)
                v = self.submit(rec=rec)
                self.worker().run_once()
                j = self.state(v.job.id)
                self.assertIn(j.state, ("succeeded", "failed"))                           # a definite outcome, never stuck
                if j.state == "succeeded":
                    self.assertEqual(self.svc.repo.get_run(j.run_id).status, "completed")
                self.assertEqual(self.svc.repo.get_evidence(rec.id).state, "available")  # evidence untouched by analysis
                self.assertEqual(self.containers(), [])


class ScriptedTools(RuncWorkerCase):
    def tool(self, name, code, **lim):
        base = dict(timeout_s=30, cpu_s=20, memory_bytes=256 * MiB, max_output_bytes=1 * MiB, pids=16, work_bytes=4 * MiB)
        base.update(lim)
        self.adapters = [PerlAdapter(name, code, Limits(**base))]
        self.svc.registry = AdapterRegistry([ExifToolAdapter(), *self.adapters])
        return name

    def run_tool(self, name):
        w = self.worker()
        v = self.submit(tool=name)
        w.run_once()
        return v, self.state(v.job.id), w

    def test_timeout_kills_container_and_job_fails(self):
        name = self.tool("sleeper", "sleep 120", timeout_s=3)
        t0 = time.monotonic()
        v, j, _ = self.run_tool(name)
        self.assertLess(time.monotonic() - t0, 40)
        run = self.svc.repo.get_run(j.run_id)
        self.assertEqual((j.state, run.status), ("failed", "timeout"))
        self.assertEqual(self.containers(), [])

    def test_cancel_kills_running_container(self):
        name = self.tool("sleeper2", "sleep 120")
        w = self.worker()
        v = self.submit(tool=name)
        t = threading.Thread(target=w.run_once)
        t.start()
        for _ in range(100):
            if self.containers():
                break
            time.sleep(0.1)
        self.assertTrue(self.containers(), "container never started")
        self.svc.cancel_job(self.alice, v.job.id)
        t0 = time.monotonic()
        t.join(30)
        self.assertFalse(t.is_alive())
        self.assertLess(time.monotonic() - t0, 15)
        self.assertEqual(self.state(v.job.id).state, "cancelled")
        self.assertEqual(self.svc.repo.runs_for_evidence(self.rec.id), [])
        self.assertEqual(self.containers(), [])

    def test_output_limit_in_real_container(self):
        name = self.tool("flood", 'print "A" x 5_000_000', max_output_bytes=100_000)
        v, j, _ = self.run_tool(name)
        run = self.svc.repo.get_run(j.run_id)
        self.assertEqual((j.state, run.status), ("failed", "output_limit"))
        raw = {r.stream: r for r in self.svc.repo.raw_outputs_for_run(run.id)}
        self.assertLessEqual(raw["stdout"].size_bytes, 100_000)
        self.assertTrue(raw["stdout"].truncated)

    def test_memory_bomb_is_killed_and_recorded_as_failed(self):
        name = self.tool("membomb", 'my $x = "A" x (2*1024*1024*1024); print "{}"', memory_bytes=128 * MiB)
        v, j, _ = self.run_tool(name)
        run = self.svc.repo.get_run(j.run_id)
        self.assertEqual(j.state, "failed")
        self.assertIn(run.status, ("failed", "killed"))
        self.assertEqual(self.svc.repo.observations_for_run(run.id), [])

    def test_hostile_tool_cannot_reach_host_secrets_or_network_and_cannot_touch_evidence(self):
        code = r'''
use IO::Socket::INET; use strict;
my %o;
my $in = $ARGV[0];
$o{read_host_etc_shadow} = (open(my $f, "<", "/etc/shadow") ? 1 : 0);
$o{host_marker} = (-e "/argus-host-marker" ? 1 : 0);
$o{docker_sock} = (-e "/var/run/docker.sock" || -e "/run/docker.sock" ? 1 : 0);
$o{write_evidence} = (open(my $e, ">>", $in) ? 1 : 0);
$o{write_rootfs} = (open(my $r, ">", "/usr/pwn") ? 1 : 0);
$o{net} = (IO::Socket::INET->new(PeerAddr=>"1.1.1.1", PeerPort=>53, Timeout=>2) ? 1 : 0);
$o{env_argus} = scalar(grep { /ARGUS|SECRET|TOKEN|PASS/i } keys %ENV);
$o{uid} = $>;
print "{" . join(",", map { "\"$_\":$o{$_}" } sort keys %o) . "}";
'''
        name = self.tool("hostile", code)
        Path("/argus-host-marker").write_text("x")
        self.addCleanup(lambda: Path("/argus-host-marker").unlink(missing_ok=True))
        os.environ["ARGUS_FAKE_SECRET_FOR_TEST"] = "must-not-leak"
        self.addCleanup(os.environ.pop, "ARGUS_FAKE_SECRET_FOR_TEST", None)
        v, j, _ = self.run_tool(name)
        self.assertEqual(j.state, "succeeded", j.detail)
        obs = {o.key: json.loads(o.value) for o in self.svc.repo.observations_for_run(j.run_id)}
        self.assertEqual(obs, {"read_host_etc_shadow": 0, "host_marker": 0, "docker_sock": 0, "write_evidence": 0,
                               "write_rootfs": 0, "net": 0, "env_argus": 0, "uid": 65534})
        # and the original evidence is bit-for-bit what was ingested
        self.assertEqual(self.svc.verify(self.alice, self.rec.id).result, "match")

    def test_fork_bomb_is_contained_by_pids_limit(self):
        code = r'my $n=0; for (1..2000) { my $p = fork(); if (!defined $p) { last } if ($p == 0) { $0 = "argus-fb-child"; sleep 30; exit 0 } $n++ } print "{\"forked\":$n}"; kill 9, -$$ if 0;'
        name = self.tool("forkbomb", code, pids=16, timeout_s=20)
        v, j, _ = self.run_tool(name)
        self.assertEqual(j.state, "succeeded", j.detail)
        n = json.loads(self.svc.repo.observations_for_run(j.run_id)[0].value)
        self.assertLess(n, 16)
        self.assertEqual(self.containers(), [])
        time.sleep(0.5)
        left = subprocess.run(["pgrep", "-f", "argus-fb-child"], capture_output=True, text=True).stdout.split()
        self.assertEqual(left, [])

    def test_malicious_output_stays_untrusted_data(self):
        code = r'print "{\"k\":\"<script>alert(1)</script>\\u0000; DROP TABLE observations;--\"}"'
        name = self.tool("evil", code)
        v, j, w = self.run_tool(name)
        self.assertEqual(j.state, "succeeded")
        o = self.svc.repo.observations_for_run(j.run_id)[0]
        self.assertIn("DROP TABLE", o.value)                                              # stored as inert text
        self.assertEqual(len(self.svc.repo.runs_for_evidence(self.rec.id)), 1)
        self.assertTrue(self.svc.repo.audit_chain())                                      # tables still there, chain intact

    def test_disk_limit_on_writable_workspace(self):
        code = r'open(my $f, ">", "/work/big") or die "nowrite:$!"; my $w = 0; while (print $f "A" x 1048576) { $w++; last if $w > 100 } close $f; print "{\"mib\":$w}"'
        name = self.tool("diskfill", code, work_bytes=4 * MiB)
        v, j, _ = self.run_tool(name)
        self.assertEqual(j.state, "succeeded", j.detail)
        mib = json.loads(self.svc.repo.observations_for_run(j.run_id)[0].value)
        self.assertLessEqual(mib, 5)                                                      # tmpfs cap, not the host disk


class RootfsTamper(RuncWorkerCase):
    def test_tampered_rootfs_blocks_jobs_fail_closed(self):
        v = self.job()
        perl = Path(self.backend.base) / "rootfs" / "usr" / "bin" / "perl"
        orig = perl.read_bytes()
        try:
            os.chmod(perl, 0o755)
            perl.write_bytes(orig + b"\n# tamper")
            self.backend._status = None
            w = self.worker()
            self.assertFalse(w.run_once())                                               # refuses to claim at all
            self.assertEqual(self.state(v.job.id).state, "queued")
            row = [r for r in self.svc.tool_status() if r["tool"] == "exiftool"][0]
            self.assertEqual(row["state"], "unavailable")
        finally:
            perl.write_bytes(orig)
            self.backend._status = None


if __name__ == "__main__":
    unittest.main()
