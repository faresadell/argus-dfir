"""Runner, file identification, adapter registry. The runner tests execute real processes."""
import os
import shutil
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import support  # noqa: E402,F401
import support_files  # noqa: E402

from argus_core.analysis import (AdapterRegistry, Limits, PLANNED, default_registry, identify,  # noqa: E402
                                 network_isolation_available, run_isolated)
from argus_core.analysis import runner as runner_mod  # noqa: E402
from argus_core.errors import ToolUnavailableError, ValidationError  # noqa: E402

PY = shutil.which("python3") or "/usr/bin/python3"
FAST = Limits(timeout_s=10, cpu_s=10, memory_bytes=1024**3, max_output_bytes=1024 * 1024)


class RunnerTests(unittest.TestCase):
    def setUp(self):
        if not network_isolation_available():
            self.skipTest("network isolation (unshare --net) NOT available: runner tests were NOT run")
        self.d = tempfile.mkdtemp(prefix="argus-runner-")
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)

    def run_py(self, code, limits=FAST, **kw):
        return run_isolated([PY, "-I", "-c", code], cwd=self.d, limits=limits, **kw)

    def test_normal_run_captures_output_and_exit_code(self):
        r = self.run_py("import sys; print('hi'); sys.stderr.write('err'); sys.exit(3)")
        self.assertEqual((r.exit_code, r.stdout.strip(), r.stderr, r.signal), (3, b"hi", b"err", None))
        self.assertFalse(r.timed_out)

    def test_no_shell_interpretation(self):
        r = run_isolated(["/bin/echo", "$(id); `id`; a && b | c > /tmp/x"], cwd=self.d, limits=FAST)
        self.assertEqual(r.stdout.strip(), b"$(id); `id`; a && b | c > /tmp/x")

    def test_relative_or_empty_executable_is_refused(self):
        for argv in (["python3", "-c", "1"], [], ["./x"]):
            with self.assertRaises(ValidationError):
                run_isolated(argv, cwd=self.d)
        with self.assertRaises(ValidationError):
            run_isolated(["/bin/echo", "a\x00b"], cwd=self.d)

    def test_timeout_kills_the_whole_process_group(self):
        marker = os.path.join(self.d, "grandchild.pid")
        code = ("import os,subprocess,sys,time\n"
                f"p=subprocess.Popen([sys.executable,'-I','-c','import time;time.sleep(120)'])\n"
                f"open({marker!r},'w').write(str(p.pid))\n"
                "time.sleep(120)\n")
        t = time.monotonic()
        r = self.run_py(code, Limits(timeout_s=1.5, cpu_s=30, memory_bytes=1024**3, max_output_bytes=1024**2))
        self.assertTrue(r.timed_out)
        self.assertLess(time.monotonic() - t, 15)
        pid = int(Path(marker).read_text())
        time.sleep(0.3)
        try:
            state = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
        except FileNotFoundError:
            state = "gone"
        self.assertIn(state, ("gone", "Z"), "grandchild survived the process-group kill")

    def test_cpu_limit(self):
        r = self.run_py("while True: pass", Limits(timeout_s=30, cpu_s=1, memory_bytes=1024**3, max_output_bytes=1024**2))
        self.assertFalse(r.timed_out)
        self.assertIsNotNone(r.signal)  # killed by the kernel for exceeding CPU

    def test_memory_limit(self):
        r = self.run_py("x = bytearray(900*1024*1024); print('allocated')",
                        Limits(timeout_s=10, cpu_s=10, memory_bytes=256 * 1024**2, max_output_bytes=1024**2))
        self.assertNotIn(b"allocated", r.stdout)
        self.assertNotEqual(r.exit_code, 0)

    def test_output_is_capped_and_flagged(self):
        r = self.run_py("import sys\nwhile True: sys.stdout.write('A'*65536); sys.stdout.flush()",
                        Limits(timeout_s=10, cpu_s=10, memory_bytes=1024**3, max_output_bytes=200_000))
        self.assertTrue(r.output_limit)
        self.assertLessEqual(len(r.stdout), 200_000)

    def test_file_write_size_is_capped(self):
        out = os.path.join(self.d, "big")
        r = self.run_py(f"f=open({out!r},'wb'); f.write(b'x'*5_000_000); f.flush(); print('wrote')",
                        Limits(timeout_s=10, cpu_s=10, memory_bytes=1024**3, max_output_bytes=100_000))
        self.assertNotIn(b"wrote", r.stdout)
        self.assertLessEqual(os.path.getsize(out), 100_000)

    def test_environment_is_minimal_and_secrets_do_not_leak(self):
        os.environ["ARGUS_SECRET_TEST"] = "do-not-leak"
        self.addCleanup(os.environ.pop, "ARGUS_SECRET_TEST", None)
        r = self.run_py("import os,json; print(json.dumps(sorted(os.environ)))")
        self.assertNotIn(b"ARGUS_SECRET_TEST", r.stdout)
        self.assertEqual(r.stdout.strip(), b'["HOME", "LANG", "LC_ALL", "PATH", "TMPDIR"]')

    def test_stdin_is_closed(self):
        r = self.run_py("import sys; print(repr(sys.stdin.read()))")
        self.assertEqual(r.stdout.strip(), b"''")

    def test_network_is_isolated(self):
        r = self.run_py("print(open('/proc/net/dev').read())")
        ifaces = [l.split(":")[0].strip() for l in r.stdout.decode().splitlines()[2:] if ":" in l]
        self.assertEqual(ifaces, ["lo"])
        r = self.run_py("import socket\ns=socket.socket()\ns.settimeout(2)\n"
                        "try:\n s.connect(('1.1.1.1',80)); print('CONNECTED')\nexcept OSError as e: print('blocked')")
        self.assertEqual(r.stdout.strip(), b"blocked")
        self.assertTrue(r.network_isolated)

    def test_fails_closed_when_isolation_is_missing(self):
        orig = runner_mod._netns_ok
        runner_mod._netns_ok = False
        self.addCleanup(setattr, runner_mod, "_netns_ok", orig)
        with self.assertRaises(ToolUnavailableError):
            self.run_py("print(1)")
        r = self.run_py("print(1)", require_network_isolation=False)  # explicit opt-out is recorded in the result
        self.assertFalse(r.network_isolated)


class FileTypeTests(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp(prefix="argus-ft-"))
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)

    def test_identifies_real_files_by_content(self):
        j = support_files.make_jpeg(self.d / "a.jpg")
        p = support_files.make_png(self.d / "a.png")
        f = support_files.make_pdf(self.d / "a.pdf")
        self.assertEqual(identify(j, "a.jpg").kind, "jpeg")
        self.assertEqual(identify(p, "a.png").kind, "png")
        self.assertEqual(identify(f, "a.pdf").kind, "pdf")
        self.assertEqual(identify(j, "a.jpg").notes, [])
        self.assertTrue(identify(j, "a.jpg").extension_matches)

    def test_name_is_never_trusted(self):
        j = support_files.make_jpeg(self.d / "evil.pdf")
        ft = identify(j, "evil.pdf")
        self.assertEqual(ft.kind, "jpeg")
        self.assertFalse(ft.extension_matches)
        self.assertTrue(any("does not match" in n for n in ft.notes))

    def test_truncated_empty_and_unknown(self):
        j = support_files.make_jpeg(self.d / "t.jpg")
        (self.d / "cut.jpg").write_bytes(j.read_bytes()[:-20])
        self.assertTrue(any("end-of-image" in n for n in identify(self.d / "cut.jpg", "cut.jpg").notes))
        (self.d / "e.bin").write_bytes(b"")
        self.assertIn("empty file", identify(self.d / "e.bin").notes)
        (self.d / "u.bin").write_bytes(b"\x00\x01plain")
        self.assertEqual(identify(self.d / "u.bin", "u.bin").kind, "unknown")

    def test_reads_are_bounded(self):
        big = self.d / "big.bin"
        with open(big, "wb") as f:
            f.write(b"\xff\xd8\xff")
            f.truncate(300 * 1024 * 1024)  # sparse: 300 MiB logical, no disk use
        t = time.monotonic()
        self.assertEqual(identify(big, "big.jpg").kind, "jpeg")
        self.assertLess(time.monotonic() - t, 2)

    def test_zip_and_executables_are_recognised_but_not_expanded(self):
        (self.d / "z.zip").write_bytes(b"PK\x03\x04" + b"\0" * 100)
        (self.d / "x.exe").write_bytes(b"MZ" + b"\0" * 100)
        self.assertEqual(identify(self.d / "z.zip", "z.zip").kind, "zip")
        self.assertEqual(identify(self.d / "x.exe", "x.exe").kind, "pe")


class RegistryTests(unittest.TestCase):
    def test_only_exiftool_is_integrated_and_planned_tools_are_refused(self):
        reg = default_registry()
        self.assertEqual(reg.get("exiftool").name, "exiftool")
        for n in PLANNED:
            with self.assertRaises(ValidationError) as cm:
                reg.get(n)
            self.assertIn("NOT integrated", str(cm.exception))
        with self.assertRaises(ValidationError):
            reg.get("not-a-tool")
        # Phase 10: sleuthkit moved from planned to integrated (real execution is tested in tests/isolation/test_worker_sleuthkit.py)
        self.assertEqual(set(PLANNED), {"volatility3", "yara", "tshark", "autopsy", "plaso", "kape", "ftk-imager"})
        self.assertEqual({"exiftool", "qpdf", "sleuthkit", "sleuthkit_mmls", "sleuthkit_fls_partition"}, set(reg.names()))   # Phase 11 mmls, Phase 12 partition-aware fls

    def test_status_never_marks_planned_tools_integrated(self):
        rows = {r["tool"]: r for r in default_registry().status()}
        self.assertTrue(rows["exiftool"]["integrated"])
        for n in PLANNED:
            self.assertFalse(rows[n]["integrated"])
            self.assertFalse(rows[n]["available"])

    def test_unavailable_tool_is_reported_not_faked(self):
        old = os.environ.get("ARGUS_EXIFTOOL_PATH")
        os.environ["ARGUS_EXIFTOOL_PATH"] = "/nonexistent/exiftool"
        self.addCleanup(lambda: os.environ.__setitem__("ARGUS_EXIFTOOL_PATH", old) if old else os.environ.pop("ARGUS_EXIFTOOL_PATH", None))
        row = [r for r in default_registry().status() if r["tool"] == "exiftool"][0]
        self.assertTrue(row["integrated"])
        self.assertFalse(row["available"])
        self.assertIn("not a file", row["reason"])


if __name__ == "__main__":
    unittest.main()
