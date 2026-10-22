"""TEST-ONLY entry point of a worker OS process: exactly `python -m argus_worker run` (same configuration, same Worker, same RuncBackend, same
signal handling) EXCEPT that one adapter's argument vector can be altered by an environment variable, so a hung tool execution can be produced on
demand (real `fls` finishes in milliseconds).   ARGUS_TEST_FAULT = "<mode>:<marker>:<timeout_s>"
  hang_first   the first pass prints PARTIAL-<marker> then sleeps 600 s inside the sandbox (limits.timeout_s = <timeout_s>)
  hang_second  the real first pass, then the second pass hangs the same way
  die_after_claim     SIGKILLs itself right after claiming a job (state `running`, nothing executed)
  die_before_commit   runs the job for real, writes the raw outputs, then SIGKILLs itself just BEFORE the result transaction
  die_after_commit    SIGKILLs itself just AFTER the result transaction committed
  pause_before_commit SIGSTOPs itself just before the result transaction (the test resumes it later with SIGCONT)
  die_in_cleanup      SIGKILLs itself after the container was deleted but before the sandbox bundle directory was removed
  die_in_workspace_cleanup  SIGKILLs itself in the middle of removing the job workspace (half of it is gone, the record is still there)
  (the <marker>/<timeout> fields are required but ignored by the last four: use e.g. "die_after_claim:x:1")
Not imported by product code; it lives under tests/ and is never installed."""
import dataclasses
import logging
import signal
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
import os  # noqa: E402

sys.path[:0] = [str(ROOT / "packages" / "core"), str(ROOT / "services" / "worker"),
                os.environ.get("ARGUS_PSYCOPG_PATH", "/home/claude/thirdparty/psycopg/psycopg")]    # psycopg is optional (PostgreSQL runs only)

from argus_core.analysis.exiftool import ExifToolAdapter  # noqa: E402
from argus_core.analysis.registry import AdapterRegistry  # noqa: E402
from argus_core.analysis.sleuthkit import SleuthKitFlsAdapter  # noqa: E402
from argus_core.config import Config  # noqa: E402
from argus_worker.cli import build_worker  # noqa: E402
from argus_worker.settings import WorkerSettings  # noqa: E402


def _hang(marker):
    return ["/usr/bin/perl", "-e", f'$|=1; print "PARTIAL-{marker}\\n"; sleep 600;']


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    core = Config.from_env()
    ws = WorkerSettings.from_env(core.data_dir, core.env)
    w = build_worker(core, ws)
    fault = os.environ.get("ARGUS_TEST_FAULT")
    mode = fault.split(":")[0] if fault else ""
    if mode in ("die_after_claim", "die_before_commit", "die_after_commit", "pause_before_commit", "die_in_cleanup", "die_in_workspace_cleanup"):
        repo = w.repo
        if mode == "die_in_cleanup":
            import subprocess

            def cleanup(cid, root, job_dir, _w=w):
                subprocess.run([_w.backend.runc, "--root", root, "delete", "--force", cid], capture_output=True, timeout=30)
                os.kill(os.getpid(), signal.SIGKILL)
            w.backend._cleanup = cleanup
        elif mode == "die_in_workspace_cleanup":
            import shutil

            def remove_ws(ws, _w=w):
                shutil.rmtree(ws / "input", ignore_errors=True)
                os.kill(os.getpid(), signal.SIGKILL)
            w._remove_workspace = remove_ws
        elif mode == "die_after_claim":
            def process(v, _orig=w.process):
                os.kill(os.getpid(), signal.SIGKILL)
            w.process = process
        else:
            orig = repo.record_job_result

            def record(*a, **k):
                if mode == "die_before_commit":
                    os.kill(os.getpid(), signal.SIGKILL)
                if mode == "pause_before_commit":
                    os.kill(os.getpid(), signal.SIGSTOP)           # returns when the test sends SIGCONT
                out = orig(*a, **k)
                if mode == "die_after_commit":
                    os.kill(os.getpid(), signal.SIGKILL)
                return out
            repo.record_job_result = record
    elif fault:
        mode, marker, timeout = fault.split(":")
        lim = dataclasses.replace(SleuthKitFlsAdapter.limits, timeout_s=float(timeout))

        class Faulty(SleuthKitFlsAdapter):
            limits = lim

            def container_argv(self, input_path):
                return _hang(marker) + [input_path] if mode == "hang_first" else super().container_argv(input_path)

            def crosscheck_container_argv(self, input_path):
                return _hang(marker) + [input_path] if mode == "hang_second" else super().crosscheck_container_argv(input_path)
        reg = AdapterRegistry([ExifToolAdapter(), Faulty()])
        w.svc.registry = reg
    signal.signal(signal.SIGTERM, lambda *_: w.stop.set())
    signal.signal(signal.SIGINT, lambda *_: w.stop.set())
    w.run_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
