"""`python -m argus_worker run|once|check|build-rootfs` (configuration: core ARGUS_* + ARGUS_WORKER_*)."""
from __future__ import annotations

import argparse
import json
import logging
import signal
import sys
from pathlib import Path

from argus_core.auth import UnconfiguredAuthenticator
from argus_core.config import Config
from argus_core.errors import ArgusError, ConfigError
from argus_core.service import EvidenceService

from .settings import WorkerSettings
from .worker import Worker


def make_backend(cfg: WorkerSettings):
    if cfg.backend == "runc":
        from argus_core.sandbox.runc import RuncBackend
        return RuncBackend(base_dir=cfg.rootfs_dir, state_dir=str(cfg.state_dir), runc=cfg.runc, cpus=cfg.cpus,
                           user_namespace=cfg.user_namespace, seccomp_mode=cfg.seccomp_mode)
    from argus_core.sandbox.unsafe import UnsafeLocalBackend
    return UnsafeLocalBackend()


def build_worker(core: Config, ws: WorkerSettings) -> Worker:
    # No Authenticator that can authenticate anyone: every user-facing service method is unusable in this process.
    svc = EvidenceService.from_config(core, lambda repo: UnconfiguredAuthenticator(), inprocess_analysis=False)
    return Worker(svc, make_backend(ws), ws)


def reconcile_main(core: Config, ws: WorkerSettings, a, hooks=None) -> int:
    import threading
    from .reconcile import Reconciler, health
    if a.status:
        code, doc = health(ws.state_dir)
        print(json.dumps(doc, indent=1, sort_keys=True))
        return code

    def open_db():
        svc = EvidenceService.from_config(core, lambda repo: UnconfiguredAuthenticator(), inprocess_analysis=False)
        return svc.repo, svc
    rec = Reconciler(ws, make_backend(ws), open_db=open_db, hooks=hooks)
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    code = rec.run(stop, once=not a.loop)
    if not a.loop and code == 0:
        print(json.dumps({k: v for k, v in rec.last.items() if k != "items"}, indent=1, sort_keys=True, default=str))
    return code


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="argus_worker")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("run", help="claim and process jobs until stopped")
    sub.add_parser("once", help="process at most one job and exit")
    sub.add_parser("sweep", help="remove orphan raw outputs and stale job workspaces (age-gated) and exit")
    r = sub.add_parser("reconcile", help="node-local reconciliation of what dead worker processes left behind (no jobs are processed)")
    g = r.add_mutually_exclusive_group()
    g.add_argument("--once", action="store_true", help="one pass, then exit (default)")
    g.add_argument("--loop", action="store_true", help="run until stopped (the stand-alone supervisor; one per node)")
    g.add_argument("--status", action="store_true", help="print the supervisor's health and exit (0 healthy, 1 unhealthy, 2 no status)")
    sub.add_parser("check", help="report whether the isolation backend is usable (exit 0 only if it is)")
    b = sub.add_parser("build-rootfs", help="build the minimal ExifTool rootfs into ARGUS_WORKER_ROOTFS_DIR")
    b.add_argument("--exiftool", required=True, help="path of the ExifTool Perl script (its lib/ is copied)")
    b.add_argument("--qpdf", default=None, help="path of the qpdf binary to include (its shared libraries are copied); omit to build a rootfs "
                                                 "WITHOUT qpdf (the worker then reports qpdf as unavailable)")
    b.add_argument("--mmls", default=None, help="path of The Sleuth Kit `mmls` binary to include (its shared libraries are copied); omit to build a "
                                                "rootfs WITHOUT mmls (the worker then reports sleuthkit_mmls as unavailable)")
    b.add_argument("--fls", default=None, help="path of The Sleuth Kit `fls` binary to include (its shared libraries are copied); omit to build a "
                                               "rootfs WITHOUT it (the worker then reports sleuthkit as unavailable)")
    a = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    try:
        core = Config.from_env()
        ws = WorkerSettings.from_env(core.data_dir, core.env)
        if a.cmd == "build-rootfs":
            from argus_core.sandbox.rootfs import build_exiftool_rootfs, write_manifest
            if not ws.rootfs_dir:
                raise ConfigError("set ARGUS_WORKER_ROOTFS_DIR")
            base = Path(ws.rootfs_dir)
            base.mkdir(parents=True, exist_ok=False)
            m = build_exiftool_rootfs(base / "rootfs", a.exiftool, {k: v for k, v in (("qpdf", a.qpdf), ("fls", a.fls), ("mmls", a.mmls)) if v} or None)
            write_manifest(base, m)
            print(json.dumps(m, indent=1))
            return 0
        if a.cmd == "reconcile":
            return reconcile_main(core, ws, a)
        w = build_worker(core, ws)
        if a.cmd == "check":
            st = w.backend.status()
            print(json.dumps({"backend": st.backend, "ok": st.ok, "is_sandbox": st.is_sandbox, "reasons": list(st.reasons),
                              "checks": st.checks, "rootfs_sha256": st.rootfs_sha256, "runtime": st.runtime_version}, indent=1))
            return 0 if st.ok else 3
        if a.cmd == "sweep":
            print(json.dumps(w.sweep(), indent=1))
            return 0
        if a.cmd == "once":
            w.report_status(force=True)
            if not w.usable():
                print("isolation backend not usable; refusing to claim", file=sys.stderr)
                return 3
            print("processed" if w.run_once() else "no job")
            return 0
        signal.signal(signal.SIGTERM, lambda *_: w.stop.set())
        signal.signal(signal.SIGINT, lambda *_: w.stop.set())
        w.run_forever()
        return 0
    except ArgusError as e:
        print(f"refusing to start: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
