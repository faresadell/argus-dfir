"""Memory image triage with Volatility 3 (operator-installed; NOT bundled). `volatility.banners` runs the real vol.py with ONE fixed plugin, banners.Banners, which needs no symbol tables:
it scans the image for Linux kernel banner strings. Plugins that need symbol tables (process, network, module listings) are deliberately NOT run: no symbols can be fetched offline and an
image without matching symbols would give wrong or empty results; the report says so. The framework runs as a bounded subprocess over a private 0700 copy of the image.
Licence: Volatility Software License 1.0 (copyleft for Additions and software built with it; not OSI): it is executed as a separate process and never copied into this repository.
Operators must have it reviewed before redistributing a bundle that contains it."""
from __future__ import annotations

import json
import os
import re
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any, Mapping, Optional

from .agents import Agent, AgentSpec, CapabilitySpec
from .builtin import _ID, _SHA, _actor, _guard, _in_case, _obj
from .contracts import ExecutionContext, Task, TaskRejected, ToolFailed
from .forensics import _ANY, _IN, SUM_OUT
from .results import EvidenceRef, Result
from .sandboxed import private_run, run_bounded
from .tools import AVAILABLE, DEGRADED, UNAVAILABLE, ToolRegistry, ToolSpec

MAX_IMAGE = 64 * 1024 * 1024               # the analysis gate caps in-process reads at 64 MiB: a larger image is scanned only in its first 64 MiB and flagged partial
OUT = _obj({"evidence_id": _ID, "evidence_sha256": _SHA, "input_truncated": {"type": "boolean"}, "volatility_version": {"type": "string"}, "plugin": {"type": "string"},
            "banners": {"type": "array"}, "isolation": _ANY}, ["evidence_id", "evidence_sha256", "input_truncated", "volatility_version", "plugin", "banners", "isolation"])


def vol_paths() -> Optional[tuple]:
    d = os.environ.get("ARGUS_VOL3_DIR")
    if d and os.path.isfile(os.path.join(d, "vol.py")):
        return os.path.join(d, "vol.py"), os.environ.get("ARGUS_VOL3_DEPS", "")
    return None


def _env(deps: str, home: str) -> dict:
    e = {"PYTHONDONTWRITEBYTECODE": "1", "HOME": home}
    if deps:
        e["PYTHONPATH"] = deps
    return e


def vol_version() -> Optional[str]:
    vp = vol_paths()
    if not vp:
        return None
    home = tempfile.mkdtemp(prefix="argus-vol-home-")
    try:
        r = run_bounded([sys.executable, vp[0], "-h"], timeout_s=60, mem_mb=1536, cpu_s=40, nproc=32, env_extra=_env(vp[1], home), fsize_mb=16)
    except OSError:
        return None
    finally:
        shutil.rmtree(home, ignore_errors=True)
    m = re.search(r"Volatility 3 Framework (\d+\.\d+\.\d+)", (r["stdout"] + r["stderr"]).decode("utf-8", "replace"))
    return m.group(1) if r["exit_code"] == 0 and m else None


def vol_read_roots(vp: tuple) -> list:
    """Read-only trees Volatility needs besides the system paths: its own checkout (framework, plugins, symbol tables), the operator's
    dependency directory, and the interpreter it runs under (this service's Python, which may live outside /usr)."""
    roots = [os.path.dirname(os.path.realpath(vp[0]))]
    if vp[1]:
        roots += [os.path.realpath(x) for x in vp[1].split(os.pathsep) if x]
    roots += [os.path.realpath(sys.base_prefix), os.path.realpath(sys.prefix)]
    # never '/' or a top-level directory such as /opt or /home (system paths already cover /usr): a mis-set ARGUS_VOL3_DIR cannot widen the grant
    return [r for r in dict.fromkeys(roots) if len(Path(r).parts) >= 3]


def argv(vol: str, image: str, cache: str) -> list:
    """The ONLY command line this tool runs: fixed plugin, JSON output, private cache dir, no caller-controlled argument."""
    return [sys.executable, vol, "-q", "-r", "json", "--cache-path", cache, "-f", image, "banners.Banners"]


def parse_banners(stdout: bytes) -> list:
    try:
        rows = json.loads(stdout.decode("utf-8", "replace"))
    except ValueError:
        raise ToolFailed("volatility returned output that is not JSON", code="tool_error")
    if not isinstance(rows, list):
        raise ToolFailed("volatility returned an unexpected JSON shape", code="tool_error")
    out = []
    for r in rows[:100]:
        if isinstance(r, dict) and isinstance(r.get("Banner"), str) and isinstance(r.get("Offset"), int):
            out.append({"banner": r["Banner"][:400], "offset": r["Offset"]})
    return out


def register_memory_tools(tools: ToolRegistry, svc: Any) -> None:
    def banners(call, p: Mapping[str, Any]) -> Mapping[str, Any]:
        vp, ver = vol_paths(), vol_version()
        if not vp or not ver:
            raise ToolFailed("volatility 3 is not installed", code="tool_unavailable")
        _in_case(svc, call, p["evidence_id"])
        r = svc._read_for_parse_as(_actor(call), p["evidence_id"], "volatility.banners", MAX_IMAGE)
        with private_run(r["data"], "argus-vol-", "image.bin") as pr:        # 0400 copy, own HOME/TMPDIR; Landlock-confined where available
            cache = os.path.join(pr.dir, "out", "cache")
            os.mkdir(cache, 0o700)
            res = run_bounded(argv(vp[0], pr.input, cache), timeout_s=240, max_out=2 * 1024 * 1024, mem_mb=3072, cpu_s=200, nproc=32,
                              env_extra={**_env(vp[1], pr.env["HOME"]), **pr.env}, fsize_mb=64, confine=pr.confinement(vol_read_roots(vp)))
            res["isolation"]["input_copy_unchanged"] = pr.input_unchanged()
            res["isolation"]["private_dirs"] = "per-run 0700 directory with its own HOME and TMPDIR; input is a 0400 copy (the evidence itself is never exposed)"
        if not res["isolation"]["input_copy_unchanged"]:
            raise ToolFailed("volatility modified its input copy: result discarded (the evidence itself was never exposed)", code="tool_error")
        if res["timed_out"] or res["exit_code"] != 0:
            raise ToolFailed(f"volatility failed (exit {res['exit_code']}, timed_out={res['timed_out']})", code="tool_error")
        return {"evidence_id": r["evidence_id"], "evidence_sha256": r["evidence_sha256"], "input_truncated": r["truncated"], "volatility_version": ver, "plugin": "banners.Banners",
                "banners": parse_banners(res["stdout"]), "isolation": res["isolation"]}

    def state() -> tuple:
        v = vol_version()
        return (AVAILABLE, f"volatility3 {v}") if v else (UNAVAILABLE, "volatility 3 not configured (set ARGUS_VOL3_DIR) or not runnable")

    tools.register(ToolSpec("volatility.banners", "Volatility 3 banners.Banners (fixed plugin)", "1.0.0",
                            "Runs the real Volatility 3 framework with the single plugin banners.Banners over a private copy of the memory image: bounded, no shell, no caller arguments, no symbol downloads.",
                            _IN, OUT, frozenset({"memory.analyze"}), _guard(banners), permissions=frozenset({"evidence.open_for_analysis"}), evidence_params=("evidence_id",), timeout_s=300,
                            availability=state, restrictions={"reads_content": True, "network": "none", "shell": False, "execution": "bounded subprocess", "max_bytes": MAX_IMAGE, "plugins": ["banners.Banners"]}))


class MemoryAgent(Agent):
    spec = AgentSpec("memory.agent", "Memory Image Agent", "1.0.0", "Identifies operating-system kernel banners in a memory image with Volatility 3 (banners.Banners only; symbol-dependent plugins are not run).",
                     (CapabilitySpec("memory.analyze", "Kernel banner identification of a memory image", _IN, SUM_OUT, timeout_s=400),), frozenset({"tool.invoke:volatility.banners", "evidence.open_for_analysis"}))

    def __init__(self, tools: ToolRegistry) -> None:
        self._tools = tools

    def accepts(self, task: Task) -> None:
        st = self._tools.status("volatility.banners")
        if st["status"] not in (AVAILABLE, DEGRADED):
            raise TaskRejected(f"volatility.banners is {st['status']}: {st['detail']}", code="tool_unavailable")

    def run(self, ctx: ExecutionContext) -> Result:
        ev = ctx.inputs["evidence_id"]
        out = ctx.tools.invoke("volatility.banners", {"evidence_id": ev}).output
        ref = EvidenceRef(ev, out["evidence_sha256"])
        bs = out["banners"]
        r = Result("partial" if out["input_truncated"] else "ok", f"{len(bs)} kernel banner(s) found by Volatility {out['volatility_version']}", output={"counts": {"banners": len(bs)}}, evidence_refs=[ref])
        r.observation(f"Volatility {out['volatility_version']} {out['plugin']} found {len(bs)} banner(s) in the image", basis=[ref], data={"plugin": out["plugin"], "isolation": out["isolation"]})
        for b in bs[:20]:
            m = re.match(r"Linux version (\S+)", b["banner"])
            r.observation(f"Kernel banner at physical offset 0x{b['offset']:x}: {b['banner'][:160]}", basis=[EvidenceRef(ev, out["evidence_sha256"], f"offset 0x{b['offset']:x}")],
                          data={"artifact": "kernel_banner", "offset": b["offset"], "kernel_release": m.group(1) if m else None, "banner": b["banner"]})
        if out["input_truncated"]:
            r.warnings.append("the image was larger than the analysis limit: only the first part was scanned")
        if not bs:
            r.warnings.append("no Linux kernel banner found; this does not identify the image as clean or as Windows (banners.Banners only recognises Linux banners)")
        r.warnings.append("NOT run: process, network, module and malware-detection plugins - they need symbol tables for the exact OS build, which are not available offline; no conclusion about running processes or injected code is made")
        return r
