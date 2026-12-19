"""TShark integration: `tshark.dissect` runs the REAL tshark binary (when installed) over a private 0700 copy of the capture with FIXED arguments through engine/sandboxed.run_bounded,
and normalises its field output. Wireshark dissectors parse hostile input and have a long vulnerability history, so the process is bounded (no shell, scrubbed env, rlimits, timeout,
private network namespace when available) and its availability is probed for real: where tshark is absent the tool is UNAVAILABLE and the planner does not schedule it.
License: Wireshark is GPL-2.0-or-later; it is only executed as a separate process, never linked or bundled."""
from __future__ import annotations

import os
import re
import shutil
from typing import Any, Mapping, Optional

from .agents import Agent, AgentSpec, CapabilitySpec
from .builtin import _ID, _SHA, _actor, _guard, _in_case, _obj
from .contracts import ExecutionContext, Task, TaskRejected, ToolFailed
from .forensics import _ANY, _IN, SUM_OUT
from .parsers import tshark_fields as TF
from .results import EvidenceRef, Result
from .sandboxed import private_run, run_bounded
from .tools import AVAILABLE, DEGRADED, UNAVAILABLE, ToolRegistry, ToolSpec

MAX_CAPTURE = 64 * 1024 * 1024
OUT = _obj({"evidence_id": _ID, "evidence_sha256": _SHA, "input_truncated": {"type": "boolean"}, "tshark_version": {"type": "string"}, "dissection": _ANY, "isolation": _ANY},
           ["evidence_id", "evidence_sha256", "input_truncated", "tshark_version", "dissection", "isolation"])


def tshark_binary() -> Optional[str]:
    p = os.environ.get("ARGUS_TSHARK_PATH")
    return p if p and os.access(p, os.X_OK) else shutil.which("tshark")


def tshark_version() -> Optional[str]:
    b = tshark_binary()
    if not b:
        return None
    try:
        r = run_bounded([b, "--version"], timeout_s=20, mem_mb=1024, cpu_s=10, nproc=32)
    except OSError:
        return None
    m = re.match(r"TShark \(Wireshark\) (\d+\.\d+\.\d+)", r["stdout"].decode("ascii", "replace"))
    return m.group(1) if r["exit_code"] == 0 and m else None


def argv(binary: str, path: str) -> list:
    """The ONLY command line this tool ever runs: no caller-controlled argument, name resolution off, packet count bounded."""
    out = [binary, "-r", path, "-n", "-c", "200000", "-T", "fields", "-E", "separator=/t", "-E", "occurrence=f"]
    for f in TF.FIELDS:
        out += ["-e", f]
    return out


def register_netanalysis_tools(tools: ToolRegistry, svc: Any) -> None:
    def dissect(call, p: Mapping[str, Any]) -> Mapping[str, Any]:
        b, ver = tshark_binary(), tshark_version()
        if not b or not ver:
            raise ToolFailed("tshark is not installed", code="tool_unavailable")
        _in_case(svc, call, p["evidence_id"])
        r = svc._read_for_parse_as(_actor(call), p["evidence_id"], "tshark.dissect", MAX_CAPTURE)
        with private_run(r["data"], "argus-tshark-", "capture.bin") as pr:   # 0400 copy, own HOME/TMPDIR, Landlock-confined where available
            res = run_bounded(argv(b, pr.input), timeout_s=120, max_out=4 * 1024 * 1024, mem_mb=2048, cpu_s=100, nproc=32, env_extra=pr.env,
                              confine=pr.confinement(["/etc/wireshark"]))
            res["isolation"]["input_copy_unchanged"] = pr.input_unchanged()
        if not res["isolation"]["input_copy_unchanged"]:
            raise ToolFailed("tshark modified its input copy: result discarded", code="tool_error")
        if res["timed_out"] or res["exit_code"] != 0:
            raise ToolFailed(f"tshark failed (exit {res['exit_code']}, timed_out={res['timed_out']})", code="tool_error")
        diss = TF.parse(res["stdout"].decode("utf-8", "replace"))
        diss["output_truncated"] = res["truncated"]
        return {"evidence_id": r["evidence_id"], "evidence_sha256": r["evidence_sha256"], "input_truncated": r["truncated"], "tshark_version": ver, "dissection": diss, "isolation": res["isolation"]}

    def state() -> tuple:
        v = tshark_version()
        return (AVAILABLE, f"tshark {v}") if v else (UNAVAILABLE, "tshark binary not found or not runnable")

    tools.register(ToolSpec("tshark.dissect", "TShark protocol dissection (fixed arguments)", "1.1.0",
                            "Runs the real tshark binary with a fixed field list over a private copy of the capture, bounded and without a shell; returns protocol chains, talkers, DNS names, HTTP hosts, TLS SNI and SMB protocol counts.",
                            _IN, OUT, frozenset({"network.pcap.dissect"}), _guard(dissect), permissions=frozenset({"evidence.open_for_analysis"}), evidence_params=("evidence_id",), timeout_s=150,
                            availability=state, restrictions={"reads_content": True, "network": "none", "shell": False, "execution": "bounded subprocess", "max_bytes": MAX_CAPTURE}))


class TsharkAgent(Agent):
    spec = AgentSpec("network.tshark.agent", "TShark Agent", "1.1.0", "Dissects a capture with the real tshark binary (when installed): protocol chains, talkers, DNS/HTTP/TLS names and SMB protocol counts; header-level, no payload extraction.",
                     (CapabilitySpec("network.pcap.dissect", "Protocol-level dissection of a capture by tshark", _IN, SUM_OUT, timeout_s=300),),
                     frozenset({"tool.invoke:tshark.dissect", "evidence.open_for_analysis"}))

    def __init__(self, tools: ToolRegistry) -> None:
        self._tools = tools

    def accepts(self, task: Task) -> None:
        st = self._tools.status("tshark.dissect")
        if st["status"] not in (AVAILABLE, DEGRADED):
            raise TaskRejected(f"tshark.dissect is {st['status']}: {st['detail']}", code="tool_unavailable")

    def run(self, ctx: ExecutionContext) -> Result:
        ev = ctx.inputs["evidence_id"]
        out = ctx.tools.invoke("tshark.dissect", {"evidence_id": ev}).output
        d, ref = out["dissection"], EvidenceRef(ev, out["evidence_sha256"])
        partial = out["input_truncated"] or d["truncated"] or d.get("output_truncated") or d["malformed_rows"]
        r = Result("partial" if partial else "ok", f"tshark {out['tshark_version']}: {d['packets']} packet(s), {len(d['protocol_chains'])} protocol chain(s)",
                   output={"counts": {"packets": d["packets"], "chains": len(d["protocol_chains"]), "talkers": len(d["talkers"]), "malformed_rows": d["malformed_rows"]}}, evidence_refs=[ref])
        r.observation(f"tshark {out['tshark_version']} dissected {d['packets']} packet(s)", basis=[ref],
                      data={"protocol_chains": dict(list(d["protocol_chains"].items())[:20]), "isolation": out["isolation"], "first_ts": d["first_ts"], "last_ts": d["last_ts"]})
        for t in d["talkers"][:10]:
            r.observation(f"{t['src']} -> {t['dst']}: {t['packets']} packet(s)", basis=[ref], data={"artifact": "tshark_talker", **t})
        for kind, key in (("DNS name", "dns_names"), ("HTTP host", "http_hosts"), ("TLS SNI", "tls_sni"), ("SMB protocol", "smb_protocols")):
            for name, n in list(d[key].items())[:20]:
                frame = d["first_frames"].get(key, {}).get(name)
                basis = EvidenceRef(ev, out["evidence_sha256"], f"frame {frame}") if frame else ref
                data = {"artifact": f"tshark_{key}", "name": name, "packets": n}
                if frame:
                    data.update(first_frame=frame, display_filter=f"frame.number == {frame}")
                r.observation(f"{kind} {name} seen in {n} packet(s)", basis=[basis], data=data)
        if d["malformed_rows"]:
            r.warnings.append(f"{d['malformed_rows']} tshark output row(s) did not match the expected columns and were ignored")
        r.warnings.append("NOT examined: encrypted content, stream reassembly contents, files carved from traffic; names come from tshark's dissectors (version-dependent)")
        return r
