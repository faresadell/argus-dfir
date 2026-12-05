"""Linux text-artifact specialist: auth log (delegated to the existing auth-log agent), passwd-style account files, crontab files and shell history.
One in-process tool over the bounded analysis gate; findings come only from literal lines and carry the line numbers. Hash values and secrets are never copied into results."""
from __future__ import annotations

from typing import Any, Mapping

from ..errors import ValidationError
from .agents import Agent, AgentSpec, CapabilitySpec
from .builtin import _ID, _SHA, _actor, _guard, _in_case, _obj
from .classify import classify_head
from .contracts import ExecutionContext, Task, TaskRejected, ToolFailed
from .forensics import _ANY, _IN, SUM_OUT, AuthLogAgent
from .parsers import linuxart as LA
from .results import EvidenceRef, Result
from .tools import AVAILABLE, DEGRADED, ToolRegistry, ToolSpec

MAX_TXT = 8 * 1024 * 1024
OUT = _obj({"evidence_id": _ID, "evidence_sha256": _SHA, "input_truncated": {"type": "boolean"}, "evidence_type": {"type": "string"}, "artifact": _ANY},
           ["evidence_id", "evidence_sha256", "input_truncated", "evidence_type", "artifact"])
HIGH = ("reverse_shell", "encoded_payload", "download_and_execute", "anti_forensics")
MED = ("privilege_or_account_change", "defense_evasion")


def register_linux_tools(tools: ToolRegistry, svc: Any) -> None:
    def lx_tool(call, p: Mapping[str, Any]) -> Mapping[str, Any]:
        _in_case(svc, call, p["evidence_id"])
        r = svc._read_for_parse_as(_actor(call), p["evidence_id"], "linux.artifacts", MAX_TXT)
        data = r["data"]
        et = classify_head(data[:2048], r["size_bytes"] if "size_bytes" in r else len(data))["evidence_type"]
        if et == "linux_auth_log":
            return {"evidence_id": r["evidence_id"], "evidence_sha256": r["evidence_sha256"], "input_truncated": r["truncated"], "evidence_type": et, "artifact": {}}
        fn = {"linux_passwd": LA.parse_passwd, "linux_crontab": LA.parse_crontab, "linux_shell_history": LA.parse_history}.get(et)
        if fn is None:
            raise ToolFailed(f"content is not a supported Linux text artifact (classified as {et})", code="unsupported_input")
        try:
            art = fn(data.decode("utf-8", "replace"))
        except ValueError as e:
            raise ToolFailed(str(e)[:200], code="unsupported_input")
        art["entries"] = art["entries"][:5000]
        return {"evidence_id": r["evidence_id"], "evidence_sha256": r["evidence_sha256"], "input_truncated": r["truncated"], "evidence_type": et, "artifact": art}

    tools.register(ToolSpec("linux.artifacts", "Linux text artifact parser", "1.0.0",
                            "Parses passwd-style account files, crontab files and shell history (<=8 MiB) by CONTENT; password hashes are never returned and command text is redacted. "
                            "Auth logs are recognised and handed to linux.auth_log.", _IN, OUT, frozenset({"linux.artifacts.analyze"}), _guard(lx_tool),
                            permissions=frozenset({"evidence.open_for_analysis"}), evidence_params=("evidence_id",), timeout_s=120,
                            restrictions={"reads_content": True, "network": "none", "shell": False, "max_bytes": MAX_TXT}))


class LinuxArtifactsAgent(Agent):
    spec = AgentSpec("linux.artifacts.agent", "Linux Artifacts Agent", "1.0.0",
                     "Analyses Linux auth logs, passwd-style account files, crontab files and shell history with deterministic, line-referenced rules.",
                     (CapabilitySpec("linux.artifacts.analyze", "Linux account, persistence, shell-history and auth-log indicators", _IN, SUM_OUT, timeout_s=180),),
                     frozenset({"tool.invoke:linux.artifacts", "tool.invoke:linux.auth_log", "evidence.open_for_analysis"}))

    def __init__(self, tools: ToolRegistry) -> None:
        self._tools = tools

    def accepts(self, task: Task) -> None:
        st = self._tools.status("linux.artifacts")
        if st["status"] not in (AVAILABLE, DEGRADED):
            raise TaskRejected(f"linux.artifacts is {st['status']}: {st['detail']}", code="tool_unavailable")

    def run(self, ctx: ExecutionContext) -> Result:
        ev = ctx.inputs["evidence_id"]
        out = ctx.tools.invoke("linux.artifacts", {"evidence_id": ev}).output
        if out["evidence_type"] == "linux_auth_log":
            return AuthLogAgent(self._tools).run(ctx)
        a, sha = out["artifact"], out["evidence_sha256"]
        ref = EvidenceRef(ev, sha)
        r = Result("partial" if out["input_truncated"] else "ok", f"{a['format']}: {len(a['entries'])} entr(y/ies)", output={"counts": {"entries": len(a["entries"]), "unmatched": a["unmatched_lines"]}},
                   evidence_refs=[ref])
        {"passwd": self._passwd, "crontab": self._cron, "shell_history": self._hist}[a["format"]](r, a, ev, sha)
        if a["unmatched_lines"]:
            r.warnings.append(f"{a['unmatched_lines']} line(s) did not match the format and were not interpreted")
        if out["input_truncated"]:
            r.warnings.append("the file was larger than the analysis limit: results cover only the part read")
        return r

    @staticmethod
    def _span(lst):
        from datetime import datetime, timezone
        ts = [x["epoch"] for x in lst if x["epoch"]]
        f = lambda t: datetime.fromtimestamp(t, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")   # noqa: E731
        return {"first_ts": f(min(ts)), "last_ts": f(max(ts))} if ts else {}

    @staticmethod
    def _at(ev, sha, line):
        return [EvidenceRef(ev, sha, f"line {line}")]

    def _passwd(self, r, a, ev, sha):
        es = a["entries"]
        r.observation(f"passwd-style file: {len(es)} account(s)", basis=[EvidenceRef(ev, sha)], data={"uids": sorted({e['uid'] for e in es})[:50], "login_shells": sorted({e['shell'] for e in es})[:20]})
        for e in es:
            if e["uid"] == 0 and e["user"] != "root":
                r.finding(f"Account '{e['user']}' has UID 0 (root-equivalent)", basis=self._at(ev, sha, e["line"]), severity="high", confidence=0.95,
                          detail="A non-root name with UID 0 grants full privileges; whether it is authorised is not determinable from this file.", data={"rule": "passwd_extra_uid0", "user": e["user"], "line": e["line"]})
            if e["inline_hash"]:
                r.finding(f"Account '{e['user']}' stores a password field directly in the account file", basis=self._at(ev, sha, e["line"]), severity="medium", confidence=0.9,
                          detail="Password material belongs in the shadow file. The value is not reproduced here.", data={"rule": "passwd_inline_hash", "user": e["user"], "line": e["line"]})
            if any(e["home"].startswith(w.rstrip("/")) for w in LA.WRITABLE):
                r.finding(f"Account '{e['user']}' has a home directory in a world-writable location ({e['home']})", basis=self._at(ev, sha, e["line"]), severity="medium", confidence=0.85,
                          detail="Unusual for a legitimate account; common for service or throwaway accounts.", data={"rule": "passwd_odd_home", "user": e["user"], "home": e["home"], "line": e["line"]})
            elif 0 < e["uid"] < 1000 and e["shell"] in ("/bin/bash", "/bin/sh", "/bin/zsh", "/usr/bin/bash", "/bin/dash"):
                r.finding(f"System-range account '{e['user']}' (UID {e['uid']}) has an interactive shell", basis=self._at(ev, sha, e["line"]), severity="low", confidence=0.7,
                          detail="System accounts normally use nologin/false.", data={"rule": "passwd_system_shell", "user": e["user"], "shell": e["shell"], "line": e["line"]})

    def _cron(self, r, a, ev, sha):
        es = a["entries"]
        r.observation(f"crontab: {len(es)} job(s), {a['env_lines']} environment line(s)", basis=[EvidenceRef(ev, sha)], data={"reboot_jobs": sum(1 for e in es if e["at_reboot"])})
        n = 0
        for e in es:
            hi = [c for c in e["classes"] if c in HIGH]
            if not (e["classes"] or e["writable_path"]) or n >= 25:
                continue
            n += 1
            sev = "high" if hi else "medium"
            r.finding(f"Cron job at line {e['line']} runs {'a suspicious command pattern (' + ', '.join(e['classes']) + ')' if e['classes'] else 'from a world-writable path'}",
                      basis=self._at(ev, sha, e["line"]), severity=sev, confidence=0.8,
                      detail=f"Schedule '{e['schedule']}', command (redacted): {e['command']}. Pattern match on the text; the command was not run.",
                      data={"rule": "cron_suspicious_command", "ips": e["ips"], "classes": e["classes"], "writable_path": e["writable_path"], "line": e["line"], "at_reboot": e["at_reboot"]})

    def _hist(self, r, a, ev, sha):
        es = a["entries"]
        r.observation(f"shell history: {len(es)} command(s), {a['timestamped']} with a recorded time", basis=[EvidenceRef(ev, sha)],
                      data={"note": "times exist only when the shell recorded them (HISTTIMEFORMAT / EXTENDED_HISTORY)"})
        by: dict = {}
        for e in es:
            for c in e["classes"]:
                by.setdefault(c, []).append(e)
        for c, lst in sorted(by.items()):
            sev = "high" if c in HIGH else "medium" if c in MED else "low"
            r.finding(f"Shell history contains {len(lst)} command(s) matching '{c}'", basis=[EvidenceRef(ev, sha, f"lines {lst[0]['line']}-{lst[-1]['line']}")], severity=sev, confidence=0.75,
                      detail="First match (redacted): " + lst[0]["command"] + ". Pattern matching on recorded text: history can be edited and does not prove execution succeeded.",
                      data={"rule": "history_" + c, "ips": sorted({i for x in lst for i in x["ips"]})[:5], **self._span(lst), "count": len(lst), "first_line": lst[0]["line"], "last_line": lst[-1]["line"], "lines": [x["line"] for x in lst[:20]]})
        n = 0
        for e in es:
            if e["classes"] and e["epoch"] and n < 100:
                try:
                    r.timeline_event("linux.history_command", f"shell command ({', '.join(e['classes'])}): {e['command'][:80]}", e["epoch"], ts_kind="epoch_seconds",
                                     basis=self._at(ev, sha, e["line"]), source_field=f"history:line:{e['line']}", data={"classes": e["classes"]})
                    n += 1
                except ValidationError:
                    pass
