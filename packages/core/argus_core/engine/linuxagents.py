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
from .parsers import netconns as NC
from .parsers import proclist as PL
from .parsers import utmp as UT
from .parsers.netlogs import is_public
from .results import EvidenceRef, Result
from .timeline import TimestampError
from .tools import AVAILABLE, DEGRADED, ToolRegistry, ToolSpec

MAX_TXT = 8 * 1024 * 1024
OUT = _obj({"evidence_id": _ID, "evidence_sha256": _SHA, "input_truncated": {"type": "boolean"}, "evidence_type": {"type": "string"}, "artifact": _ANY},
           ["evidence_id", "evidence_sha256", "input_truncated", "evidence_type", "artifact"])
HIGH = ("reverse_shell", "encoded_payload", "download_and_execute", "anti_forensics")
MED = ("privilege_or_account_change", "defense_evasion")


def _remote(e) -> bool:
    """A login from another machine: a non-loopback address, or a host name that is not an X display (":0"), localhost or a tmux/screen tag."""
    if e["ip"] and e["ip"] not in ("0.0.0.0", "::", "127.0.0.1", "::1"):
        return True
    h = e["host"]
    return bool(h) and not h.startswith(":") and h not in ("localhost", "127.0.0.1", "::1") and not h.startswith(("tmux(", "screen"))


def _utmp_summary(es) -> dict:
    """Computed on every record before the stored list is cut, so the rules never depend on the cut."""
    fails: dict = {}
    for e in es:
        if e["type"] == "LOGIN_PROCESS" and (e["ip"] or e["host"]):
            k = e["ip"] or e["host"]
            f = fails.setdefault(k, {"source": k, "count": 0, "users": set(), "first": e["time"], "last": e["time"], "first_index": e["index"]})
            f["count"] += 1
            f["users"].add(e["user"])
            f["last"] = e["time"]
    bursts = [{**f, "users": sorted(f["users"])[:20]} for f in fails.values() if f["count"] >= 5]
    root = [e for e in es if e["type"] == "USER_PROCESS" and e["user"] == "root" and _remote(e)]
    ext = [e for e in es if e["type"] == "USER_PROCESS" and e["ip"] and is_public(e["ip"])]
    return {"failed_bursts": sorted(bursts, key=lambda b: -b["count"])[:50], "root_remote": root[:50], "external_logins": ext[-100:],
            "users": sorted({e["user"] for e in es if e["type"] == "USER_PROCESS"})[:100]}


def NC_FLAGGED(c) -> bool:  # noqa: N802
    return bool((c["shell"] and c["external"]) or ((c["deleted_exe"] or c["memfd_exe"] or c["writable_exe"]) and (c["external"] or c["listen_all"])))


def PL_FLAGGED(e) -> bool:  # noqa: N802
    return bool(e["deleted_exe"] or e["memfd_exe"] or e["writable_exe"] or e["kthread_mimic"] or e["shell_under_service"] or e["classes"])


def register_linux_tools(tools: ToolRegistry, svc: Any) -> None:
    def lx_tool(call, p: Mapping[str, Any]) -> Mapping[str, Any]:
        _in_case(svc, call, p["evidence_id"])
        r = svc._read_for_parse_as(_actor(call), p["evidence_id"], "linux.artifacts", MAX_TXT)
        data = r["data"]
        et = classify_head(data[:2048], r["size_bytes"] if "size_bytes" in r else len(data))["evidence_type"]
        if et == "linux_auth_log":
            return {"evidence_id": r["evidence_id"], "evidence_sha256": r["evidence_sha256"], "input_truncated": r["truncated"], "evidence_type": et, "artifact": {}}
        fn = {"linux_passwd": LA.parse_passwd, "linux_crontab": LA.parse_crontab, "linux_shell_history": LA.parse_history, "process_list": PL.parse, "network_connections": NC.parse, "linux_utmp": UT.parse}.get(et)
        if fn is None:
            raise ToolFailed(f"content is not a supported Linux text artifact (classified as {et})", code="unsupported_input")
        try:
            art = fn(data) if et == "linux_utmp" else fn(data.decode("utf-8", "replace"))
        except ValueError as e:
            raise ToolFailed(str(e)[:200], code="unsupported_input")
        if et == "process_list":                       # keep the stored output bounded: every flagged record, then the most recently started others
            es = art["entries"]
            flagged = [e for e in es if PL_FLAGGED(e)]
            rest = sorted((e for e in es if not PL_FLAGGED(e)), key=lambda e: e["start_time"] or "", reverse=True)
            art["entries_total"] = len(es)
            art["entries"] = (flagged[:300] + rest)[:400]
        if et == "linux_utmp":                         # rules run on the parse; the stored list keeps logins, failures and boots first
            es = art["entries"]
            art["entries_total"] = len(es)
            art["summary"] = _utmp_summary(es)
            del art["records"]                         # same list as entries; the stored output keeps one, slimmed
            keep = ("type", "pid", "line", "user", "host", "time", "ip", "index")
            art["entries"] = [{k: e[k] for k in keep} | {"host": e["host"][:64]} for e in es if e["type"] in ("USER_PROCESS", "LOGIN_PROCESS", "BOOT_TIME")][-400:]
        if et == "network_connections":                # every flagged or external socket and every listener first, then the rest
            es = art["entries"]
            key = lambda c: (not NC_FLAGGED(c), not c["external"], c["state"] not in ("LISTEN", "UNCONN"))  # noqa: E731
            art["entries_total"] = len(es)
            art["entries"] = sorted(es, key=key)[:600]
        art["entries"] = art["entries"][:5000]
        return {"evidence_id": r["evidence_id"], "evidence_sha256": r["evidence_sha256"], "input_truncated": r["truncated"], "evidence_type": et, "artifact": art}

    tools.register(ToolSpec("linux.artifacts", "Linux text artifact parser", "1.0.0",
                            "Parses passwd-style account files, crontab files, shell history, utmp/wtmp/btmp login records and endpoint snapshots (<=8 MiB) by CONTENT; password hashes are never returned and command text is redacted. "
                            "Auth logs are recognised and handed to linux.auth_log.", _IN, OUT, frozenset({"linux.artifacts.analyze"}), _guard(lx_tool),
                            permissions=frozenset({"evidence.open_for_analysis"}), evidence_params=("evidence_id",), timeout_s=120,
                            restrictions={"reads_content": True, "network": "none", "shell": False, "max_bytes": MAX_TXT}))


class LinuxArtifactsAgent(Agent):
    spec = AgentSpec("linux.artifacts.agent", "Linux Artifacts Agent", "1.0.0",
                     "Analyses Linux auth logs, passwd-style account files, crontab files, shell history and login records (utmp/wtmp/btmp), endpoint process-list and network-connection snapshots with deterministic, referenced rules.",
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
        {"passwd": self._passwd, "crontab": self._cron, "shell_history": self._hist, "process_list": self._procs,
         "network_connections": self._conns, "utmp": self._utmp}[a["format"]](r, a, ev, sha)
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

    def _utmp(self, r, a, ev, sha):
        es, sm = a["entries"], a["summary"]
        total = a.get("entries_total", len(es))
        at = lambda i: [EvidenceRef(ev, sha, f"record {i}")]                     # noqa: E731
        r.observation(f"login records: {total} record(s) by type {a['by_type']}; users who logged in: {', '.join(sm['users'][:20]) or 'none'}",
                      basis=[EvidenceRef(ev, sha)], data={"artifact": "utmp", "by_type": a["by_type"], "users": sm["users"]})
        for b in sm["failed_bursts"]:
            r.finding(f"{b['count']} failed login record(s) from {b['source']} ({b['first']} to {b['last']})", basis=at(b["first_index"]), severity="medium",
                      confidence=0.65, detail="LOGIN_PROCESS records with a remote source are what the login stack writes to btmp for failed "
                                              f"logins: password guessing looks like this. Accounts tried: {', '.join(b['users'][:10])}.",
                      data={"rule": "utmp_failed_login_burst", "ip": b["source"], "count": b["count"], "users": b["users"], "first": b["first"], "last": b["last"]})
        for e in sm["root_remote"]:
            r.finding(f"root logged in remotely from {e['ip'] or e['host']} on {e['line']} at {e['time']}", basis=at(e["index"]), severity="medium", confidence=0.6,
                      detail="Direct remote root logins bypass per-user accountability and are disabled by most hardening baselines; some "
                             "administrators still use them.", data={"rule": "utmp_root_remote_login", "ip": e["ip"] or e["host"], "line": e["line"], "when": e["time"]})
        for e in sm["external_logins"]:
            r.observation(f"{e['user']} logged in from external address {e['ip']} on {e['line']} at {e['time']}", basis=at(e["index"]),
                          data={"artifact": "login", "ip": e["ip"], "user": e["user"], "line": e["line"], "when": e["time"]})
        for z in a["zeroed_runs"]:
            r.finding(f"{z['records']} zeroed login record(s) between valid records (records {z['from_index']}-{z['to_index']})",
                      basis=at(z["from_index"]), severity="medium", confidence=0.5,
                      detail="Log-wiping tools remove entries by overwriting them with zeros; utmp itself does not leave zero records between "
                             "valid ones in normal operation, although a crash during a write can.",
                      data={"rule": "utmp_zeroed_records", "records": z["records"], "from_index": z["from_index"], "to_index": z["to_index"]})
        for t in a["time_reversals"]:
            r.finding(f"Login record {t['index']} is {t['seconds_back'] // 3600} hour(s) older than the record before it", basis=at(t["index"]),
                      severity="medium", confidence=0.4,
                      detail=f"Record time {t['time']} after {t['previous_time']}. Records are appended in time order; an older one after newer ones "
                             "suggests insertion or editing, or an unrecorded clock change.",
                      data={"rule": "utmp_time_reversal", "index": t["index"], "time": t["time"], "previous_time": t["previous_time"]})
        kinds = {"USER_PROCESS": ("linux.login", "login"), "LOGIN_PROCESS": ("linux.failed_login", "failed login"), "BOOT_TIME": ("linux.boot", "system boot")}
        for e in es[-500:]:
            k = kinds.get(e["type"])
            if k:
                try:
                    r.timeline_event(k[0], f"{k[1]}: {e['user'] or '-'} on {e['line'] or '-'} from {e['ip'] or e['host'] or 'local'}"[:200], e["time"], ts_kind="iso",
                                     basis=at(e["index"]), source_field="utmp ut_tv", data={"user": e["user"], "ip": e["ip"], "line": e["line"]})
                except (ValidationError, TimestampError):
                    pass
        if a["malformed"]:
            r.warnings.append(f"{a['malformed']} record(s) did not fit the utmp layout and were skipped")
        if a["trailing_bytes"]:
            r.warnings.append(f"{a['trailing_bytes']} trailing byte(s) do not form a whole record")
        r.warnings.append("The file name is not known: which of utmp, wtmp or btmp this is follows from its records. Records can be edited by root; "
                          "the layout assumed is glibc x86-64/aarch64 (384-byte records)")

    def _conns(self, r, a, ev, sha):
        es = a["entries"]
        total = a.get("entries_total", len(es))
        listen = [c for c in es if c["state"] in ("LISTEN", "UNCONN") and c["remote_port"] == 0]
        ext = [c for c in es if c["external"] and c["state"] not in ("LISTEN", "UNCONN")]
        r.observation(f"network snapshot of {a['host'] or 'an unnamed host'} taken {a['taken_at'] or 'at an unknown time'}: {total} socket(s), "
                      f"{len(listen)} listening, {len(ext)} with an external peer", basis=[EvidenceRef(ev, sha)],
                      data={"artifact": "network_connections", "host": a["host"], "taken_at": a["taken_at"], "sockets": total, "unowned": a["unowned"]})
        loc = lambda c: [EvidenceRef(ev, sha, f"{c['proto']} {c['local_ip']}:{c['local_port']} -> {c['remote_ip']}:{c['remote_port']}")]  # noqa: E731
        own = lambda c: f"PID {c['pid']} ({c['base']})" if c["pid"] is not None else "an unknown process"            # noqa: E731
        for c in listen[:100]:
            r.observation(f"{c['proto']} listener on {c['local_ip']}:{c['local_port']} owned by {own(c)}", basis=loc(c),
                          data={"artifact": "listener", "proto": c["proto"], "local_ip": c["local_ip"], "port": c["local_port"], "pid": c["pid"], "exe": c["exe"]})
        for c in ext[:300]:
            r.observation(f"{c['proto']} {c['state']} {c['local_ip']}:{c['local_port']} -> {c['remote_ip']}:{c['remote_port']} by {own(c)}", basis=loc(c),
                          data={"artifact": "connection", "ip": c["remote_ip"], "remote_port": c["remote_port"], "state": c["state"], "pid": c["pid"], "exe": c["exe"]})
        for c in es:
            if c["shell"] and c["external"] and c["state"] not in ("LISTEN", "UNCONN"):
                r.finding(f"Shell or relay {own(c)} has a connection to external address {c['remote_ip']}:{c['remote_port']}", basis=loc(c), severity="high",
                          confidence=0.6, detail="A shell (or nc/socat) holding a network connection to an outside address is the shape of a reverse "
                                                 "shell; an administrator's interactive session forwarded this way looks the same.",
                          data={"rule": "net_shell_external_connection", "ip": c["remote_ip"], "remote_port": c["remote_port"], "pid": c["pid"], "exe": c["exe"]})
            if (c["deleted_exe"] or c["memfd_exe"] or c["writable_exe"]) and (c["external"] or c["listen_all"]):
                how = "deleted" if c["deleted_exe"] else "in-memory (memfd)" if c["memfd_exe"] else "world-writable-directory"
                what = f"listens on all interfaces (port {c['local_port']})" if c["listen_all"] else f"talks to {c['remote_ip']}:{c['remote_port']}"
                r.finding(f"Process {own(c)} with a {how} executable {what}", basis=loc(c), severity="high" if c["memfd_exe"] else "medium", confidence=0.6,
                          detail=f"Executable: {c['exe'][:200]}. Network access by a program that has no stable file on disk, or runs from /tmp-like "
                                 "directories, is typical of implants; upgraded services and test builds also appear this way.",
                          data={"rule": "net_suspicious_executable_socket", "ip": c["remote_ip"] if c["external"] else None, "port": c["local_port"],
                                "pid": c["pid"], "exe": c["exe"], "listen_all": c["listen_all"]})
        if a["unowned"]:
            r.warnings.append(f"{a['unowned']} socket(s) have no known owner (the agent could not read the process's fd links, or the socket "
                              "was closing); owner-based rules did not see them")
        if total > len(es):
            r.warnings.append(f"{total - len(es)} unremarkable socket(s) are not listed individually")
        r.warnings.append("A point-in-time snapshot from /proc/net of the agent's network namespace: short connections and other namespaces "
                          "(containers) are not included, and a kernel rootkit can hide sockets")

    def _procs(self, r, a, ev, sha):
        es = a["entries"]
        total = a.get("entries_total", len(es))
        r.observation(f"process list of {a['host'] or 'an unnamed host'} taken {a['taken_at'] or 'at an unknown time'}: {total} process(es)", basis=[EvidenceRef(ev, sha)],
                      data={"artifact": "process_list", "host": a["host"], "taken_at": a["taken_at"], "boot_time": a["boot_time"], "kernel": a["kernel"],
                            "processes": total, "unreadable_exe": a["unreadable_exe"], "euid": a["euid"]})
        loc = lambda e: [EvidenceRef(ev, sha, f"pid {e['pid']}")]            # noqa: E731
        ident = lambda e: {"pid": e["pid"], "ppid": e["ppid"], "uid": e["uid"], "exe": e["exe"], "name": e["base"], "start_time": e["start_time"]}  # noqa: E731
        for e in es:
            what = f"PID {e['pid']} ({e['base']}, user {e['uid']})"
            cmd = f" Command line (redacted): {e['cmdline']}" if e["cmdline"] else ""
            if e["memfd_exe"]:
                r.finding(f"{what} runs from an anonymous memory file ({e['exe'][:80]})", basis=loc(e), severity="high", confidence=0.6,
                          detail="The executable has no path on disk, a technique used by fileless malware. Container runtimes (runc) and some packers "
                                 "also execute from memfd." + cmd, data={"rule": "proc_memfd_executable", **ident(e)})
            elif e["deleted_exe"]:
                r.finding(f"{what} runs an executable that was deleted after it started", basis=loc(e), severity="medium", confidence=0.55,
                          detail=f"exe link: {e['exe'][:200]}. Malware often deletes its file after starting; a package upgrade that replaced a running "
                                 "binary looks the same." + cmd, data={"rule": "proc_deleted_executable", **ident(e)})
            if e["writable_exe"]:
                r.finding(f"{what} runs from a world-writable directory ({e['exe'][:120]})", basis=loc(e), severity="medium", confidence=0.6,
                          detail="Programs are rarely installed under /tmp, /var/tmp or /dev/shm; dropped tools often are. Build and test jobs also run "
                                 "from such places." + cmd, data={"rule": "proc_world_writable_executable", **ident(e)})
            if e["kthread_mimic"]:
                r.finding(f"{what} has a kernel-thread-like name but a user-space parent (PPID {e['ppid']})", basis=loc(e), severity="medium", confidence=0.65,
                          detail="Kernel threads are children of kthreadd (PID 2). A bracketed argv[0] on another process is a known way to hide in "
                                 "process listings." + cmd, data={"rule": "proc_kernel_thread_masquerade", **ident(e)})
            if e["shell_under_service"]:
                r.finding(f"{what} is a shell or relay started by the service process '{e['parent_name']}' (PPID {e['ppid']})", basis=loc(e), severity="medium",
                          confidence=0.55, detail="A shell spawned by a web, database or mail server is a typical sign of exploitation (web shell, "
                                                  "injection); some applications run helper scripts this way." + cmd,
                          data={"rule": "proc_shell_under_service", "parent": e["parent_name"], **ident(e)})
            if e["classes"]:
                hi = [c for c in e["classes"] if c in HIGH]
                r.finding(f"{what} command line matches {', '.join(e['classes'])}", basis=loc(e), severity="high" if hi else "medium", confidence=0.7,
                          detail="Pattern match on the recorded command line, shared with the shell-history rules; the command was not run here." + cmd,
                          data={"rule": "proc_suspicious_cmdline", "classes": e["classes"], "ips": e["ips"], **ident(e)})
        n = 0
        for e in sorted(es, key=lambda e: (not PL_FLAGGED(e), e["start_time"] or ""), reverse=False):
            if e["start_time"] and n < 500:
                try:
                    r.timeline_event("proc.start", f"process started: PID {e['pid']} {e['base']}"[:200], e["start_time"], ts_kind="iso", basis=loc(e),
                                     source_field="boot time + /proc/<pid>/stat starttime", data={"pid": e["pid"], "exe": e["exe"], "flagged": PL_FLAGGED(e)})
                    n += 1
                except (ValidationError, TimestampError):
                    pass
        if a["euid"] not in (0, None) or a["unreadable_exe"]:
            r.warnings.append(f"{a['unreadable_exe']} process(es) have an unreadable executable link (the agent ran without root or the process "
                              "is protected); rules that need the executable path did not see them")
        if total > len(es):
            r.warnings.append(f"{total - len(es)} unflagged process(es) are not listed individually (only flagged and the most recently started are kept)")
        if a["truncated"]:
            r.warnings.append("the snapshot itself was truncated by the agent's process limit")
        r.warnings.append("A point-in-time snapshot from /proc: short-lived processes are missed, and a kernel rootkit can hide processes from it")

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
