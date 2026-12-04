"""Adapters for two Mandiant FLARE tools (Apache-2.0), run as SEPARATE, operator-installed programs (never imported, never linked):

* `capa.analyze` - capa identifies capabilities in PE/ELF/.NET files by static disassembly (vivisect) and a rule set, and maps them to
  MITRE ATT&CK and the Malware Behavior Catalog (MBC). NOTHING is executed or emulated.
* `floss.strings` - FLOSS extracts strings. By default only STATIC strings are extracted (no emulation). Stack, tight and decoded strings need
  FLOSS's emulator (vivisect, pure Python: the sample's code is interpreted, never run natively, and no system call reaches the host). That mode
  is OFF unless the deployment sets ARGUS_FLOSS_EMULATION=1, and every result records which mode ran.

Both run through `sandboxed.run_bounded` over a private 0400 copy of the bytes in a per-run 0700 directory (no shell, scrubbed env, rlimits,
timeout, private network namespace where available, Landlock filesystem/TCP confinement where available; the actual profile is recorded) and their raw JSON is reduced to a bounded summary. The capa rule set and FLIRT signatures are fixed by the deployment
(ARGUS_CAPA_RULES / ARGUS_CAPA_SIGS); their tree hashes are recorded in every result. Callers cannot pass arguments, rules or paths."""
from __future__ import annotations

import functools
import hashlib
import ipaddress
import json
import os
import re
import shutil
from pathlib import Path
from typing import Any, Mapping, Optional

from .builtin import _ID, _SHA, _actor, _guard, _in_case, _obj
from .contracts import ToolFailed
from .forensics import _ANY, _IN
from .sandboxed import private_run, run_bounded
from .tools import AVAILABLE, MISSING_DEPENDENCY, UNAVAILABLE, ToolSpec

MAX_BYTES = 32 * 1024 * 1024
MAX_RAW_OUT = 48 * 1024 * 1024            # raw tool JSON accepted from the subprocess (it is summarised before it leaves this module)
MAX_RULES = 300
MAX_STRINGS = 200
MAX_STRING_LEN = 256
MIN_STRING_LEN = 6
CAPA_TIMEOUT_S = 400
FLOSS_TIMEOUT_S = 300
CAPA_UNSUPPORTED_EXIT = 16                 # capa: "input file does not appear to be a supported file"

CAPA_OUT = _obj({"evidence_id": _ID, "evidence_sha256": _SHA, "input_truncated": {"type": "boolean"}, "capa_version": {"type": "string"}, "rules_sha256": _SHA,
                 "rules_count": {"type": "integer"}, "sigs_sha256": {"type": ["string", "null"]}, "format": {"type": "string"}, "arch": {"type": "string"},
                 "os": {"type": "string"}, "capabilities": {"type": "array"}, "capabilities_total": {"type": "integer"}, "isolation": _ANY},
                ["evidence_id", "evidence_sha256", "input_truncated", "capa_version", "rules_sha256", "rules_count", "format", "capabilities", "capabilities_total", "isolation"])
FLOSS_OUT = _obj({"evidence_id": _ID, "evidence_sha256": _SHA, "input_truncated": {"type": "boolean"}, "floss_version": {"type": "string"},
                  "mode": {"enum": ["static", "static+emulation"]}, "counts": _ANY, "recovered": _ANY, "indicators": _ANY, "language": {"type": ["string", "null"]},
                  "isolation": _ANY},
                 ["evidence_id", "evidence_sha256", "input_truncated", "floss_version", "mode", "counts", "recovered", "indicators", "isolation"])

_VER = re.compile(r"^(?:capa|floss)\s+v?(\d+\.\d+\.\d+[\w.+-]*)\s*$")
_URL = re.compile(r"\b(?:https?|ftp)://[A-Za-z0-9.-]{1,253}(?::\d{1,5})?(?:/[^\s\"'<>]{0,200})?", re.I)
_IPV4 = re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])")


def _binary(env: str, name: str) -> Optional[str]:
    p = os.environ.get(env)
    if p:
        return p if os.access(p, os.X_OK) else None
    return shutil.which(name)


@functools.lru_cache(maxsize=8)
def _version_of(path: str, mtime_ns: int) -> Optional[str]:      # cached per binary path + mtime: these interpreters take ~1 s to start
    try:
        r = run_bounded([path, "--version"], timeout_s=30, mem_mb=1024, cpu_s=20, nproc=16)
    except OSError:
        return None
    m = _VER.match(r["stdout"].decode("ascii", "replace").strip())
    return m.group(1) if r["exit_code"] == 0 and m else None


def version(env: str, name: str) -> Optional[str]:
    b = _binary(env, name)
    if not b:
        return None
    try:
        return _version_of(b, os.stat(b).st_mtime_ns)
    except OSError:
        return None


def tree_sha256(root: Path, suffixes: tuple) -> tuple:
    """(hex digest, file count) over the sorted relative paths and content hashes of the files with `suffixes` under `root`. Symlinks are not
    followed. The same function verifies an installed rule set against the pinned value (scripts/install_flare_tools.py)."""
    h, n = hashlib.sha256(), 0
    for p in sorted(x for x in root.rglob("*") if x.is_file() and not x.is_symlink() and x.suffix in suffixes):
        h.update(p.relative_to(root).as_posix().encode() + b"\0" + hashlib.sha256(p.read_bytes()).hexdigest().encode() + b"\n")
        n += 1
    return h.hexdigest(), n


def capa_paths() -> tuple:
    r, s = os.environ.get("ARGUS_CAPA_RULES"), os.environ.get("ARGUS_CAPA_SIGS")
    return (Path(r) if r else None), (Path(s) if s else None)


def floss_emulation_enabled() -> bool:
    return os.environ.get("ARGUS_FLOSS_EMULATION") == "1"


def capa_state() -> tuple:
    v = version("ARGUS_CAPA_PATH", "capa")
    if v is None:
        return UNAVAILABLE, "capa not found or not runnable (set ARGUS_CAPA_PATH or install it; scripts/install_flare_tools.py)"
    rules, sigs = capa_paths()
    if rules is None or not rules.is_dir():
        return MISSING_DEPENDENCY, "capa rule set missing: ARGUS_CAPA_RULES must name the installed capa-rules directory"
    if sigs is None or not sigs.is_dir():
        return MISSING_DEPENDENCY, "capa FLIRT signatures missing: ARGUS_CAPA_SIGS must name the installed sigs directory (needed for PE input)"
    return AVAILABLE, f"capa {v}"


def floss_state() -> tuple:
    v = version("ARGUS_FLOSS_PATH", "floss")
    if v is None:
        return UNAVAILABLE, "floss not found or not runnable (set ARGUS_FLOSS_PATH or install it; scripts/install_flare_tools.py)"
    return AVAILABLE, f"floss {v} ({'static strings + emulated decoding' if floss_emulation_enabled() else 'static strings only; emulation disabled by policy'})"


def _ids(entries: Any) -> list:
    return sorted({str(e.get("id")) for e in entries or () if isinstance(e, Mapping) and e.get("id")})


def summarise_capa(doc: Mapping[str, Any]) -> dict:
    """capa JSON -> bounded summary. Library rules and sub-scope helper rules are dropped (capa's own renderer hides them too). Match locations are
    reported as hex addresses (at most 5 per rule); the match trees are not kept."""
    a = doc.get("meta", {}).get("analysis", {})
    caps = []
    for name, r in sorted(doc.get("rules", {}).items()):
        m = r.get("meta", {})
        if m.get("lib") or m.get("is_subscope_rule"):
            continue
        addrs = []
        for loc in r.get("matches", [])[:5]:
            x = loc[0] if isinstance(loc, list) and loc else None
            if isinstance(x, Mapping) and isinstance(x.get("value"), int):
                addrs.append(f"0x{x['value']:x}")
        caps.append({"name": str(name)[:200], "namespace": str(m.get("namespace") or "")[:200], "attack": _ids(m.get("attack")), "mbc": _ids(m.get("mbc")),
                     "attack_names": sorted({f"{e.get('tactic', '')}::{e.get('technique', '')}" for e in m.get("attack") or () if isinstance(e, Mapping)})[:8],
                     "matches": len(r.get("matches", [])), "addresses": addrs})
    return {"format": str(a.get("format", "")), "arch": str(a.get("arch", "")), "os": str(a.get("os", "")), "capabilities": caps[:MAX_RULES], "capabilities_total": len(caps)}


def _indicators(strings: list) -> dict:
    """Network indicators literally present in extracted strings (no resolution, no lookups). Private, loopback and documentation-range addresses are
    kept: they matter for correlation inside a case; reserved/unspecified ones are dropped."""
    urls, ips, hosts = set(), set(), set()
    for s in strings:
        for u in _URL.findall(s):
            urls.add(u[:300])
            h = re.sub(r"^[a-z]+://", "", u, flags=re.I).split("/")[0].split(":")[0].lower()
            if not _IPV4.fullmatch(h) and "." in h:
                hosts.add(h)
        for ip in _IPV4.findall(s):
            try:
                a = ipaddress.ip_address(ip)
            except ValueError:
                continue
            if not (a.is_unspecified or a.is_multicast or str(a).startswith("255.")) and ip.count(".") == 3:
                ips.add(ip)
    return {"urls": sorted(urls)[:100], "ips": sorted(ips)[:100], "hosts": sorted(hosts)[:100]}


def summarise_floss(doc: Mapping[str, Any]) -> dict:
    st = doc.get("strings", {})
    counts = {k: len(v) for k, v in st.items() if isinstance(v, list)}
    rec = {}
    for k in ("stack_strings", "tight_strings", "decoded_strings"):
        rec[k] = [{"string": str(x.get("string", ""))[:MAX_STRING_LEN], **({"function": f"0x{x['function']:x}"} if isinstance(x.get("function"), int) else {})}
                  for x in st.get(k, [])[:MAX_STRINGS] if isinstance(x, Mapping)]
    every = [str(x.get("string", "")) for v in st.values() if isinstance(v, list) for x in v if isinstance(x, Mapping)]
    md = doc.get("metadata", {})
    return {"counts": counts, "recovered": rec, "indicators": _indicators(every), "language": md.get("language") or None}


def _tool_root(binary: str) -> str:
    """Directory tree the tool needs to read: the virtualenv (or prefix) holding bin/<tool>."""
    return str(Path(binary).absolute().parent.parent)


def _prefix_of(exe: Path) -> "str | None":
    """Installation prefix of an executable (<prefix>/bin/<exe>, symlinks resolved). Refuses '/' and one-level prefixes, so a grant can never widen
    to the whole filesystem or a top-level directory such as /home."""
    try:
        real = exe.resolve(strict=True)
    except OSError:
        return None
    pre = real.parent.parent
    return str(pre) if len(pre.parts) >= 3 else None


def _tool_read_roots(binary: str) -> list:
    """Read-only roots a tool needs besides the system paths: its own tree, plus the tree of the interpreter that runs it. A Python entry point
    names its interpreter in the shebang, and a virtualenv's bin/python links to a base installation that may live outside /usr (pyenv, /opt,
    CI tool caches). Without it Landlock (correctly) refuses to execute the interpreter and the tool cannot start."""
    roots = [_tool_root(binary)]
    cands = [Path(binary).absolute().parent / "python3", Path(binary).absolute().parent / "python"]
    try:
        with open(binary, "rb") as f:
            head = f.read(256)
        if head.startswith(b"#!"):
            first = head[2:].split(b"\n", 1)[0].strip().split()
            if first and os.path.basename(first[0]) == b"env" and len(first) > 1:
                found = shutil.which(os.fsdecode(first[1]))
                if found:
                    cands.insert(0, Path(found))
            elif first:
                cands.insert(0, Path(os.fsdecode(first[0])))
    except OSError:
        pass
    for c in cands:
        if c.is_absolute() and c.exists():
            pre = _prefix_of(c)
            if pre and pre not in roots:
                roots.append(pre)
    return roots


def _run_on_copy(data: bytes, prefix: str, argv_for, binary: str, extra_read: list, **kw) -> dict:
    """Private run directory (0400 input copy, own HOME/TMPDIR), Landlock-confined where available: read the system, the tool's own tree and the
    deployment's rule paths; write only the run's home/tmp/out. The input copy's hash is checked afterwards and recorded."""
    with private_run(data, prefix) as pr:
        res = run_bounded(argv_for(pr.input), env_extra=pr.env, max_out=MAX_RAW_OUT, confine=pr.confinement([*_tool_read_roots(binary), *extra_read]), **kw)
        res["isolation"]["input_copy_unchanged"] = pr.input_unchanged()
        res["isolation"]["private_dirs"] = "per-run 0700 directory with its own HOME and TMPDIR; input is a 0400 copy (the evidence itself is never exposed)"
        return res


def _check_input(res: dict, tool: str) -> None:
    if not res["isolation"].get("input_copy_unchanged", True):
        raise ToolFailed(f"{tool} modified its input copy: result discarded (the evidence itself was never exposed)", code="tool_error")


def _json_or_fail(res: dict, tool: str) -> dict:
    if res["truncated"]:
        raise ToolFailed(f"{tool} output exceeded {MAX_RAW_OUT} bytes; not parsed", code="tool_error")
    try:
        return json.loads(res["stdout"])
    except ValueError:
        raise ToolFailed(f"{tool} produced output that is not JSON", code="tool_error")


def register_flare_tools(tools: Any, svc: Any) -> None:
    def capa_tool(call, p: Mapping[str, Any]) -> Mapping[str, Any]:
        st, detail = capa_state()
        if st != AVAILABLE:
            raise ToolFailed(detail, code="tool_unavailable")
        b, ver = _binary("ARGUS_CAPA_PATH", "capa"), version("ARGUS_CAPA_PATH", "capa")
        rules, sigs = capa_paths()
        _in_case(svc, call, p["evidence_id"])
        rules_sha, n_rules = tree_sha256(rules, (".yml", ".yaml"))
        sigs_sha, _ = tree_sha256(sigs, (".sig", ".pat"))
        r = svc._read_for_parse_as(_actor(call), p["evidence_id"], "capa.analyze", MAX_BYTES)
        res = _run_on_copy(r["data"], "argus-capa-", lambda t: [b, "-j", "-q", "-r", str(rules), "-s", str(sigs), "--", t], b, [str(rules), str(sigs)],
                           timeout_s=CAPA_TIMEOUT_S, mem_mb=4096, cpu_s=400, nproc=32, fsize_mb=64)
        _check_input(res, "capa")
        if res["timed_out"]:
            raise ToolFailed("capa timed out", code="tool_error")
        if res["exit_code"] == CAPA_UNSUPPORTED_EXIT:
            raise ToolFailed("capa: input is not a supported executable format", code="unsupported_input")
        if res["exit_code"] != 0:
            raise ToolFailed(f"capa failed (exit {res['exit_code']}): {res['stderr'].decode('utf-8', 'replace')[-200:]}", code="tool_error")
        s = summarise_capa(_json_or_fail(res, "capa"))
        return {"evidence_id": r["evidence_id"], "evidence_sha256": r["evidence_sha256"], "input_truncated": r["truncated"], "capa_version": ver, "rules_sha256": rules_sha,
                "rules_count": n_rules, "sigs_sha256": sigs_sha, **s, "isolation": res["isolation"]}

    def floss_tool(call, p: Mapping[str, Any]) -> Mapping[str, Any]:
        st, detail = floss_state()
        if st != AVAILABLE:
            raise ToolFailed(detail, code="tool_unavailable")
        b, ver = _binary("ARGUS_FLOSS_PATH", "floss"), version("ARGUS_FLOSS_PATH", "floss")
        emu = floss_emulation_enabled()
        _in_case(svc, call, p["evidence_id"])
        r = svc._read_for_parse_as(_actor(call), p["evidence_id"], "floss.strings", MAX_BYTES)
        mode = [] if emu else ["--only", "static"]
        res = _run_on_copy(r["data"], "argus-floss-", lambda t: [b, "-j", "-q", "-n", str(MIN_STRING_LEN), *mode, "--", t], b, [],
                           timeout_s=FLOSS_TIMEOUT_S, mem_mb=4096, cpu_s=300, nproc=32, fsize_mb=16)
        _check_input(res, "floss")
        if res["timed_out"]:
            raise ToolFailed("floss timed out", code="tool_error")
        if res["exit_code"] != 0:
            err = res["stderr"].decode("utf-8", "replace")
            if "supports the following formats" in err:
                raise ToolFailed("floss: input is not a PE or ELF file", code="unsupported_input")
            raise ToolFailed(f"floss failed (exit {res['exit_code']}): {err[-200:]}", code="tool_error")
        s = summarise_floss(_json_or_fail(res, "floss"))
        return {"evidence_id": r["evidence_id"], "evidence_sha256": r["evidence_sha256"], "input_truncated": r["truncated"], "floss_version": ver,
                "mode": "static+emulation" if emu else "static", **s, "isolation": res["isolation"]}

    base = {"reads_content": True, "network": "none", "shell": False, "max_bytes": MAX_BYTES}
    tools.register(ToolSpec("capa.analyze", "capa capability identification (Mandiant FLARE)", "1.0.0",
                            "Runs the operator-installed capa over a private copy of the bytes with the deployment's fixed rule set and FLIRT signatures: static disassembly only, "
                            "no execution or emulation. Reports capabilities with ATT&CK and MBC identifiers; the rule-set and signature tree hashes are recorded.",
                            _IN, CAPA_OUT, frozenset({"malware.static.analyze"}), _guard(capa_tool), permissions=frozenset({"evidence.open_for_analysis"}),
                            evidence_params=("evidence_id",), timeout_s=420, availability=capa_state,
                            restrictions={**base, "execution": "none (static disassembly)", "process": "bounded subprocess",
                                          "third_party": {"program": "capa (Mandiant FLARE)", "license": "Apache-2.0 (program, capa-rules, FLIRT signatures)",
                                                          "upstream": "https://github.com/mandiant/capa"}}))
    tools.register(ToolSpec("floss.strings", "FLOSS string extraction (Mandiant FLARE)", "1.0.0",
                            "Runs the operator-installed FLOSS over a private copy of the bytes. Static strings only, unless the deployment enables emulation "
                            "(ARGUS_FLOSS_EMULATION=1) for stack, tight and decoded strings: the code is interpreted by FLOSS's emulator, never run natively. "
                            "Network indicators literally present in the strings are extracted; nothing is resolved or contacted.",
                            _IN, FLOSS_OUT, frozenset({"malware.static.analyze"}), _guard(floss_tool), permissions=frozenset({"evidence.open_for_analysis"}),
                            evidence_params=("evidence_id",), timeout_s=320, availability=floss_state,
                            restrictions={**base, "execution": "none by default; emulation (no native execution) only when ARGUS_FLOSS_EMULATION=1",
                                          "process": "bounded subprocess",
                                          "third_party": {"program": "FLOSS (Mandiant FLARE)", "license": "Apache-2.0", "upstream": "https://github.com/mandiant/flare-floss"}}))

