"""Native evaluation of Sigma rules over events decoded by ARGUS's own EVTX parser (engine/parsers/evtx.py). In-process, deterministic, no external
program. No third-party detection code is used: the evaluator is ARGUS-authored from the public Sigma specification.

SUPPORTED (and nothing else, so a rule is either evaluated as written or refused with the reason; it is never half-evaluated):
  * logsource: product windows; the `service` and `category` values in SERVICES / CATEGORIES (a category maps to its Sysmon/Security event ids,
    process_creation also from Security 4688 with its field names mapped).
  * detection: maps (AND), lists of maps (OR), keyword lists; values with * ? wildcards (case-insensitive), lists (OR), null, numbers;
    modifiers contains, startswith, endswith, all, re (+ i/m/s), cidr, windash (switch-leading - or /, as pySigma), lt/lte/gt/gte, exists.
  * null matches an absent field OR an empty <Data/> element (Sysmon writes "no value" as an empty element). String matching is case-insensitive.
  Exact semantics, refusal reasons and the reference comparisons (pySigma, on generated AND on real events): docs/SIGMA.md.
  * condition: and / or / not / parentheses / `1 of x*` / `all of x*` / `1 of them` / `all of them`; a list of conditions is their OR.
REFUSED: aggregations (`| count()` ...), `near`, `timeframe`, correlation rules, base64/base64offset/utf16/wide/fieldref/expand modifiers, other products.

Rule sources: the ARGUS-authored baseline in deploy/sigma/argus (shipped), plus an optional operator directory ARGUS_SIGMA_RULES (e.g. a SigmaHQ
checkout: its Detection Rule License applies to the operator's copy and is recorded as the operator's responsibility). Every result records the
tree hash of each source and how many rules were evaluated, refused or not applicable."""
from __future__ import annotations

import fnmatch
import ipaddress
import itertools
import os
import re
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Optional

BASELINE_DIR = Path(__file__).resolve().parents[4] / "deploy" / "sigma" / "argus"
MAX_RULES = 5000
MAX_RULE_BYTES = 256 * 1024
MAX_MATCHED_RECORDS = 50

SERVICES = {"security": ("Security",), "system": ("System",), "application": ("Application",), "sysmon": ("Microsoft-Windows-Sysmon/Operational",),
            "powershell": ("Microsoft-Windows-PowerShell/Operational",), "powershell-classic": ("Windows PowerShell",),
            "taskscheduler": ("Microsoft-Windows-TaskScheduler/Operational",), "wmi": ("Microsoft-Windows-WMI-Activity/Operational",),
            "windefend": ("Microsoft-Windows-Windows Defender/Operational",), "bits-client": ("Microsoft-Windows-Bits-Client/Operational",),
            "terminalservices-localsessionmanager": ("Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",),
            "codeintegrity-operational": ("Microsoft-Windows-CodeIntegrity/Operational",), "firewall-as": ("Microsoft-Windows-Windows Firewall With Advanced Security/Firewall",)}
_SYSMON = "Microsoft-Windows-Sysmon/Operational"
CATEGORIES = {"process_creation": ((_SYSMON, (1,)), ("Security", (4688,))), "network_connection": ((_SYSMON, (3,)),), "driver_load": ((_SYSMON, (6,)),),
              "image_load": ((_SYSMON, (7,)),), "create_remote_thread": ((_SYSMON, (8,)),), "process_access": ((_SYSMON, (10,)),), "file_event": ((_SYSMON, (11,)),),
              "registry_add": ((_SYSMON, (12,)),), "registry_delete": ((_SYSMON, (12,)),), "registry_set": ((_SYSMON, (13,)),), "registry_event": ((_SYSMON, (12, 13, 14)),),
              "pipe_created": ((_SYSMON, (17, 18)),), "wmi_event": ((_SYSMON, (19, 20, 21)),), "dns_query": ((_SYSMON, (22,)),), "file_delete": ((_SYSMON, (23, 26)),),
              "ps_script": (("Microsoft-Windows-PowerShell/Operational", (4104,)),), "ps_module": (("Microsoft-Windows-PowerShell/Operational", (4103,)),)}
_4688_FIELDS = {"Image": "NewProcessName", "ParentImage": "ParentProcessName", "User": "SubjectUserName", "ProcessId": "NewProcessId"}
_SYSTEM = {"EventID": "event_id", "Channel": "channel", "Provider_Name": "provider", "Computer": "computer", "Level": "level", "EventRecordID": "record_id"}
LEVELS = {"informational": "info", "low": "low", "medium": "medium", "high": "high", "critical": "high"}
STATUS_CONFIDENCE = {"stable": 0.7, "test": 0.6, "experimental": 0.5}
_SUPPORTED_MODS = {"contains", "startswith", "endswith", "all", "re", "cidr", "windash", "lt", "lte", "gt", "gte", "exists", "i", "m", "s"}


class Unsupported(ValueError):
    """The rule uses a feature this evaluator does not implement: it is reported as refused, never evaluated approximately."""


# ---- value matching -----------------------------------------------------------------------------------------------------------------------
def _glob_body(pattern: str) -> str:
    """Sigma value -> regex body: * and ? are wildcards; a backslash escapes *, ? and itself, and is literal before anything else (including the
    end of the value, so a value ending in a backslash stays a literal backslash)."""
    out, i = [], 0
    while i < len(pattern):
        c = pattern[i]
        if c == "\\" and i + 1 < len(pattern) and pattern[i + 1] in "*?\\":
            out.append(re.escape(pattern[i + 1]))
            i += 2
            continue
        out.append(".*" if c == "*" else "." if c == "?" else re.escape(c))
        i += 1
    return "".join(out)


def _glob(pattern: str, prefix: str = "", suffix: str = "") -> re.Pattern:
    """Modifier wildcards (contains/startswith/endswith) are added STRUCTURALLY around the translated value, never by string concatenation."""
    return re.compile(prefix + _glob_body(pattern) + suffix, re.I | re.S)


_WINDASH_AT = re.compile(r"\B[-/]\b")          # a '-' or '/' that starts a word: a command-line switch (-ma, /accepteula), not 'lsass-dump'
_DASHES = ("-", "/", "\u2013", "\u2014", "\u2015")  # hyphen, slash, en dash, em dash, horizontal bar
MAX_WINDASH_POSITIONS = 3


def _windash(v: Any) -> list:
    """Sigma `windash` exactly as the reference (pySigma) defines it: every switch-leading '-' or '/' becomes each of the five dash forms,
    independently (all combinations); a dash inside a word is left alone. More than three such positions in one value is refused, as in pySigma."""
    if not isinstance(v, str):
        return [v]
    at = [m.start() for m in _WINDASH_AT.finditer(v)]
    if len(at) > MAX_WINDASH_POSITIONS:
        raise Unsupported(f"windash value has more than {MAX_WINDASH_POSITIONS} switch dashes")
    out = set()
    for combo in itertools.product(_DASHES, repeat=len(at)):
        chars = list(v)
        for i, d in zip(at, combo):
            chars[i] = d
        out.add("".join(chars))
    return sorted(out)


def _value_matcher(mods: list, value: Any) -> Callable[[Any], bool]:
    if value is None:
        return lambda x: x is None or x == ""
    if "exists" in mods:
        want = bool(value)
        return lambda x: (x is not None) == want
    if any(m in mods for m in ("lt", "lte", "gt", "gte")):
        try:
            n = float(value)
        except (TypeError, ValueError):
            raise Unsupported("numeric modifier with a non-numeric value")
        op = next(m for m in mods if m in ("lt", "lte", "gt", "gte"))

        def num(x: Any) -> bool:
            try:
                f = float(x)
            except (TypeError, ValueError):
                return False
            return {"lt": f < n, "lte": f <= n, "gt": f > n, "gte": f >= n}[op]
        return num
    if "cidr" in mods:
        try:
            net = ipaddress.ip_network(str(value), strict=False)
        except ValueError:
            raise Unsupported(f"invalid cidr {str(value)[:40]!r}")

        def inet(x: Any) -> bool:
            try:
                return ipaddress.ip_address(str(x).strip()) in net
            except ValueError:
                return False
        return inet
    if "re" in mods:
        flags = (re.I if "i" in mods else 0) | (re.M if "m" in mods else 0) | (re.S if "s" in mods else 0)
        try:
            rx = re.compile(str(value), flags)
        except re.error:
            raise Unsupported("invalid regular expression")
        return lambda x: x is not None and rx.search(str(x)) is not None
    if isinstance(value, bool):
        value = str(value).lower()
    s = str(value)
    if isinstance(value, (int, float)) and not mods:
        return lambda x: x is not None and str(x).strip() == s
    pre = ".*" if ("contains" in mods or "endswith" in mods) else ""
    suf = ".*" if ("contains" in mods or "startswith" in mods) else ""
    rx = _glob(s, pre, suf)
    return lambda x: x is not None and rx.fullmatch(str(x)) is not None


def _field_matcher(key: str, values: Any) -> Callable[[Mapping], bool]:
    parts = key.split("|")
    field, mods = parts[0], parts[1:]
    bad = [m for m in mods if m not in _SUPPORTED_MODS]
    if bad:
        raise Unsupported(f"modifier(s) not supported: {', '.join(bad)}")
    vals = values if isinstance(values, list) else [values]
    if "windash" in mods:
        vals = [w for v in vals for w in _windash(v)]
    ms = [_value_matcher([m for m in mods if m not in ("all", "windash")], v) for v in vals]
    every = "all" in mods

    def match(ev: Mapping) -> bool:
        x = _get(ev, field)
        return all(m(x) for m in ms) if every else any(m(x) for m in ms)
    return match


def _get(ev: Mapping, field: str) -> Any:
    if field in _SYSTEM:
        return ev.get(_SYSTEM[field])
    d = ev.get("data") or {}
    if ev.get("event_id") == 4688 and field in _4688_FIELDS and field not in d:
        field = _4688_FIELDS[field]
    if field in d:
        return d[field]
    low = field.lower()
    return next((v for k, v in d.items() if k.lower() == low), None)


def _selection(item: Any) -> Callable[[Mapping], bool]:
    if isinstance(item, Mapping):
        fs = [_field_matcher(str(k), v) for k, v in item.items()]
        return lambda ev: all(f(ev) for f in fs)
    if isinstance(item, list) and item and all(isinstance(x, Mapping) for x in item):
        alts = [_selection(x) for x in item]
        return lambda ev: any(a(ev) for a in alts)
    if isinstance(item, list) and all(isinstance(x, (str, int)) for x in item):           # keywords: any value of the event contains any keyword
        rxs = [_glob(str(x), ".*", ".*") for x in item]

        def kw(ev: Mapping) -> bool:
            vals = [str(v) for v in (ev.get("data") or {}).values()] + [str(v) for v in ev.get("data_unnamed") or ()]
            return any(r.fullmatch(v) for r in rxs for v in vals)
        return kw
    raise Unsupported("detection item is neither a map, a list of maps nor a keyword list")


# ---- condition ----------------------------------------------------------------------------------------------------------------------------
_TOK = re.compile(r"\s*(\(|\)|[A-Za-z0-9_*.\-]+|\|)")


def _tokens(s: str) -> list:
    out, pos = [], 0
    while pos < len(s):
        m = _TOK.match(s, pos)
        if not m:
            if s[pos:].strip() == "":
                break
            raise Unsupported(f"cannot parse condition near {s[pos:pos + 20]!r}")
        out.append(m.group(1))
        pos = m.end()
    return out


def _condition(text: str, sel: Mapping[str, Callable]) -> Callable[[Mapping], bool]:
    toks = _tokens(text)
    if "|" in toks or any(t.lower() in ("near", "count") for t in toks):
        raise Unsupported("aggregation / near conditions are not supported")
    i = 0

    def peek() -> Optional[str]:
        return toks[i].lower() if i < len(toks) else None

    def take() -> str:
        nonlocal i
        i += 1
        return toks[i - 1]

    def names(pat: str) -> list:
        ns = list(sel) if pat.lower() == "them" else [n for n in sel if fnmatch.fnmatchcase(n, pat)]
        if not ns:
            raise Unsupported(f"condition refers to no selection: {pat!r}")
        return ns

    def factor() -> Callable:
        t = peek()
        if t is None:
            raise Unsupported("condition ends unexpectedly")
        if t == "not":
            take()
            f = factor()
            return lambda ev: not f(ev)
        if t == "(":
            take()
            e = expr()
            if peek() != ")":
                raise Unsupported("unbalanced parentheses")
            take()
            return e
        if t in ("1", "all", "any") and i + 1 < len(toks) and toks[i + 1].lower() == "of":
            q = take().lower()
            take()
            fs = [sel[n] for n in names(take())]
            return (lambda ev: all(f(ev) for f in fs)) if q == "all" else (lambda ev: any(f(ev) for f in fs))
        n = take()
        if n not in sel:
            raise Unsupported(f"condition refers to unknown selection {n!r}")
        return sel[n]

    def term() -> Callable:
        fs = [factor()]
        while peek() == "and":
            take()
            fs.append(factor())
        return fs[0] if len(fs) == 1 else (lambda ev: all(f(ev) for f in fs))

    def expr() -> Callable:
        fs = [term()]
        while peek() == "or":
            take()
            fs.append(term())
        return fs[0] if len(fs) == 1 else (lambda ev: any(f(ev) for f in fs))

    e = expr()
    if i != len(toks):
        raise Unsupported(f"unexpected token {toks[i]!r} in condition")
    return e


# ---- rules --------------------------------------------------------------------------------------------------------------------------------
def compile_rule(doc: Mapping[str, Any]) -> dict:
    """-> compiled rule, or raises Unsupported (feature) / ValueError (not a Sigma rule) / LookupError (not applicable: other product)."""
    if not isinstance(doc, Mapping) or "detection" not in doc or "logsource" not in doc:
        raise ValueError("not a Sigma detection rule")
    if "correlation" in doc or doc.get("type") == "correlation":
        raise Unsupported("correlation rules are not supported")
    ls = doc.get("logsource") or {}
    if str(ls.get("product", "")).lower() != "windows":
        raise LookupError("logsource product is not windows")
    det = dict(doc["detection"])
    if "timeframe" in det:
        raise Unsupported("timeframe is not supported")
    cond = det.pop("condition", None)
    if cond is None:
        raise Unsupported("rule has no condition")
    sel = {str(k): _selection(v) for k, v in det.items()}
    conds = [_condition(str(c), sel) for c in (cond if isinstance(cond, list) else [cond])]
    svc, cat = str(ls.get("service") or "").lower(), str(ls.get("category") or "").lower()
    scope: list = []
    if svc:
        if svc not in SERVICES:
            raise Unsupported(f"logsource service {svc!r} is not mapped")
        scope += [(c, None) for c in SERVICES[svc]]
    if cat:
        if cat not in CATEGORIES:
            raise Unsupported(f"logsource category {cat!r} is not mapped")
        scope = [(c, ids) for c, ids in CATEGORIES[cat] if not svc or c in SERVICES.get(svc, ())] or [(c, ids) for c, ids in CATEGORIES[cat]]
    tags = [str(t) for t in doc.get("tags") or [] if isinstance(t, str)][:20]
    return {"id": str(doc.get("id") or "")[:64], "title": str(doc.get("title") or "untitled")[:200], "level": str(doc.get("level") or "medium").lower(),
            "status": str(doc.get("status") or "experimental").lower(), "description": str(doc.get("description") or "")[:500],
            "falsepositives": [str(x)[:200] for x in doc.get("falsepositives") or [] if x][:5], "tags": tags,
            "attack": sorted({t.split(".", 1)[1].upper() for t in tags if re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", t, re.I)}),
            "scope": scope, "match": (lambda ev: any(c(ev) for c in conds))}


def load_rules(dirs: Iterable[tuple]) -> dict:
    """dirs: (source_name, Path). -> {"rules": [...compiled], "sources": [...], "refused": [...], "not_applicable": n}"""
    import yaml
    from .flare import tree_sha256
    rules, sources, refused, na = [], [], [], 0
    for name, root in dirs:
        if not root.is_dir():
            continue
        h, n = tree_sha256(root, (".yml", ".yaml"))
        sources.append({"source": name, "tree_sha256": h, "files": n})
        for p in sorted(x for x in root.rglob("*") if x.suffix in (".yml", ".yaml") and x.is_file() and not x.is_symlink()):
            if len(rules) >= MAX_RULES:
                refused.append({"file": f"{name}:{p.relative_to(root).as_posix()}", "reason": f"rule limit {MAX_RULES} reached"})
                continue
            rel = f"{name}:{p.relative_to(root).as_posix()}"
            try:
                if p.stat().st_size > MAX_RULE_BYTES:
                    raise Unsupported("rule file too large")
                docs = [d for d in yaml.safe_load_all(p.read_text(encoding="utf-8")) if d]
                if len(docs) != 1:
                    raise Unsupported("multi-document rule files (rule collections) are not supported")
                c = compile_rule(docs[0])
                c["source"] = rel
                rules.append(c)
            except LookupError:
                na += 1
            except (Unsupported, ValueError, yaml.YAMLError, UnicodeDecodeError) as e:
                refused.append({"file": rel, "reason": str(e)[:160] or type(e).__name__})
    return {"rules": rules, "sources": sources, "refused": refused, "not_applicable": na}


def rule_dirs() -> list:
    out = [("argus", BASELINE_DIR)]
    extra = os.environ.get("ARGUS_SIGMA_RULES")
    if extra:
        out.append(("operator", Path(extra)))
    return out


def evaluate(events: list, loaded: Mapping[str, Any]) -> list:
    """-> matches: one entry per rule that matched at least one event (deterministic order: rule source, then id)."""
    by_channel: dict = {}
    for e in events:
        by_channel.setdefault(str(e.get("channel") or "").lower(), []).append(e)
    out = []
    for r in sorted(loaded["rules"], key=lambda x: (x["source"], x["id"])):
        pool = events if not r["scope"] else [e for ch, ids in r["scope"] for e in by_channel.get(ch.lower(), []) if ids is None or e.get("event_id") in ids]
        hit = [e for e in pool if r["match"](e)]
        if not hit:
            continue
        hit.sort(key=lambda e: (e.get("record_id") or 0))
        times = sorted(t for t in (e.get("time_created") for e in hit) if t)
        out.append({k: r[k] for k in ("id", "title", "level", "status", "description", "falsepositives", "tags", "attack", "source")} |
                   {"count": len(hit), "records": [e.get("record_id") for e in hit[:MAX_MATCHED_RECORDS]], "first_ts": times[0] if times else None,
                    "last_ts": times[-1] if times else None, "computer": hit[0].get("computer")})
    return out


# ---- engine tool --------------------------------------------------------------------------------------------------------------------------
MAX_MATCHES = 200
_CACHE: dict = {}


def _loaded() -> dict:
    """Compiled rules, cached per (sources, tree hashes): a changed or added rule file is picked up on the next call."""
    from .flare import tree_sha256
    key = tuple((n, str(p), tree_sha256(p, (".yml", ".yaml"))[0] if p.is_dir() else None) for n, p in rule_dirs())
    if key not in _CACHE:
        _CACHE.clear()
        _CACHE[key] = load_rules(rule_dirs())
    return _CACHE[key]


def sigma_state() -> tuple:
    from .tools import AVAILABLE, MISSING_DEPENDENCY
    try:
        import yaml  # noqa: F401
    except ImportError:
        return MISSING_DEPENDENCY, "PyYAML is not installed (requirements/core.txt)"
    if not BASELINE_DIR.is_dir():
        return MISSING_DEPENDENCY, f"baseline rule directory missing: {BASELINE_DIR}"
    extra = os.environ.get("ARGUS_SIGMA_RULES")
    if extra and not Path(extra).is_dir():
        return MISSING_DEPENDENCY, "ARGUS_SIGMA_RULES does not name a directory"
    return AVAILABLE, "ARGUS baseline rules" + (" + operator rule directory" if extra else "")


def register_sigma_tool(tools: Any, svc: Any) -> None:
    from .builtin import _ID, _SHA, _actor, _guard, _in_case, _obj
    from .contracts import ToolFailed
    from .forensics import _IN
    from .parsers import evtx as EV
    from .tools import ToolSpec
    from .winagents import MAX_EVTX

    out = _obj({"evidence_id": _ID, "evidence_sha256": _SHA, "input_truncated": {"type": "boolean"}, "sources": {"type": "array"}, "rules_evaluated": {"type": "integer"},
                "rules_refused": {"type": "integer"}, "refused_sample": {"type": "array"}, "rules_not_applicable": {"type": "integer"}, "events_evaluated": {"type": "integer"},
                "matches": {"type": "array"}, "matches_total": {"type": "integer"}},
               ["evidence_id", "evidence_sha256", "input_truncated", "sources", "rules_evaluated", "rules_refused", "events_evaluated", "matches", "matches_total"])

    def tool(call, p: Mapping[str, Any]) -> Mapping[str, Any]:
        _in_case(svc, call, p["evidence_id"])
        r = svc._read_for_parse_as(_actor(call), p["evidence_id"], "windows.sigma", MAX_EVTX)
        try:
            d = EV.parse(r["data"])
        except ValueError as e:
            raise ToolFailed(str(e)[:200], code="unsupported_input")
        lr = _loaded()
        m = evaluate(d["events"], lr)
        return {"evidence_id": r["evidence_id"], "evidence_sha256": r["evidence_sha256"], "input_truncated": r["truncated"] or bool(d["truncated"]), "sources": lr["sources"],
                "rules_evaluated": len(lr["rules"]), "rules_refused": len(lr["refused"]), "refused_sample": lr["refused"][:20], "rules_not_applicable": lr["not_applicable"],
                "events_evaluated": len(d["events"]), "matches": m[:MAX_MATCHES], "matches_total": len(m)}

    tools.register(ToolSpec("windows.sigma", "Sigma rules over EVTX (ARGUS evaluator)", "1.0.0",
                            "Evaluates Sigma detection rules (ARGUS baseline + optional operator directory ARGUS_SIGMA_RULES) over the events of an .evtx log decoded by the ARGUS "
                            "parser. In-process and deterministic. Rules using unsupported Sigma features are refused and counted, never evaluated approximately.",
                            _IN, out, frozenset({"windows.evtx.analyze"}), _guard(tool), permissions=frozenset({"evidence.open_for_analysis"}), evidence_params=("evidence_id",),
                            timeout_s=300, max_output_bytes=1024 * 1024, availability=sigma_state,
                            restrictions={"reads_content": True, "network": "none", "shell": False, "execution": "none", "max_bytes": MAX_EVTX,
                                          "third_party": {"program": "none (ARGUS evaluator)", "license": "baseline rules: project licence; operator rules: their own licence (e.g. SigmaHQ DRL-1.1)"}}))
