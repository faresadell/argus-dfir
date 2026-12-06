"""Threat hunting: IOC parsing, a small declarative query language, hunt library validation and deterministic hunt execution.

A hunt runs over what ARGUS has already RECORDED for a case. Nothing is collected, executed or looked up online:
  * graph artifacts (source `artifact`): typed, schema-validated statements (graph/schema.py), e.g. file hashes and names;
  * engine results (completed investigations): findings (source `finding`, with their rule id and data), timeline events (source `event`,
    with their kind and data) and indicators (source `indicator`).

Honesty rules (each one is tested):
  * A hunt states the data it needs. When none of that data exists in the case the run is `no_data`, never "no matches".
  * Engine timelines are bounded per evidence item (the agents cap what they emit), so a hunt over events sees what the engine recorded,
    not every record in the source log. Every run says so in its coverage notes.
  * Matches carry an assurance: `exact` (equal value in a typed field) or `text` (substring in free text: weaker, more false positives).
  * A query that names an unknown artifact attribute or an unsupported operator is refused. Nothing is silently ignored.
  * Matching is pure string/number/IP comparison: no regular expressions (no ReDoS), no code, no network.
"""
from __future__ import annotations

import csv
import hashlib
import io
import ipaddress
import json
import re
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional

from .errors import ValidationError
from .graph.schema import TYPES as ARTIFACT_TYPES

SOURCES = ("artifact", "event", "finding", "indicator")
OPS = ("eq", "ne", "contains", "startswith", "endswith", "in", "contains_any", "endswith_any", "exists", "cidr", "gte", "lte")
IOC_TYPES = ("sha256", "sha1", "md5", "ip", "domain", "url", "filename", "user", "email")
CONCLUSIONS = ("confirmed", "refuted", "inconclusive")
MAX_IOCS = 10000
MAX_MATCHES_STORED = 2000
_FIELD = re.compile(r"^[a-z][a-z0-9_]{0,63}(\.[a-z0-9_]{1,64})?$")
_TYPE = re.compile(r"^[a-z0-9_.*-]{1,64}$")
_ATTACK = re.compile(r"^T\d{4}(\.\d{3})?$")
_HEXLEN = {"sha256": 64, "sha1": 40, "md5": 32}
_DOMAIN = re.compile(r"^(?=.{1,253}$)([a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_EMAIL = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,255}$")


# ---- IOC parsing ------------------------------------------------------------------------------------------------------------------
def normalize_ioc(ioc_type: str, value: Any) -> str:
    """Canonical form of one IOC, or ValidationError. Hashes lowercase hex, IPs canonical, domains lowercase without a trailing dot."""
    if ioc_type not in IOC_TYPES:
        raise ValidationError(f"unknown IOC type {ioc_type!r}")
    if not isinstance(value, str) or not value.strip() or len(value) > 2048 or any(ord(c) < 32 for c in value):
        raise ValidationError("IOC value must be printable text (max 2048 chars)")
    v = value.strip()
    if ioc_type in _HEXLEN:
        v = v.lower()
        if len(v) != _HEXLEN[ioc_type] or any(c not in "0123456789abcdef" for c in v):
            raise ValidationError(f"not a {ioc_type} value")
        return v
    if ioc_type == "ip":
        try:
            return str(ipaddress.ip_address(v))
        except ValueError:
            raise ValidationError("not an IP address") from None
    if ioc_type == "domain":
        v = v.lower().rstrip(".")
        if not _DOMAIN.match(v):
            raise ValidationError("not a domain name")
        return v
    if ioc_type == "email":
        if not _EMAIL.match(v):
            raise ValidationError("not an e-mail address")
        return v.lower()
    if ioc_type == "url":
        if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]{1,15}://", v):
            raise ValidationError("a URL must start with a scheme (e.g. https://)")
        return v
    return v                                     # filename, user: kept as written; matched case-insensitively


_STIX_PATHS = {
    "file:hashes.'sha-256'": "sha256", "file:hashes.sha256": "sha256", "file:hashes.'sha256'": "sha256",
    "file:hashes.'sha-1'": "sha1", "file:hashes.sha1": "sha1", "file:hashes.'sha1'": "sha1",
    "file:hashes.md5": "md5", "file:hashes.'md5'": "md5", "file:name": "filename",
    "ipv4-addr:value": "ip", "ipv6-addr:value": "ip", "domain-name:value": "domain", "url:value": "url",
    "email-addr:value": "email", "user-account:user_id": "user", "user-account:account_login": "user",
}
_STIX_CMP = re.compile(r"^\[\s*([a-z0-9-]+:[a-z0-9_.'\-]+)\s*=\s*'((?:[^'\\]|\\.)*)'\s*\]$", re.I)
_MISP_TYPES = {"md5": "md5", "sha1": "sha1", "sha256": "sha256", "ip-src": "ip", "ip-dst": "ip", "domain": "domain", "hostname": "domain",
               "url": "url", "filename": "filename", "email-src": "email", "email-dst": "email", "target-user": "user"}


def parse_iocs(fmt: str, content: str) -> dict:
    """-> {"iocs": [{type, value, note}], "unsupported": [{"entry", "reason"}]}. Every entry is either accepted or listed as unsupported with
    its reason: nothing is dropped silently. Duplicates are merged."""
    if fmt not in ("csv", "stix", "misp"):
        raise ValidationError("format must be csv, stix or misp")
    if not isinstance(content, str) or not content.strip():
        raise ValidationError("content is empty")
    if len(content) > 5 * 1024 * 1024:
        raise ValidationError("content is larger than 5 MiB")
    raw: list = []                                   # (type, value, note, entry-for-reporting)
    unsupported: list = []
    if fmt == "csv":
        for n, row in enumerate(csv.reader(io.StringIO(content)), 1):
            if not row or (row[0].strip().startswith("#")) or (n == 1 and row[0].strip().lower() == "type"):
                continue
            if len(row) < 2:
                unsupported.append({"entry": f"line {n}", "reason": "expected type,value[,note]"})
                continue
            raw.append((row[0].strip().lower(), row[1], (row[2] if len(row) > 2 else "")[:500], f"line {n}"))
    else:
        try:
            doc = json.loads(content)
        except json.JSONDecodeError as e:
            raise ValidationError(f"not valid JSON: {e.msg}") from None
        if fmt == "stix":
            objs = doc.get("objects") if isinstance(doc, dict) else None
            if not isinstance(objs, list):
                raise ValidationError("a STIX 2.1 bundle with an 'objects' list is required")
            for o in objs:
                if not isinstance(o, dict) or o.get("type") != "indicator":
                    continue
                pat, oid = o.get("pattern"), str(o.get("id", "?"))[:80]
                m = _STIX_CMP.match(pat.strip()) if isinstance(pat, str) and o.get("pattern_type", "stix") == "stix" else None
                if not m or m.group(1).lower() not in _STIX_PATHS:
                    unsupported.append({"entry": oid, "reason": "only single equality comparisons on file hashes/names, IP, domain, URL, e-mail and "
                                                              "user objects are supported"})
                    continue
                raw.append((_STIX_PATHS[m.group(1).lower()], m.group(2).replace("\\'", "'").replace("\\\\", "\\"), str(o.get("name", ""))[:500], oid))
        else:
            ev = doc.get("Event", doc) if isinstance(doc, dict) else None
            attrs = ev.get("Attribute") if isinstance(ev, dict) else None
            if not isinstance(attrs, list):
                raise ValidationError("a MISP event with an 'Attribute' list is required")
            for a in attrs:
                if not isinstance(a, dict):
                    continue
                t, aid = str(a.get("type", "")), str(a.get("uuid", a.get("id", "?")))[:80]
                if t not in _MISP_TYPES:
                    unsupported.append({"entry": aid, "reason": f"MISP type {t!r} is not supported"})
                    continue
                raw.append((_MISP_TYPES[t], a.get("value"), str(a.get("comment", ""))[:500], aid))
    seen: dict = {}
    for t, v, note, entry in raw:
        try:
            nv = normalize_ioc(t, v)
        except ValidationError as e:
            unsupported.append({"entry": entry, "reason": str(e)})
            continue
        seen.setdefault((t, nv), note)
    if len(seen) > MAX_IOCS:
        raise ValidationError(f"more than {MAX_IOCS} IOCs in one set")
    if not seen:
        raise ValidationError("no supported IOC in the content")
    return {"iocs": [{"type": t, "value": v, "note": n} for (t, v), n in sorted(seen.items())], "unsupported": unsupported}


# ---- query language -----------------------------------------------------------------------------------------------------------------
def validate_query(q: Any) -> dict:
    """{"source": <source>, "type": <type or prefix*>, "all"|"any": [{"field", "op", "value"?, "case": "insensitive"?}]}. Returns q unchanged
    when valid; raises otherwise. Artifact fields are checked against the artifact schema."""
    if not isinstance(q, Mapping):
        raise ValidationError("query must be an object")
    extra = set(q) - {"source", "type", "all", "any"}
    if extra:
        raise ValidationError(f"unknown query keys {sorted(extra)}")
    src, typ = q.get("source"), q.get("type")
    if src not in SOURCES:
        raise ValidationError(f"source must be one of {SOURCES}")
    if not isinstance(typ, str) or not _TYPE.match(typ) or ("*" in typ and not typ.endswith("*")) or typ.count("*") > 1:
        raise ValidationError("type must be a name or a prefix ending in *")
    if src == "artifact" and typ not in ARTIFACT_TYPES:
        raise ValidationError(f"unknown artifact type {typ!r}")
    if ("all" in q) == ("any" in q):
        raise ValidationError("exactly one of all / any is required")
    conds = q.get("all", q.get("any"))
    if not isinstance(conds, list) or not 1 <= len(conds) <= 20:
        raise ValidationError("1..20 conditions required")
    for c in conds:
        if not isinstance(c, Mapping) or set(c) - {"field", "op", "value", "case"}:
            raise ValidationError("a condition has field, op, value and optional case")
        f, op = c.get("field"), c.get("op")
        if not isinstance(f, str) or not _FIELD.match(f):
            raise ValidationError(f"bad field name {f!r}")
        if src == "artifact" and f not in ARTIFACT_TYPES[typ]["attrs"]:
            raise ValidationError(f"artifact type {typ!r} has no attribute {f!r}")
        if op not in OPS:
            raise ValidationError(f"operator must be one of {OPS}")
        v = c.get("value")
        if op == "exists":
            if "value" in c:
                raise ValidationError("exists takes no value")
        elif op in ("in", "contains_any", "endswith_any"):
            if not isinstance(v, list) or not 1 <= len(v) <= 500 or not all(isinstance(x, (str, int)) and not isinstance(x, bool) for x in v):
                raise ValidationError(f"{op} needs a list of 1..500 strings or numbers")
        elif op == "cidr":
            try:
                ipaddress.ip_network(v, strict=False)
            except (ValueError, TypeError):
                raise ValidationError("cidr needs a network like 10.0.0.0/8") from None
        elif op in ("gte", "lte"):
            if isinstance(v, bool) or not isinstance(v, (int, float)):
                raise ValidationError(f"{op} needs a number")
        elif isinstance(v, bool) or not isinstance(v, (str, int, float)) or (isinstance(v, str) and len(v) > 2048):
            if not (op in ("eq", "ne") and isinstance(v, bool)):
                raise ValidationError(f"{op} needs a string or number value")
        if c.get("case") not in (None, "insensitive"):
            raise ValidationError("case may only be 'insensitive'")
    return dict(q)


def _get(fields: Mapping, name: str) -> Any:
    if name in fields:
        return fields[name]
    if "." in name:
        a, b = name.split(".", 1)
        sub = fields.get(a)
        if isinstance(sub, Mapping):
            return sub.get(b)
    return None


def _norm(v: Any, ci: bool) -> Any:
    return v.lower() if ci and isinstance(v, str) else v


def _cond(c: Mapping, fields: Mapping) -> Optional[dict]:
    op, ci = c["op"], c.get("case") == "insensitive"
    obs = _get(fields, c["field"])
    if op == "exists":
        return {"field": c["field"], "op": op, "observed": obs} if obs not in (None, "", [], {}) else None
    if obs is None:
        return None
    want = c.get("value")
    o = _norm(obs, ci) if not isinstance(obs, list) else [_norm(x, ci) for x in obs]
    w = [_norm(x, ci) for x in want] if isinstance(want, list) else _norm(want, ci)
    ok = False
    try:
        if op == "eq":
            ok = o == w or (isinstance(o, list) and w in o)
        elif op == "ne":
            ok = o != w
        elif op == "contains":
            ok = isinstance(o, str) and isinstance(w, str) and w in o or (isinstance(o, list) and w in o)
        elif op == "startswith":
            ok = isinstance(o, str) and o.startswith(str(w))
        elif op == "endswith":
            ok = isinstance(o, str) and o.endswith(str(w))
        elif op == "in":
            ok = o in w if not isinstance(o, list) else any(x in w for x in o)
        elif op == "contains_any":
            ok = isinstance(o, str) and any(str(x) in o for x in w) or (isinstance(o, list) and any(x in o for x in w))
        elif op == "endswith_any":
            ok = isinstance(o, str) and any(o.endswith(str(x)) for x in w)
        elif op == "cidr":
            ok = ipaddress.ip_address(obs) in ipaddress.ip_network(want, strict=False)
        elif op == "gte":
            ok = not isinstance(obs, bool) and isinstance(obs, (int, float)) and obs >= want
        elif op == "lte":
            ok = not isinstance(obs, bool) and isinstance(obs, (int, float)) and obs <= want
    except (ValueError, TypeError):
        ok = False
    return {"field": c["field"], "op": op, "observed": obs if not isinstance(obs, str) else obs[:300]} if ok else None


def _type_ok(pattern: str, typ: str) -> bool:
    return typ.startswith(pattern[:-1]) if pattern.endswith("*") else typ == pattern


def run_query(q: Mapping, records: Iterable[Mapping]) -> dict:
    """-> {"matches": [...], "examined": n (records of the requested source/type)}."""
    conds, mode = (q["all"], all) if "all" in q else (q["any"], any)
    matches, examined = [], 0
    for r in records:
        if r["source"] != q["source"] or not _type_ok(q["type"], r["type"]):
            continue
        examined += 1
        hits = [_cond(c, r["fields"]) for c in conds]
        if mode(h is not None for h in hits):
            matches.append({**_match_base(r), "assurance": "exact", "matched": [h for h in hits if h is not None]})
    return {"matches": matches, "examined": examined}


# ---- IOC matching ---------------------------------------------------------------------------------------------------------------
# ioc type -> [(source, type pattern, field, assurance)]
IOC_FIELDS: dict[str, list] = {
    "sha256": [("artifact", "file", "sha256", "exact"), ("indicator", "sha256", "value", "exact"), ("event", "*", "data.attachment_sha256", "exact"),
               ("finding", "*", "data.sha256", "exact")],
    "sha1": [("artifact", "file", "sha1", "exact"), ("indicator", "sha1", "value", "exact")],
    "md5": [("artifact", "file", "md5", "exact"), ("indicator", "md5", "value", "exact")],
    "ip": [("artifact", "network_connection", "remote_ip", "exact"), ("artifact", "network_connection", "local_ip", "exact"),
           ("artifact", "ip_address", "address", "exact"), ("indicator", "ip", "value", "exact"), ("event", "*", "data.ip", "exact"),
           ("event", "*", "data.source_host", "exact"), ("event", "*", "data.dst_ip", "exact"), ("event", "*", "data.assigned_ip", "exact"),
           ("finding", "*", "data.ip", "exact"), ("finding", "*", "data.ips", "exact")],
    "domain": [("indicator", "domain", "value", "exact"), ("event", "*", "data.source_host", "exact"), ("event", "*", "data.from_domain", "exact"),
               ("event", "*", "data.url_hosts", "exact"), ("event", "*", "description", "text"),
               ("finding", "*", "title", "text")],
    "url": [("indicator", "url", "value", "exact"), ("event", "*", "description", "text"), ("finding", "*", "detail", "text")],
    "filename": [("artifact", "file", "name", "exact"), ("indicator", "filename", "value", "exact"), ("event", "*", "data.file", "exact"),
                 ("event", "*", "data.attachment_names", "exact"),
                 ("event", "*", "data.executable", "exact"), ("finding", "*", "data.image_path", "text")],
    "user": [("artifact", "user_account", "name", "exact"), ("artifact", "process", "user", "exact"), ("event", "*", "data.user", "exact"),
             ("finding", "*", "data.user", "exact")],
    "email": [("indicator", "email", "value", "exact"), ("event", "*", "data.sender", "exact"), ("event", "*", "data.reply_to", "exact"),
              ("finding", "*", "detail", "text")],
}
_CI = ("domain", "filename", "user", "email", "url")


def run_iocs(iocs: list, records: list) -> dict:
    """Every IOC against every typed field it can appear in. -> {"matches", "examined", "iocs_matched"}."""
    by_type: dict = {}
    for i in iocs:
        by_type.setdefault(i["type"], {})[i["value"].lower() if i["type"] in _CI else i["value"]] = i
    matches, examined, hit_iocs = [], 0, set()
    for r in records:
        relevant = False
        for t, values in by_type.items():
            for src, tp, field, assurance in IOC_FIELDS[t]:
                if r["source"] != src or not _type_ok(tp, r["type"]):
                    continue
                relevant = True
                obs = _get(r["fields"], field)
                cands = obs if isinstance(obs, list) else [obs]
                for o in cands:
                    if not isinstance(o, str) or not o:
                        continue
                    ov = o.lower() if t in _CI else o
                    found = None
                    if assurance == "exact":
                        if t == "filename":
                            ov = ov.replace("\\", "/").rsplit("/", 1)[-1]
                        found = values.get(ov)
                    else:
                        found = next((i for v, i in values.items() if v in ov), None)
                    if found:
                        hit_iocs.add((found["type"], found["value"]))
                        matches.append({**_match_base(r), "assurance": assurance,
                                        "matched": [{"field": field, "ioc_type": t, "ioc": found["value"], "observed": o[:300]}]})
        examined += relevant
    return {"matches": matches, "examined": examined, "iocs_matched": len(hit_iocs)}


def _match_base(r: Mapping) -> dict:
    return {"source": r["source"], "type": r["type"], "ref": r["ref"], "evidence_ids": r["evidence_ids"], "time_utc": r.get("time_utc"),
            "summary": r.get("summary", "")[:300]}


# ---- records from recorded data ---------------------------------------------------------------------------------------------------
def records_from(artifacts: Iterable[Any], engine_requests: Iterable[Mapping]) -> tuple:
    """Hunt records from graph artifacts and completed engine results. Duplicates (the same engine item or event reported by several runs) are
    merged. -> (records, sources_meta)."""
    recs: list = []
    for a in artifacts:
        recs.append({"source": "artifact", "type": a.type, "fields": dict(a.attrs), "time_utc": a.time_utc(), "evidence_ids": [a.evidence_id],
                     "ref": {"artifact_id": a.id}, "summary": f"{a.type} " + ", ".join(f"{k}={str(v)[:60]}" for k, v in sorted(a.attrs.items())[:4])})
    seen: set = set()
    used = []
    for req in engine_requests:
        res = req.get("result")
        if not isinstance(res, Mapping):
            continue
        used.append({"request_id": req["id"], "status": req.get("status"), "requested_at": req.get("requested_at")})
        for f in list(res.get("findings") or []) + list(res.get("observations") or []):
            k = ("item", f.get("item_id"))
            if k in seen:
                continue
            seen.add(k)
            data = f.get("data") or {}
            recs.append({"source": "finding", "type": str(data.get("rule") or f.get("kind") or "finding")[:64],
                         "fields": {"title": f.get("title", ""), "detail": f.get("detail", ""), "severity": f.get("severity"), "kind": f.get("kind"),
                                    "data": data},
                         "time_utc": data.get("ts") if isinstance(data.get("ts"), str) else None,
                         "evidence_ids": sorted({b["evidence_id"] for b in f.get("basis") or [] if isinstance(b, Mapping) and "evidence_id" in b}),
                         "ref": {"engine_request_id": req["id"], "item_id": f.get("item_id")}, "summary": f.get("title", "")})
        for e in list(res.get("timeline") or []) + list(res.get("timeline_unplaced") or []):
            k = ("event", e.get("event_id"))
            if k in seen:
                continue
            seen.add(k)
            recs.append({"source": "event", "type": str(e.get("kind", "event"))[:64],
                         "fields": {"kind": e.get("kind"), "description": e.get("description", ""), "source_field": e.get("source_field", ""),
                                    "data": e.get("data") or {}},
                         "time_utc": e.get("normalized_utc"),
                         "evidence_ids": sorted({b["evidence_id"] for b in e.get("basis") or [] if isinstance(b, Mapping) and "evidence_id" in b}),
                         "ref": {"engine_request_id": req["id"], "event_id": e.get("event_id")}, "summary": e.get("description", "")})
        for i in res.get("indicators") or []:
            k = ("ind", i.get("type"), i.get("value"))
            if k in seen:
                continue
            seen.add(k)
            recs.append({"source": "indicator", "type": str(i.get("type", "other"))[:64], "fields": {"value": i.get("value")}, "time_utc": None,
                         "evidence_ids": sorted({b["evidence_id"] for b in i.get("basis") or [] if isinstance(b, Mapping) and "evidence_id" in b}),
                         "ref": {"engine_request_id": req["id"]}, "summary": f"{i.get('type')} {i.get('value')}"})
    return recs, used


def inventory(records: list) -> dict:
    out: dict = {}
    for r in records:
        out.setdefault(r["source"], {}).setdefault(r["type"], 0)
        out[r["source"]][r["type"]] += 1
    return out


def coverage(requires: list, inv: Mapping) -> dict:
    """Which required data exists. `requires`: [{"source", "type"}] (type may be a prefix*)."""
    present, missing = [], []
    for need in requires:
        n = sum(c for t, c in (inv.get(need["source"]) or {}).items() if _type_ok(need["type"], t))
        (present if n else missing).append({**need, "records": n})
    return {"present": present, "missing": missing}


COVERAGE_NOTES = ("Hunts run over what ARGUS recorded: graph artifacts and the findings, timeline events and indicators of completed "
                  "investigations. Engine timelines are bounded per evidence item, so a hunt over events sees the recorded sample, not every "
                  "record of the source log. Evidence not ingested or not yet investigated is not covered. 'No matches' only means no match "
                  "in the covered data.")


def execute(definition: Mapping, records: list, iocs: Optional[list] = None) -> dict:
    """Run one hunt definition. -> {"status": matches|no_matches|no_data, "matches": [...capped], "match_count", "examined", "coverage", ...}."""
    inv = inventory(records)
    if definition["kind"] == "ioc":
        if not iocs:
            raise ValidationError("the IOC set is empty")
        requires = sorted({(s, t) for i in {x["type"] for x in iocs} for s, t, _, _ in IOC_FIELDS[i]})
        cov = coverage([{"source": s, "type": t} for s, t in requires], inv)
        out = run_iocs(iocs, records)
    else:
        q = definition["query"]
        cov = coverage(definition.get("requires") or [{"source": q["source"], "type": q["type"]}], inv)
        out = run_query(q, records)
    if not cov["present"]:
        status = "no_data"
    else:
        status = "matches" if out["matches"] else "no_matches"
    ms = sorted(out["matches"], key=lambda m: (m["time_utc"] or "~", m["source"], json.dumps(m["ref"], sort_keys=True)))
    return {"status": status, "match_count": len(ms), "matches": ms[:MAX_MATCHES_STORED], "truncated": len(ms) > MAX_MATCHES_STORED,
            "examined": out["examined"], "iocs_matched": out.get("iocs_matched"), "coverage": cov, "inventory": inv, "notes": COVERAGE_NOTES}


# ---- library --------------------------------------------------------------------------------------------------------------------
DEFAULT_LIBRARY = Path(__file__).resolve().parents[3] / "deploy" / "hunts"


def validate_library_hunt(h: Any, source: str) -> dict:
    if not isinstance(h, Mapping):
        raise ValidationError(f"{source}: a hunt is a mapping")
    need = {"id", "version", "title", "hypothesis", "attack", "requires", "query", "false_positives", "validation"}
    missing = need - set(h)
    if missing:
        raise ValidationError(f"{source}: missing {sorted(missing)}")
    if set(h) - need - {"references", "next_steps"}:
        raise ValidationError(f"{source}: unknown keys {sorted(set(h) - need - {'references', 'next_steps'})}")
    if not isinstance(h["id"], str) or not re.match(r"^[a-z0-9_]{3,64}$", h["id"]):
        raise ValidationError(f"{source}: bad id")
    if not isinstance(h["attack"], list) or not all(isinstance(t, str) and _ATTACK.match(t) for t in h["attack"]):
        raise ValidationError(f"{source}: attack must list technique ids like T1070.001")
    validate_query(h["query"])
    if not isinstance(h["requires"], list) or not h["requires"] or not all(isinstance(r, Mapping) and r.get("source") in SOURCES and isinstance(r.get("type"), str)
                                                                          for r in h["requires"]):
        raise ValidationError(f"{source}: requires lists the data the hunt needs")
    v = h["validation"]
    if not isinstance(v, Mapping) or not v.get("positive") or not v.get("negative"):
        raise ValidationError(f"{source}: validation needs positive and negative example records")
    for kind, want in (("positive", True), ("negative", False)):
        for ex in v[kind]:
            rec = {"source": h["query"]["source"], "type": ex.get("type", h["query"]["type"].rstrip("*") or "x"), "fields": ex.get("fields") or {},
                   "evidence_ids": [], "ref": {}, "time_utc": None}
            got = bool(run_query(h["query"], [rec])["matches"])
            if got != want:
                raise ValidationError(f"{source}: validation {kind} example {'did not match' if want else 'matched'}: {ex}")
    return dict(h)


def load_library(directory: Optional[Path] = None) -> dict:
    import yaml
    d = Path(directory) if directory else DEFAULT_LIBRARY
    out: dict = {}
    for p in sorted(d.glob("*.yml")):
        raw = p.read_bytes()
        h = validate_library_hunt(yaml.safe_load(raw), p.name)
        if h["id"] in out:
            raise ValidationError(f"{p.name}: duplicate hunt id {h['id']}")
        out[h["id"]] = {"hunt": h, "sha256": hashlib.sha256(raw).hexdigest(), "file": p.name}
    return out


def attack_coverage(hunt_runs: list, engine_findings: list) -> dict:
    """technique -> {hunts: [{hunt_id, title, status}], findings: n}. Built only from hunts that ran and engine findings that carry ATT&CK ids
    (Sigma and capa). A technique absent from the result was neither hunted nor detected: that is not evidence it did not happen."""
    t: dict = {}
    for r in hunt_runs:
        for tech in r["attack"]:
            t.setdefault(tech, {"hunts": [], "findings": 0})["hunts"].append({"hunt_id": r["hunt_id"], "title": r["title"], "status": r["status"]})
    for f in engine_findings:
        for tech in (f.get("data") or {}).get("attack") or []:
            if isinstance(tech, str) and _ATTACK.match(tech.split("::")[0]):
                t.setdefault(tech.split("::")[0], {"hunts": [], "findings": 0})["findings"] += 1
    return dict(sorted(t.items()))
