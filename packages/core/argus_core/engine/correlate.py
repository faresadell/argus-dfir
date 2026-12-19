"""Deterministic, explainable cross-evidence correlation over a CONSOLIDATED investigation result (pure: no I/O, no clock, no randomness).

Every correlation names its rule, quotes the exact facts it compared, lists the member items (finding/observation item_ids, timeline event_ids) it
rests on, and states what it does NOT establish. A correlation becomes a FINDING only when every member carries evidence (basis) - the finding's basis is
the union of the members' bases - so a finding is always traceable to the original evidence through its members, their sources and their tasks."""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Optional

from .rule_catalog import lookup
from .schema import canonical

SOURCE = {"node": "correlate", "task_id": "", "agent": "engine.correlation"}
PERSISTENCE_WINDOW_S = 600
SLACK_S = 60                       # tolerated clock skew when saying a window "overlaps"


def _t(s: Optional[str]) -> Optional[float]:
    if not s:
        return None
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00")).astimezone(timezone.utc).timestamp()
    except ValueError:
        return None


def _iso(x: float) -> str:
    return datetime.fromtimestamp(x, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _cid(rule: str, members: list) -> str:
    return hashlib.sha256(canonical({"r": rule, "m": sorted(members)}).encode()).hexdigest()[:24]


def _basis(items: list) -> list:
    seen, out = set(), []
    for it in items:
        for b in it.get("basis", []):
            k = (b["evidence_id"], b.get("sha256"), b.get("locator"))
            if k not in seen:
                seen.add(k)
                out.append(b)
    return out


def _shared_address(cons: dict) -> list:
    """One correlation per address: all log findings that name it + all capture flow observations that involve it (from other evidence)."""
    out = []
    flows = [o for o in cons["observations"] if o.get("data", {}).get("proto") and o["data"].get("src")]
    by_ip: dict = {}
    for f in cons["findings"]:
        d = f.get("data", {})
        if d.get("rule") in ("ssh_failed_burst", "ssh_success_after_failures", "win_failed_logon_burst", "win_logon_after_failures") and d.get("ip"):
            by_ip.setdefault(d["ip"], []).append(f)
        elif (str(d.get("rule", "")).startswith("history_") or d.get("rule") == "cron_suspicious_command") and d.get("ips"):
            for ip in d["ips"]:                                         # addresses named inside flagged shell/cron commands
                by_ip.setdefault(ip, []).append(f)
    for ip, fs in sorted(by_ip.items()):
        fev = {b["evidence_id"] for f in fs for b in f.get("basis", [])}
        hits = [o for o in flows if ip in (o["data"]["src"], o["data"]["dst"]) and {b["evidence_id"] for b in o.get("basis", [])}.isdisjoint(fev)]
        if not hits:
            continue
        ts: list = [x for x in (_t(f["data"].get(k)) for f in fs for k in ("first_ts", "last_ts", "login_ts")) if x is not None]
        lo: Optional[float] = None
        hi: Optional[float] = None
        f_lo, f_hi = min(h["data"]["first_ts"] for h in hits), max(h["data"]["last_ts"] for h in hits)
        if not ts:
            rel, conf = "the log times could not be placed on the UTC timeline, so no temporal relation is claimed", 0.5
        else:
            lo, hi = float(min(ts)), float(max(ts))
            if f_lo - SLACK_S <= hi and lo - SLACK_S <= f_hi:
                rel, conf = f"the log activity ({_iso(lo)}..{_iso(hi)}) and the capture flows ({_iso(f_lo)}..{_iso(f_hi)}) overlap (tolerance {SLACK_S}s)", 0.8
            else:
                rel, conf = f"the log activity ({_iso(lo)}..{_iso(hi)}) and the capture flows ({_iso(f_lo)}..{_iso(f_hi)}) do NOT overlap", 0.4
        pk = sum(h["data"]["packets"] for h in hits)
        titles = "; ".join(f"'{f['title']}'" for f in fs)
        out.append({"rule": "shared_address_log_capture", "members": [f["item_id"] for f in fs] + [h["item_id"] for h in hits], "items": fs + hits, "confidence": conf,
                    "title": f"Address {ip} appears in both the log and the network capture",
                    "explanation": f"Log finding(s) {titles} name {ip}; {len(hits)} capture flow observation(s) with {pk} packet(s) involve the same address; {rel}.",
                    "not_established": "Same address is not proof of the same actor, and a capture/log time overlap is not proof of a causal link.",
                    "severity": "high" if conf >= 0.8 else "medium", "window": [lo, hi] if lo is not None else None})
    return out


def _persistence(cons: dict) -> list:
    out = []
    ev = [e for e in cons["timeline"] if e["kind"] in ("auth.ssh_accepted", "auth.user_created")]
    for c in (e for e in ev if e["kind"] == "auth.user_created"):
        ct = _t(c["normalized_utc"])
        if ct is None:
            continue
        prior = [a for a in ev if a["kind"] == "auth.ssh_accepted" and a["basis"][0]["evidence_id"] == c["basis"][0]["evidence_id"]
                 and 0 <= ct - (_t(a["normalized_utc"]) or ct + 1e12) <= PERSISTENCE_WINDOW_S]
        if not prior:
            continue
        a = max(prior, key=lambda x: x["normalized_utc"])
        gap = int(ct - (_t(a["normalized_utc"]) or ct))
        fi = [f for f in cons["findings"] if f.get("data", {}).get("rule") == "user_created" and f["data"]["user"] == c["data"].get("user")]
        sf = [f for f in cons["findings"] if f.get("data", {}).get("rule") == "ssh_success_after_failures" and f["data"].get("ip") == a["data"].get("ip")]
        items = fi + sf
        if not fi:
            continue
        out.append({"rule": "account_created_after_login", "members": [a["event_id"], c["event_id"]] + [i["item_id"] for i in items], "items": items,
                    "events": [a, c], "confidence": 0.7 if sf else 0.5,
                    "title": f"Account '{c['data'].get('user')}' created {gap}s after an SSH login from {a['data'].get('ip')}",
                    "explanation": f"Timeline: SSH login for '{a['data'].get('user')}' from {a['data'].get('ip')} at {a['normalized_utc']}, then useradd of '{c['data'].get('user')}' at "
                                   f"{c['normalized_utc']} ({gap}s later, rule window {PERSISTENCE_WINDOW_S}s)" + (f"; the same address had {sf[0]['data']['failures_before']} failed logins before succeeding." if sf else "."),
                    "not_established": "The log does not show that the login session created the account; both are only close in time.",
                    "severity": "high" if sf else "medium", "window": [_t(a["normalized_utc"]), ct]})
    return out


def _win_service_after_logon(cons: dict) -> list:
    """Windows analogue of the persistence rule: a service install within PERSISTENCE_WINDOW_S after a logon, in the same log."""
    out = []
    logons = [e for e in cons["timeline"] if e["kind"] == "win.logon_success"]
    for c in (e for e in cons["timeline"] if e["kind"] == "win.service_installed"):
        ct = _t(c["normalized_utc"])
        if ct is None:
            continue
        prior = [a for a in logons if a["basis"][0]["evidence_id"] == c["basis"][0]["evidence_id"] and a["data"].get("computer") == c["data"].get("computer")
                 and 0 <= ct - (_t(a["normalized_utc"]) or ct + 1e12) <= PERSISTENCE_WINDOW_S]
        if not prior:
            continue
        a = max(prior, key=lambda x: x["normalized_utc"])
        gap = int(ct - (_t(a["normalized_utc"]) or ct))
        fi = [f for f in cons["findings"] if f.get("data", {}).get("rule") == "win_service_installed" and f["data"].get("service") == c["data"].get("service")]
        sf = [f for f in cons["findings"] if f.get("data", {}).get("rule") == "win_logon_after_failures" and f["data"].get("ip") == a["data"].get("ip")]
        if not fi:
            continue
        out.append({"rule": "service_installed_after_logon", "members": [a["event_id"], c["event_id"]] + [i["item_id"] for i in fi + sf], "items": fi + sf, "events": [a, c],
                    "confidence": 0.7 if sf else 0.5,
                    "title": f"Service '{c['data'].get('service')}' installed {gap}s after a logon for '{a['data'].get('user')}'" + (f" from {a['data'].get('ip')}" if a["data"].get("ip") else ""),
                    "explanation": f"Timeline: logon for '{a['data'].get('user')}' at {a['normalized_utc']}, then service install '{c['data'].get('service')}' at {c['normalized_utc']} ({gap}s later, rule window "
                                   f"{PERSISTENCE_WINDOW_S}s)" + (f"; the same address had {sf[0]['data']['failures_before']} failed logons before succeeding." if sf else "."),
                    "not_established": "The event log does not show that the logon session installed the service; both are only close in time.",
                    "severity": "high" if sf else "medium", "window": [_t(a["normalized_utc"]), ct]})
    return out


def _amcache_hash_match(cons: dict) -> list:
    """An executable's SHA-1 (computed from its evidence bytes) equals the SHA-1 an Amcache entry recorded in another evidence item."""
    out = []
    exes = [o for o in cons["observations"] if isinstance(o.get("data", {}).get("hashes"), dict) and o["data"]["hashes"].get("sha1")]
    ams = [o for o in cons["observations"] if o.get("data", {}).get("artifact") == "amcache" and o["data"].get("sha1")]
    for x in exes:
        xev = {b["evidence_id"] for b in x.get("basis", [])}
        for a in ams:
            if a["data"]["sha1"].lower() != x["data"]["hashes"]["sha1"].lower() or {b["evidence_id"] for b in a.get("basis", [])} & xev:
                continue
            fs = [f for f in cons["findings"] if f.get("data", {}).get("rule") == "amcache_user_writable" and f["data"].get("sha1") == a["data"]["sha1"]]
            out.append({"rule": "amcache_hash_matches_executable", "members": [x["item_id"], a["item_id"]] + [f["item_id"] for f in fs], "items": [x, a] + fs, "confidence": 0.9,
                        "title": f"Executable with SHA-1 {a['data']['sha1'][:12]}… is recorded in the Amcache hive as {a['data'].get('path') or a['data'].get('name')}",
                        "explanation": f"The SHA-1 computed from the analysed executable equals the FileId SHA-1 of an Amcache entry (path {a['data'].get('path')}, key last written {a['data'].get('key_last_written')}).",
                        "not_established": "Amcache shows the file was inventoried by the compatibility infrastructure on that system; it does not prove the file was executed, nor when.",
                        "severity": "medium" if fs else "low", "window": None})
    return out


def _deleted_hash_match(cons: dict) -> list:
    """The SHA-256 of a deleted file's recovered content equals the SHA-256 of an executable analysed as another evidence item."""
    out = []
    exes = [o for o in cons["observations"] if isinstance(o.get("data", {}).get("hashes"), dict) and o["data"]["hashes"].get("sha256")]
    dels = [o for o in cons["observations"] if o.get("data", {}).get("artifact") == "deleted_file_content" and o["data"].get("sha256")]
    for x in exes:
        xev = {b["evidence_id"] for b in x.get("basis", [])}
        for d in dels:
            if d["data"]["sha256"] != x["data"]["hashes"]["sha256"] or {b["evidence_id"] for b in d.get("basis", [])} & xev:
                continue
            fs = [f for f in cons["findings"] if f.get("data", {}).get("rule") == "deleted_executable_content" and f["data"].get("sha256") == d["data"]["sha256"]]
            out.append({"rule": "deleted_file_matches_executable", "members": [x["item_id"], d["item_id"]] + [f["item_id"] for f in fs], "items": [x, d] + fs, "confidence": 0.95,
                        "title": f"Deleted file {d['data']['path']} is byte-identical to an analysed executable (sha256 {d['data']['sha256'][:12]}…)",
                        "explanation": f"The recovered content of deleted inode {d['data']['inode']} ({d['data']['bytes']} bytes) has the same SHA-256 as the executable evidence item.",
                        "not_established": "Identical bytes show the same file existed on that filesystem; they do not show who deleted it, when, or whether it was run.",
                        "severity": "high" if fs else "medium", "window": None})
    return out


def _download_then_deleted(cons: dict) -> list:
    """A browser download record and a deleted filesystem entry (or recovered deleted file) share the same file name, in different evidence."""
    out = []
    dls = [e for e in cons["timeline"] if e["kind"] == "browser.download" and e.get("data", {}).get("file")]
    dels = [o for o in cons["observations"] if o.get("data", {}).get("artifact") in ("deleted_entry", "deleted_file_content") and o["data"].get("path")]
    for dl in dls:
        name = dl["data"]["file"].lower()
        dev = {b["evidence_id"] for b in dl.get("basis", [])}
        for d in dels:
            if d["data"]["path"].replace("\\", "/").rsplit("/", 1)[-1].lower() != name or {b["evidence_id"] for b in d.get("basis", [])} & dev:
                continue
            out.append({"rule": "download_then_deleted_name", "members": [dl["event_id"], d["item_id"]], "items": [d], "events": [dl], "confidence": 0.55,
                        "title": f"Downloaded file '{dl['data']['file']}' has the same name as a deleted filesystem entry",
                        "explanation": f"The browser recorded a download of '{dl['data']['file']}' (from {dl['data'].get('source_host') or 'unknown host'}) at {dl['normalized_utc']}; the filesystem lists a deleted file {d['data']['path']}.",
                        "not_established": "A shared file name is weak evidence: it does not show the deleted file is the downloaded one (compare hashes if available).",
                        "severity": "medium", "window": None})
    return out


def _dns_browser_visit(cons: dict) -> list:
    """A DNS query in a capture names a host that a browser history (other evidence) shows as visited."""
    out = []
    dns = [o for o in cons["observations"] if o.get("data", {}).get("qname")]
    vis = [o for o in cons["observations"] if o.get("data", {}).get("host") and "visits" in o["data"]]
    by: dict = {}
    for q in dns:
        by.setdefault(q["data"]["qname"].lower().rstrip("."), []).append(q)
    for v in vis:
        h = v["data"]["host"].lower().rstrip(".")
        qs = [q for q in by.get(h, []) if {b["evidence_id"] for b in q.get("basis", [])}.isdisjoint({b["evidence_id"] for b in v.get("basis", [])})]
        if not qs:
            continue
        out.append({"rule": "dns_query_matches_browser_visit", "members": [v["item_id"]] + [q["item_id"] for q in qs], "items": [v] + qs, "confidence": 0.7,
                    "title": f"Host {h} appears in both the browser history and the network capture",
                    "explanation": f"The browser history shows {v['data']['visits']} visit(s) to {h}; the capture contains {len(qs)} DNS quer{'y' if len(qs) == 1 else 'ies'} for it.",
                    "not_established": "The capture does not show which process issued the lookup, and the two sources may cover different time ranges.",
                    "severity": "low", "window": None})
    return out


def _binary_indicator_in_capture(cons: dict) -> list:
    """An IPv4 address or host name embedded in an executable (FLOSS strings) is the peer of a captured flow, or the name of a captured DNS query,
    in OTHER evidence."""
    out = []
    flows = [o for o in cons["observations"] if o.get("data", {}).get("proto") and o["data"].get("src")]
    dns = [o for o in cons["observations"] if o.get("data", {}).get("qname")]
    for b in (o for o in cons["observations"] if o.get("data", {}).get("rule") == "binary_embedded_network_indicators"):
        bev = {x["evidence_id"] for x in b.get("basis", [])}
        other = lambda o: {x["evidence_id"] for x in o.get("basis", [])}.isdisjoint(bev)      # noqa: E731
        for ip in b["data"].get("ips", []):
            hits = [o for o in flows if ip in (o["data"]["src"], o["data"]["dst"]) and other(o)]
            if hits:
                pk = sum(h["data"].get("packets", 0) for h in hits)
                out.append({"rule": "binary_address_in_capture", "members": [b["item_id"]] + [h["item_id"] for h in hits], "items": [b] + hits, "confidence": 0.6,
                            "title": f"Address {ip} embedded in an executable appears in the network capture",
                            "explanation": f"The string {ip} is present in the executable; {len(hits)} capture flow observation(s) with {pk} packet(s) involve the same address.",
                            "not_established": "The capture does not show which program produced the traffic, and an embedded string is not proof the program uses it.",
                            "severity": "medium", "window": None})
        for h in b["data"].get("hosts", []):
            qs = [q for q in dns if q["data"]["qname"].lower().rstrip(".") == h and other(q)]
            if qs:
                out.append({"rule": "binary_host_in_dns", "members": [b["item_id"]] + [q["item_id"] for q in qs], "items": [b] + qs, "confidence": 0.6,
                            "title": f"Host {h} embedded in an executable was looked up in the network capture",
                            "explanation": f"The host name {h} is present in the executable; the capture contains {len(qs)} DNS quer{'y' if len(qs) == 1 else 'ies'} for it.",
                            "not_established": "The capture does not show which process issued the lookup, and an embedded string is not proof the program uses it.",
                            "severity": "medium", "window": None})
    return out


RULES = (_shared_address, _persistence, _win_service_after_logon, _amcache_hash_match, _deleted_hash_match, _download_then_deleted, _dns_browser_visit,
         _binary_indicator_in_capture)


def correlate(cons: dict) -> list:
    """Pure function of the consolidated result; the output order is deterministic."""
    found = []
    for rule in RULES:
        found += rule(cons)
    uniq: dict = {}
    for c in found:
        uniq.setdefault(_cid(c["rule"], c["members"]), c)
    return [{**c, "correlation_id": k} for k, c in sorted(uniq.items())]


def apply_correlations(cons: dict, *, request_id: str = "") -> dict:
    """Adds `correlations` (each with its explanation and members) and one evidence-linked finding per correlation whose members all carry evidence."""
    cors = correlate(cons)
    # One in-process consolidation pass per terminal request. Persist its identity at execution.
    source = dict(SOURCE)
    if request_id and cors:
        source["task_id"] = f"{request_id}:correlate"
        cons["correlation_run"] = {**source, "tool": "engine.correlation", "version": "1"}
    out, have = [], {f["item_id"] for f in cons["findings"]}
    for c in cors:
        items = c.pop("items")
        events = c.pop("events", [])
        basis = _basis(items + events)
        rec = {k: v for k, v in c.items() if k != "window"}
        rec["window_utc"] = [_iso(x) for x in c["window"]] if c.get("window") else None
        rec["evidence_ids"] = sorted({b["evidence_id"] for b in basis})
        rec["link"] = (lookup(c["rule"]) or {}).get("link") or "inferred"      # verified only for exact-identity rules; an unknown rule is never called verified
        out.append(rec)
        if basis and all(i.get("basis") for i in items + events):
            fid = hashlib.sha256(("corr:" + c["correlation_id"]).encode()).hexdigest()[:24]
            if fid not in have:
                cons["findings"].append({"kind": "finding", "item_id": fid, "title": c["title"], "detail": c["explanation"] + " Not established: " + c["not_established"],
                                         "severity": c["severity"], "confidence": c["confidence"], "basis": basis,
                                         "data": {"rule": c["rule"], "correlation_id": c["correlation_id"], "members": c["members"]}, "source": dict(source)})
    cons["correlations"] = out
    return cons
