"""Investigation Manager review: the deterministic second pass over a finished investigation. PURE: it reads only what the report builder already
holds (evidence rows with their per-task outcomes, findings, correlations, timeline counts) and produces

  coverage         per evidence item: what was classified, which specialists applied, what completed, failed or did not apply, and a status
  gaps             plain statements of what was NOT examined and why
  recommendations  next evidence to collect, analyses to re-run or items needing manual review, each tied to the findings or evidence that
                   motivate it. They are RECOMMENDATIONS, never findings, and nothing here collects or runs anything
  pivots           literal values (addresses, accounts, hashes, hosts) that appear in findings from two or more evidence items: the equality is a
                   fact, what it means (same actor, same event) is not established
  explanations     one record per finding: the rule's catalog entry, the agent and task that produced it, the tools and versions that ran, and the
                   evidence (hash + locator) it rests on

No model is consulted and nothing is guessed: an empty list says it is empty."""
from __future__ import annotations

from typing import Any

from .rule_catalog import NATURE_MEANING, lookup

BASE_CAPS = ("evidence.verify_integrity", "evidence.describe", "evidence.classify")
NOT_APPLICABLE = ("condition_not_met", "dependency_skipped")
LINUX = ("linux_auth_log", "linux_passwd", "linux_crontab", "linux_shell_history", "linux_utmp")
WINDOWS = ("evtx", "registry_hive", "windows_lnk", "windows_prefetch", "ntfs_mft", "ntfs_usnjrnl", "windows_recycle_bin", "windows_scheduled_task", "ole_compound_file", "windows_custom_destinations", "windows_powershell_history", "ese_database")
SIGNIN_LINUX = ("ssh_success_after_failures",)
SIGNIN_WIN = ("win_logon_after_failures",)
SIGNIN_CLOUD = ("cloud_success_after_failures", "cloud_password_spray", "cloud_mfa_fatigue")
SIGNIN_VPN = ("netlog_vpn_success_after_failures", "netlog_vpn_password_spray", "netlog_vpn_multiple_sources")
PHISH = ("email_auth_failure", "email_display_name_spoof", "email_link_text_mismatch", "email_reply_to_mismatch")
MALWARE_HIGH = ("injection_imports", "high_entropy_code_section", "yara", "capa", "floss_obfuscated_strings", "deleted_executable_content")
LOG_GAP = ("win_log_cleared", "cloud_logging_disabled")
PIVOT_KEYS = ("ip", "ips", "assigned_ips", "src", "dst", "user", "account", "accounts", "sha256", "sha1", "host", "hosts", "source_host", "principal")
MAX_PIVOTS = 50


def _ev_of(f: dict) -> set:
    return {b.get("evidence_id") for b in f.get("basis", []) if b.get("evidence_id")}


def coverage(ev_rows: list, findings: list) -> list:
    out = []
    for e in ev_rows:
        rows = e["analysis"]
        verify = next((r for r in rows if r["capability"] == "evidence.verify_integrity"), None)
        spec = [r for r in rows if r["capability"] not in BASE_CAPS]
        applied = [r for r in spec if not (r["state"] == "cancelled" and r["reason"].split(":")[0] in NOT_APPLICABLE)]
        done = [r for r in applied if r["state"] == "completed"]
        bad = [r for r in applied if r["state"] != "completed"]
        n_f = sum(1 for f in findings if e["evidence_id"] in _ev_of(f) and (f.get("data") or {}).get("rule"))      # rule findings; integrity checks are not counted
        if verify is None or verify["state"] != "completed":
            status, why = "not_analysed", "integrity verification did not complete" + (f" ({verify['reason']})" if verify and verify["reason"] else "")
        elif e["classification"] in ("unknown", "not classified"):
            status, why = "not_analysed", "no supported format was recognised, so no specialist applied"
        elif not applied:
            status, why = "not_analysed", f"no specialist analyses '{e['classification']}' content"
        elif bad and not done:
            status, why = "not_analysed", "every applicable specialist failed"
        elif bad:
            status, why = "partially_analysed", f"{len(bad)} of {len(applied)} applicable specialist task(s) did not complete"
        else:
            status, why = "analysed", f"{len(done)} applicable specialist task(s) completed"
        out.append({"evidence_id": e["evidence_id"], "classification": e["classification"], "status": status, "reason": why, "rule_findings": n_f,
                    "specialists": [{"capability": r["capability"], "node": r["node"], "state": r["state"], "reason": r["reason"]} for r in applied],
                    "not_applicable": sorted({r["capability"] for r in spec if r not in applied})})
    return out


def _rec(out: list, kind: str, text: str, findings=(), evidence=()) -> None:
    rid = f"R{len(out) + 1}"
    out.append({"id": rid, "kind": kind, "text": text, "because_findings": sorted(set(findings))[:20], "because_evidence": sorted(set(evidence))[:10]})


def recommendations(cov: list, findings: list, timeline_unplaced: int) -> list:
    out: list = []
    types = {c["classification"] for c in cov}
    by_rule: dict = {}
    for f in findings:
        r = (f.get("data") or {}).get("rule")
        if r:
            by_rule.setdefault(r, []).append(f)
    ids = lambda rules: [f["item_id"] for r in rules for f in by_rule.get(r, [])]          # noqa: E731
    for c in cov:
        if c["classification"] in ("unknown", "not classified") and c["status"] == "not_analysed" and "integrity" not in c["reason"]:
            _rec(out, "manual_review", "Identify this item's format: export it to a supported type (docs/spec/ENGINE.md lists them) or examine it manually. "
                                       "Nothing in it was analysed.", evidence=[c["evidence_id"]])
        if "integrity" in c["reason"]:
            _rec(out, "manual_review", "The stored copy did not verify against its recorded hash. Investigate the storage and custody record before relying on this item.",
                 evidence=[c["evidence_id"]])
        if c["classification"] == "archive":
            _rec(out, "collect", "ARGUS does not open archives. Extract it in a controlled environment and ingest the members as separate evidence.", evidence=[c["evidence_id"]])
        for s in c["specialists"]:
            if s["state"] != "completed":
                _rec(out, "rerun", f"Re-run {s['capability']} after resolving the cause: {s['reason'] or s['state']}.", evidence=[c["evidence_id"]])
    if ids(SIGNIN_LINUX) and not ({"linux_shell_history", "linux_crontab"} & types):
        _rec(out, "collect", "A login followed repeated failures. Collect the host's shell history and persistence locations (endpoint profiles linux_shell_history and "
                             "linux_persistence) to see what the session did.", findings=ids(SIGNIN_LINUX))
    if ids(SIGNIN_WIN) and not ({"windows_prefetch", "registry_hive"} & types):
        _rec(out, "collect", "A logon followed repeated failures. Collect Prefetch, the registry hives and further event logs (Sysmon, PowerShell) from the host for "
                             "the period after the logon.", findings=ids(SIGNIN_WIN))
    if ids(SIGNIN_CLOUD):
        _rec(out, "collect", "Sign-in attacks are recorded. Collect the identity provider's audit log and the affected accounts' activity (mailbox, file and admin "
                             "audit) for the same period, and check whether the source addresses appear in other tenants' logs.", findings=ids(SIGNIN_CLOUD))
    if ids(SIGNIN_VPN):
        _rec(out, "collect", "VPN login attacks or unusual VPN logins are recorded. Collect the VPN concentrator's session and address-assignment logs and the "
                             "endpoint and identity logs for the affected accounts and assigned addresses for the period after the login.", findings=ids(SIGNIN_VPN))
    if ids(("email_risky_attachment",)):
        _rec(out, "collect", "A risky attachment was identified by its hash and signature only. Export it from the mail store (match the listed SHA-256) and "
                             "ingest it as separate evidence for static analysis; check the recipients' endpoints for the same hash.",
             findings=ids(("email_risky_attachment",)))
    if ids(PHISH) and "network_log" not in types:
        _rec(out, "collect", "Messages show impersonation or deceptive links. Collect proxy and DNS logs for the recipients' hosts to see whether any linked "
                             "domain was visited, and the mailbox audit log for replies or forwarding.", findings=ids(PHISH))
    mal = ids(MALWARE_HIGH)
    if mal and "memory_image" not in types:
        _rec(out, "collect", "Static analysis flagged an executable. If the host is still running, acquire its memory before any reboot, and collect its event logs "
                             "or auth logs for the time the file appeared. The file was never executed by ARGUS.", findings=mal)
    if mal and "pcap" not in types:
        _rec(out, "collect", "No network capture is in scope. A capture or proxy/DNS logs from the host's network would show whether the indicators in the file were "
                             "contacted.", findings=mal)
    if ids(LOG_GAP):
        _rec(out, "collect", "Logging was cleared or disabled. Collect an independent copy covering the gap (SIEM, log forwarder, organisation trail or sink) and "
                             "treat the absence of events in that period as unknown, not as inactivity.", findings=ids(LOG_GAP))
    if ids(("cloud_mail_forwarding",)):
        _rec(out, "collect", "Mail forwarding was configured. Export the mailbox audit records (MailItemsAccessed) and message trace for the mailbox and the forwarding "
                             "destinations.", findings=ids(("cloud_mail_forwarding",)))
    if ids(("pcap_beaconing", "syn_port_scan", "dns_long_labels")) and not ({"evtx", "windows_prefetch", "linux_auth_log", "executable", "memory_image"} & types):
        _rec(out, "collect", "Network patterns point to internal hosts. Collect endpoint artefacts (event logs, Prefetch, auth logs) from those hosts to identify the "
                             "process responsible.", findings=ids(("pcap_beaconing", "syn_port_scan", "dns_long_labels")))
    if timeline_unplaced:
        _rec(out, "manual_review", f"{timeline_unplaced} timeline event(s) have no time zone and were not placed. Establish each source's time zone from its "
                                   "configuration before ordering them against other evidence.")
    return out


def _values(d: Any, key: str) -> list:
    v = d.get(key) if isinstance(d, dict) else None
    if isinstance(v, str) and v:
        return [v.lower() if key in ("sha256", "sha1", "host", "hosts", "source_host") else v]
    if isinstance(v, list):
        return [x.lower() if key in ("hosts",) else x for x in v if isinstance(x, str) and x][:50]
    return []


def pivots(findings: list) -> list:
    idx: dict = {}
    for f in findings:
        evs = _ev_of(f)
        for k in PIVOT_KEYS:
            kind = {"ips": "ip", "src": "ip", "dst": "ip", "accounts": "account", "user": "account", "principal": "account", "hosts": "host", "source_host": "host"}.get(k, k)
            for v in _values(f.get("data") or {}, k):
                e = idx.setdefault((kind, v), {"evidence": set(), "findings": set()})
                e["evidence"] |= evs
                e["findings"].add(f["item_id"])
    out = [{"kind": k, "value": v, "evidence_ids": sorted(e["evidence"]), "finding_ids": sorted(e["findings"])[:20],
            "meaning": "The same literal value appears in findings from these evidence items. That is a fact about the records; whether it is the same "
                       "actor, host or event is not established."}
           for (k, v), e in idx.items() if len(e["evidence"]) >= 2]
    out.sort(key=lambda p: (-len(p["evidence_ids"]), p["kind"], p["value"]))
    return out[:MAX_PIVOTS]


def explanation(f: dict, src: dict, task_prov: dict, review_status: str) -> dict:
    """Explanation record of ONE finding. `f` is the consolidated finding, `task_prov` maps task node -> tool provenance list."""
    rule = (f.get("data") or {}).get("rule", "")
    cat = lookup(rule) if rule else None
    node = src.get("node", "")
    return {
        "method": "deterministic_rule" if rule else "deterministic_check",
        "rule": rule,
        "catalogued": cat is not None,
        "rule_entry": cat or {"note": (f"Produced by {src.get('agent', 'an agent')} without a rule id (for example the integrity check against the recorded hash); "
                                       "its detail and evidence basis state what was compared.") if not rule else f"Rule '{rule}' has no catalog entry."},
        "nature_meaning": NATURE_MEANING.get((cat or {}).get("nature", ""), ""),
        "link": (cat or {}).get("link"),
        "produced_by": {"agent": src.get("agent", ""), "task_node": node, "task_id": src.get("task_id", ""),
                        "also_from": [{"agent": a.get("agent", ""), "task_node": a.get("node", "")} for a in f.get("also_from", [])][:10]},
        "tools": [{"tool": p.get("tool") or p.get("tool_id"), "version": p.get("version") or p.get("tool_version")} for p in task_prov.get(node, [])][:20],
        "evidence": [{"evidence_id": b.get("evidence_id"), "sha256": b.get("sha256"), "locator": b.get("locator")} for b in f.get("basis", [])][:20],
        "severity": f.get("severity"), "confidence": f.get("confidence"),
        "severity_basis": ("Fixed by the rule for this pattern (see rule_entry)" if rule else "Fixed by the check") + "; not a measured probability.",
        "review_status": review_status,
    }


def review(ev_rows: list, findings: list, timeline_unplaced: int) -> dict:
    cov = coverage(ev_rows, findings)
    gaps = [f"{c['evidence_id']}: {c['status'].replace('_', ' ')}: {c['reason']}" for c in cov if c["status"] != "analysed"]
    return {"coverage": cov, "gaps": gaps, "recommendations": recommendations(cov, findings, timeline_unplaced), "pivots": pivots(findings),
            "note": "Deterministic review by the Investigation Manager. Recommendations are suggestions for the examiner, not findings; nothing was collected or run."}
