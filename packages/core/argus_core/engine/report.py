"""Investigation report for a finished engine request, built ONLY from recorded data (case, evidence records and hashes, engine tasks, their validated
results, the consolidated result). Nothing here runs a tool, calls a model or fills a gap: an empty section says it is empty, a skipped or failed analysis
is listed as such, and the absence of findings is never described as "clean". The JSON form is authoritative (its sha256 is inside it); HTML and PDF are
rendered from that JSON and show the same hash."""
from __future__ import annotations

import hashlib
import html
import io
import json
import re
from datetime import datetime
from typing import Any, Optional

from ..errors import ToolUnavailableError
from .manager import explanation, review
from .verifier import verify_findings
from .schema import canonical

REPORT_VERSION = 2                     # 2: manager_review (coverage, gaps, recommendations, pivots) and a per-finding explanation record
_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
SENSITIVE = re.compile(r"(?i)(password|passwd|secret|token|api[_-]?key|authorization|cookie)\s*[=:]\s*\S+")
SEV = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, None: 5}


def clean(v: Any, n: int = 600) -> str:
    s = SENSITIVE.sub(lambda m: m.group(1) + "=[redacted]", _CTRL.sub("", str(v)))
    return s if len(s) <= n else s[:n - 1] + "…"


def task_coverage(evidence_ids, tasks):
    classes: dict = {}
    cover: dict = {ev: [] for ev in evidence_ids}
    ran: dict = {}
    prov_by_node: dict = {}
    for t in tasks:
        ev = (t["spec"].get("inputs") or {}).get("evidence_id")
        res = (t.get("result") or {}).get("result") or {}
        if t["capability"] == "evidence.classify" and t["state"] == "completed":
            classes[ev] = res.get("output", {})
        prov_by_node[t["node"]] = list(res.get("provenance", []))
        for p in res.get("provenance", []):
            ran[(p.get("tool_id") or p.get("tool") or "?", str(p.get("version") or p.get("tool_version") or "?"))] = True
        if ev in cover:
            why = t["error_message"] if t["state"] != "completed" else ""
            cover[ev].append({"node": t["node"], "capability": t["capability"], "state": t["state"], "reason": clean(t["error_code"] or "") + (": " + clean(why, 200) if why else "")})
    return classes, cover, ran, prov_by_node


def build_report(*, case: dict, evidence: list, request: dict, tasks: list, consolidated: dict, tools: list, generated_at: str, reviews: Optional[dict] = None,
                 ai_agents: tuple = ()) -> dict:
    """`tools`: [{id, version, availability, availability_detail}] of the registry as it is NOW (reported separately from what ran)."""
    cons = consolidated or {}
    classes, cover, ran, prov_by_node = task_coverage([e["id"] for e in evidence], tasks)
    run = cons.get("correlation_run") or {}
    if (run.get("task_id") == f"{request['id']}:correlate" and run.get("node") == "correlate"
            and run.get("agent") == run.get("tool") == "engine.correlation" and run.get("version")):
        prov_by_node["correlate"] = [run]
        ran[(run["tool"], run["version"])] = True
    ev_rows = [{"evidence_id": e["id"], "filename": clean(e["original_filename"], 200), "size_bytes": e["size_bytes"], "sha256": e["sha256"], "sha1": e.get("sha1", ""), "md5": e.get("md5", ""),
                "uploaded_by": e["uploaded_by"], "uploaded_at": e["uploaded_at"], "state": e["state"],
                "classification": classes.get(e["id"], {}).get("evidence_type", "not classified"), "signature": classes.get(e["id"], {}).get("signature", ""),
                "analysis": cover[e["id"]]} for e in evidence]
    findings = sorted(cons.get("findings", []), key=lambda f: (SEV.get(f.get("severity"), 5), f["title"]))
    fnd = [{"item_id": f["item_id"], "title": clean(f["title"]), "detail": clean(f.get("detail", ""), 1200), "severity": f.get("severity"), "confidence": f.get("confidence"),
            "origin": f.get("source", {}).get("agent", ""), "basis": f.get("basis", []), "review_status": (reviews or {}).get(f["item_id"], [{}])[-1].get("decision", "unreviewed"), "review_history": (reviews or {}).get(f["item_id"], []), "rule": f.get("data", {}).get("rule", ""),
            "correlation_id": f.get("data", {}).get("correlation_id", ""),
            "explanation": explanation(f, f.get("source", {}), prov_by_node, (reviews or {}).get(f["item_id"], [{}])[-1].get("decision", "unreviewed"))} for f in findings]
    sev: dict = {}
    for f in fnd:
        sev[f["severity"] or "unrated"] = sev.get(f["severity"] or "unrated", 0) + 1
    states = cons.get("counts", {})
    unrev = sum(1 for f in fnd if f["review_status"] == "unreviewed")
    fp = [f for f in fnd if f["review_status"] == "false_positive"]
    not_done = [{"node": k, **{x: v[x] for x in ("state", "error_code") if x in v}} for k, v in cons.get("tasks", {}).items() if v["state"] != "completed"]
    summary = (f"Investigation of {len(ev_rows)} evidence item(s) in case '{clean(case['name'], 100)}': {len(fnd)} finding(s)"
               + (" (" + ", ".join(f"{n} {k}" for k, n in sorted(sev.items(), key=lambda x: SEV.get(x[0], 5))) + ")" if fnd else "")
               + f", {len(cons.get('correlations', []))} correlation(s), {len(cons.get('timeline', []))} placed and {len(cons.get('timeline_unplaced', []))} unplaced timeline event(s). "
               f"{states.get('completed', 0)} task(s) completed, {len(cons.get('skipped', []))} skipped, {len(cons.get('errors', []))} failed.")
    body = {
        "report_version": REPORT_VERSION, "generated_at": generated_at, "request_id": request["id"], "request_status": request["status"],
        "case": {"id": case["id"], "name": clean(case["name"], 200), "description": clean(case.get("description", ""), 1000), "created_at": case.get("created_at", "")},
        "executive_summary": summary,
        "scope": {"evidence_ids": [e["evidence_id"] for e in ev_rows], "submitted_by": request.get("requested_by", ""), "submitted_at": request.get("created_at", "")},
        "evidence": ev_rows,
        "methodology": "Each evidence item was integrity-verified against its recorded hash, classified by file signature (never by extension), then routed to the specialists "
                       "whose capability and tool were available. Findings come from deterministic rules over parsed records; correlations are deterministic and list their members.",
        "tools_used": [{"tool": a, "version": b} for (a, b) in sorted(ran)],
        "tool_availability": [{"tool": t["id"], "version": t["version"], "status": t["availability"], "detail": clean(t["availability_detail"], 200)} for t in tools],
        "coverage": {"tasks_by_state": states, "not_completed": not_done, "skipped": cons.get("skipped", []), "errors": cons.get("errors", [])},
        "findings": fnd,
        "timeline": [{"when_utc": e["normalized_utc"], "kind": e["kind"], "description": clean(e["description"], 300), "source_timestamp": clean(e["source_timestamp"], 80),
                      "timezone_basis": e.get("timezone_basis"), "precision": e.get("precision"), "uncertain": e.get("uncertain", False), "evidence": [b["evidence_id"] for b in e["basis"]],
                      "locator": e.get("source_field", "")} for e in cons.get("timeline", [])][:500],
        "timeline_unplaced": [{"kind": e["kind"], "description": clean(e["description"], 300), "source_timestamp": clean(e["source_timestamp"], 80), "note": "no UTC placement without an assumption"}
                              for e in cons.get("timeline_unplaced", [])][:200],
        "correlations": [{k: c[k] for k in ("correlation_id", "rule", "title", "explanation", "not_established", "confidence", "severity", "evidence_ids", "members", "window_utc")} | {"link": c.get("link", "inferred")}
                         for c in cons.get("correlations", [])],
        "limitations": sorted({clean(w["warning"], 400) for w in cons.get("warnings", [])}),
        "unavailable_capabilities": [t for t in [{"tool": t["id"], "status": t["availability"], "detail": clean(t["availability_detail"], 200)} for t in tools] if t["status"] not in ("available", "degraded")],
        "manager_review": review(ev_rows, findings, len(cons.get("timeline_unplaced", []))),
        "analyst_notes": [],
        "conclusion": ("No findings were produced. This reflects only what the executed analyses could examine (see coverage and limitations); it does not show the evidence is clean."
                       if not fnd else f"{len(fnd)} finding(s) are reported, {unrev} not yet reviewed by an analyst, {len(fp)} marked false positive by an analyst (kept in the report with their history). Each cites the evidence it rests on; hypotheses and unexamined data are not included."),
        "appendix": {"finding_ids": [f["item_id"] for f in fnd], "observation_count": len(cons.get("observations", [])), "indicator_count": len(cons.get("indicators", [])),
                     "request_params_sha256": hashlib.sha256(canonical(request.get("params", {})).encode()).hexdigest()},
    }
    body["verification"] = verify_findings(body, ai_agents=ai_agents)         # additive field: the Verifier gate (engine/verifier.py), covered by the report hash
    body["sha256"] = hashlib.sha256(canonical(body).encode()).hexdigest()
    return body


def render_timesketch(r: dict) -> str:
    """The report's PLACED timeline as Timesketch JSONL (one event per line: `message`, `datetime`, `timestamp_desc` are the fields Timesketch's
    importer requires; the rest are Ravnir provenance attributes). Unplaced events are omitted: Timesketch needs a time and Ravnir never assumes one.
    Every line carries the report hash, so an imported sketch can be traced back to the exact report it came from."""
    out = []
    for t in r["timeline"]:
        try:
            us = int(datetime.fromisoformat(t["when_utc"].replace("Z", "+00:00")).timestamp() * 1_000_000)
        except (ValueError, AttributeError, TypeError):
            continue
        out.append(json.dumps({"message": t["description"], "datetime": t["when_utc"], "timestamp": us, "timestamp_desc": t["kind"], "data_type": "argus:timeline",
                               "argus_source_timestamp": t["source_timestamp"], "argus_timezone_basis": t["timezone_basis"], "argus_precision": t["precision"],
                               "argus_uncertain": bool(t["uncertain"]), "argus_evidence_ids": ",".join(t["evidence"]), "argus_locator": t["locator"],
                               "argus_case_id": r["case"]["id"], "argus_request_id": r["request_id"], "argus_report_sha256": r["sha256"]},
                              ensure_ascii=False, sort_keys=True))
    return "\n".join(out) + ("\n" if out else "")


def verify_report(rep: dict) -> bool:
    b = {k: v for k, v in rep.items() if k != "sha256"}
    return hashlib.sha256(canonical(b).encode()).hexdigest() == rep.get("sha256")


def _e(x: Any) -> str:
    return html.escape(str(x), quote=True)


def render_html(r: dict) -> str:
    """Self-contained (no scripts, no external resources); every value is escaped."""
    h = [f"<!doctype html><html lang=en><meta charset=utf-8><title>Ravnir investigation report</title><style>body{{font:14px/1.5 sans-serif;max-width:60em;margin:2em auto;padding:0 1em}}"
         "table{border-collapse:collapse;width:100%}td,th{border:1px solid #bbb;padding:4px 6px;text-align:left;vertical-align:top}th{background:#eee}code{font-size:12px}</style>",
         f"<h1>Ravnir Investigation Report</h1><p>Case <b>{_e(r['case']['name'])}</b> ({_e(r['case']['id'])}) · request {_e(r['request_id'])} ({_e(r['request_status'])}) · generated {_e(r['generated_at'])}<br>"
         f"Report sha256 <code>{_e(r['sha256'])}</code></p>", "<h2>Executive summary</h2><p>" + _e(r["executive_summary"]) + "</p>"]
    def table(head, rows):
        return "<table><tr>" + "".join(f"<th>{_e(x)}</th>" for x in head) + "</tr>" + "".join("<tr>" + "".join(f"<td>{_e(c)}</td>" for c in row) + "</tr>" for row in rows) + "</table>" if rows else "<p><i>None.</i></p>"
    h.append("<h2>Scope and case</h2><p>" + _e(r["case"]["description"] or "(no description)") + "</p>")
    h.append("<h2>Evidence inventory and integrity</h2>" + table(["Evidence", "File", "Type (by signature)", "Size", "SHA-256"], [[e["evidence_id"], e["filename"], e["classification"], e["size_bytes"], e["sha256"]] for e in r["evidence"]]))
    h.append("<h2>Methodology</h2><p>" + _e(r["methodology"]) + "</p>")
    h.append("<h2>Tools and versions used</h2>" + table(["Tool", "Version"], [[t["tool"], t["version"]] for t in r["tools_used"]]))
    h.append("<h2>Analysis coverage</h2>" + table(["Evidence", "Task", "Capability", "State", "Reason"], [[e["evidence_id"], a["node"], a["capability"], a["state"], a["reason"]] for e in r["evidence"] for a in e["analysis"]]))
    h.append("<h2>Findings</h2>" + table(["Severity", "Confidence", "Finding", "Evidence", "Review"], [[f["severity"] or "unrated", f["confidence"], f["title"] + " — " + f["detail"], "; ".join(f"{b['evidence_id']}" + (f" ({b['locator']})" if b.get("locator") else "") for b in f["basis"]), f["review_status"]] for f in r["findings"]]))
    h.append("<h2>Timeline (UTC)</h2>" + table(["When (UTC)", "Event", "Source timestamp", "Zone basis", "Precision"], [[t["when_utc"], t["description"], t["source_timestamp"], t["timezone_basis"], t["precision"]] for t in r["timeline"]]))
    if r["timeline_unplaced"]:
        h.append("<h3>Unplaced events</h3>" + table(["Event", "Source timestamp", "Note"], [[t["description"], t["source_timestamp"], t["note"]] for t in r["timeline_unplaced"]]))
    h.append("<h2>Correlations</h2>" + table(["Correlation", "Explanation", "Not established", "Confidence"], [[c["title"], c["explanation"], c["not_established"], c["confidence"]] for c in r["correlations"]]))
    mr = r.get("manager_review") or {}
    if mr:
        h.append("<h2>Investigation review</h2><p>" + _e(mr["note"]) + "</p>" + table(["Evidence", "Type", "Status", "Reason", "Rule findings"],
                 [[c["evidence_id"], c["classification"], c["status"].replace("_", " "), c["reason"], c["rule_findings"]] for c in mr["coverage"]]))
        h.append("<h3>Recommended next steps (not findings)</h3>" + table(["Id", "Kind", "Recommendation", "Because of"],
                 [[x["id"], x["kind"], x["text"], ", ".join(x["because_findings"] + x["because_evidence"])] for x in mr["recommendations"]]))
        h.append("<h3>Shared values across evidence</h3>" + table(["Kind", "Value", "Evidence", "Meaning"], [[p["kind"], p["value"], ", ".join(p["evidence_ids"]), p["meaning"]] for p in mr["pivots"]]))
    if r["findings"] and "explanation" in r["findings"][0]:
        h.append("<h3>How each finding was produced</h3>" + table(["Finding", "Rule", "What the rule checks", "Thresholds", "Also caused by", "Limits", "Agent / tools"],
                 [[f["title"], f["rule"] or "(check)", (f["explanation"]["rule_entry"].get("logic") or f["explanation"]["rule_entry"].get("note", "")),
                   f["explanation"]["rule_entry"].get("thresholds", ""), f["explanation"]["rule_entry"].get("benign", ""), f["explanation"]["rule_entry"].get("limits", ""),
                   f["explanation"]["produced_by"]["agent"] + " / " + ", ".join(f"{t['tool']} {t['version']}" for t in f["explanation"]["tools"])] for f in r["findings"]]))
    v = r.get("verification")
    if v:
        h.append("<h2>Verification</h2><p>" + _e(f"{v['verdict'].capitalize()}: {v['checked']} finding(s) checked for evidence, hash, run, tool, rule and rating; "
                 f"{v['problem_count']} problem(s), {v['warning_count']} warning(s). ") + _e(v["note"]) + "</p>")
    h.append("<h2>Limitations</h2>" + ("<ul>" + "".join(f"<li>{_e(x)}</li>" for x in r["limitations"]) + "</ul>" if r["limitations"] else "<p><i>None recorded.</i></p>"))
    h.append("<h2>Unavailable capabilities</h2>" + table(["Tool", "Status", "Detail"], [[t["tool"], t["status"], t["detail"]] for t in r["unavailable_capabilities"]]))
    h.append("<h2>Skipped analysis</h2>" + table(["Task", "Reason"], [[s["node"], s["reason"]] for s in r["coverage"]["skipped"]]))
    h.append("<h2>Errors</h2>" + table(["Task", "State", "Code", "Message"], [[x["node"], x["state"], x["code"], x["message"]] for x in r["coverage"]["errors"]]))
    h.append("<h2>Analyst notes</h2>" + ("<p><i>None recorded.</i></p>" if not r["analyst_notes"] else "<ul>" + "".join(f"<li>{_e(n)}</li>" for n in r["analyst_notes"]) + "</ul>"))
    h.append("<h2>Conclusion</h2><p>" + _e(r["conclusion"]) + "</p>")
    h.append("<h2>Appendix</h2><p>Request parameters sha256: <code>" + _e(r["appendix"]["request_params_sha256"]) + "</code>; observations: " + _e(r["appendix"]["observation_count"]) + "; indicators: " + _e(r["appendix"]["indicator_count"]) + "</p>")
    return "".join(h)


def render_pdf(r: dict) -> bytes:
    try:
        from reportlab.lib import colors  # type: ignore[import-untyped]
        from reportlab.lib.pagesizes import A4  # type: ignore[import-untyped]
        from reportlab.lib.styles import getSampleStyleSheet  # type: ignore[import-untyped]
        from reportlab.lib.units import mm  # type: ignore[import-untyped]
        from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle  # type: ignore[import-untyped]
    except ImportError as e:
        raise ToolUnavailableError("PDF rendering needs reportlab (requirements/reporting.txt)") from e
    st = getSampleStyleSheet()
    small = st["BodyText"].clone("small", fontSize=7.5, leading=9)
    P = lambda t, s=st["BodyText"]: Paragraph(html.escape(str(t)).replace("\n", "<br/>"), s)   # noqa: E731
    out = io.BytesIO()
    doc = SimpleDocTemplate(out, pagesize=A4, leftMargin=15 * mm, rightMargin=15 * mm, topMargin=15 * mm, bottomMargin=15 * mm, title="Ravnir Investigation Report",
                            author="Ravnir", invariant=1, creator="Ravnir")
    S: list = [P("Ravnir Investigation Report", st["Title"]), P(f"Case {r['case']['name']} ({r['case']['id']}) | request {r['request_id']} ({r['request_status']}) | generated {r['generated_at']}"),
               P(f"Report sha256: {r['sha256']}", small), Spacer(1, 6)]
    def sec(title, text=None, head=None, rows=None, widths=None):
        S.append(P(title, st["Heading2"]))
        if text is not None:
            S.append(P(text))
        if head is not None:
            if not rows:
                S.append(P("None."))
            else:
                t = Table([[P(x, small) for x in head]] + [[P(c, small) for c in row] for row in rows], colWidths=widths, repeatRows=1)
                t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.4, colors.grey), ("BACKGROUND", (0, 0), (-1, 0), colors.lightgrey), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
                S.append(t)
    W = 180 * mm
    sec("Executive summary", r["executive_summary"])
    sec("Scope and case", r["case"]["description"] or "(no description)")
    sec("Evidence inventory and integrity", head=["Evidence", "File", "Type", "Size", "SHA-256"], rows=[[e["evidence_id"], e["filename"], e["classification"], e["size_bytes"], e["sha256"]] for e in r["evidence"]], widths=[W * .12, W * .2, W * .13, W * .08, W * .47])
    sec("Methodology", r["methodology"])
    sec("Tools and versions used", head=["Tool", "Version"], rows=[[t["tool"], t["version"]] for t in r["tools_used"]])
    sec("Analysis coverage", head=["Evidence", "Task", "State", "Reason"], rows=[[e["evidence_id"], a["node"], a["state"], a["reason"]] for e in r["evidence"] for a in e["analysis"]], widths=[W * .2, W * .2, W * .15, W * .45])
    sec("Findings", head=["Severity", "Conf.", "Finding", "Evidence", "Review"], rows=[[f["severity"] or "unrated", f["confidence"], f["title"] + " - " + f["detail"], "; ".join(b["evidence_id"] + (f" ({b['locator']})" if b.get("locator") else "") for b in f["basis"]), f["review_status"]] for f in r["findings"]], widths=[W * .09, W * .07, W * .5, W * .22, W * .12])
    sec("Timeline (UTC)", head=["When (UTC)", "Event", "Source timestamp", "Zone"], rows=[[t["when_utc"], t["description"], t["source_timestamp"], t["timezone_basis"]] for t in r["timeline"]], widths=[W * .2, W * .45, W * .22, W * .13])
    if r["timeline_unplaced"]:
        sec("Unplaced timeline events", head=["Event", "Source timestamp"], rows=[[t["description"], t["source_timestamp"]] for t in r["timeline_unplaced"]])
    sec("Correlations", head=["Correlation", "Explanation", "Not established"], rows=[[c["title"], c["explanation"], c["not_established"]] for c in r["correlations"]], widths=[W * .25, W * .5, W * .25])
    mr = r.get("manager_review") or {}
    if mr:
        sec("Investigation review", mr["note"], head=["Evidence", "Type", "Status", "Reason"], rows=[[c["evidence_id"], c["classification"], c["status"].replace("_", " "), c["reason"]] for c in mr["coverage"]], widths=[W * .25, W * .15, W * .15, W * .45])
        sec("Recommended next steps (not findings)", head=["Id", "Kind", "Recommendation"], rows=[[x["id"], x["kind"], x["text"]] for x in mr["recommendations"]], widths=[W * .07, W * .13, W * .8])
        sec("Shared values across evidence", head=["Kind", "Value", "Evidence"], rows=[[p["kind"], p["value"], ", ".join(p["evidence_ids"])] for p in mr["pivots"]], widths=[W * .12, W * .3, W * .58])
    if r["findings"] and "explanation" in r["findings"][0]:
        sec("How each finding was produced", head=["Finding", "Rule", "What the rule checks", "Limits"], rows=[[f["title"], f["rule"] or "(check)", f["explanation"]["rule_entry"].get("logic") or f["explanation"]["rule_entry"].get("note", ""), f["explanation"]["rule_entry"].get("limits", "")] for f in r["findings"]], widths=[W * .28, W * .17, W * .33, W * .22])
    sec("Limitations", "\n".join("- " + x for x in r["limitations"]) or "None recorded.")
    sec("Unavailable capabilities", head=["Tool", "Status", "Detail"], rows=[[t["tool"], t["status"], t["detail"]] for t in r["unavailable_capabilities"]])
    sec("Skipped analysis", head=["Task", "Reason"], rows=[[s["node"], s["reason"]] for s in r["coverage"]["skipped"]])
    sec("Errors", head=["Task", "State", "Code", "Message"], rows=[[x["node"], x["state"], x["code"], x["message"]] for x in r["coverage"]["errors"]])
    sec("Analyst notes", "None recorded." if not r["analyst_notes"] else "\n".join(r["analyst_notes"]))
    sec("Conclusion", r["conclusion"])
    sec("Appendix", f"Request parameters sha256: {r['appendix']['request_params_sha256']}. Observations: {r['appendix']['observation_count']}. Indicators: {r['appendix']['indicator_count']}.")
    doc.build(S)
    return out.getvalue()
