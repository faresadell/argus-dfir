"""Investigation reports built ONLY from recorded data.

`build_content` reads what the repository holds (case, evidence + hashes, custody history and its chain
verification, tool runs with versions, observations, findings with their review state) and adds explicit limitations.
It does not run tools, infer, or summarise with a model. The JSON form is authoritative (stored, hashed); the PDF is
rendered from that stored JSON and carries its sha256.

Distinctions the report always makes:
  * observation = what a tool reported (verbatim); finding = an analyst statement that cites observations;
  * a finding is "verified" only if its author classified it as an observation, it cites observations, and a
    DIFFERENT reviewer confirmed it; hypotheses stay hypotheses; unreviewed findings are labelled unreviewed.
  * an evidence item with no completed analysis is reported as NOT ANALYZED; the absence of findings is never
    presented as "clean".
"""
from __future__ import annotations

import dataclasses
import hashlib
import json
import re
from typing import Any, Optional

from .errors import ToolUnavailableError
from .models import finding_status

REPORT_FORMAT_VERSION = 3   # 2 adds `correlations` (Phase 8); 3 adds `capabilities` (Phase 19). Reports stored as version 1 or 2 stay valid and renderable
_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _evidence_analysis_status(runs: list) -> str:
    if not runs:
        return "not_analyzed"
    if any(r["status"] == "completed" for r in runs):
        return "analyzed"
    return "analysis_incomplete"


MAX_REPORT_RELATIONSHIPS = 1000
MAX_REPORT_TIMELINE = 1000      # = graph.timeline.MAX_LIMIT: the report shows the first page of each timeline section


def build_correlations(repo, case_id: str, limitations: list) -> dict:
    """The `correlations` section: the LATEST succeeded graph run of the case, read from persisted graph rows only (nothing is
    recomputed here and nothing runs in the API process). Every relationship lists the artifacts that support it with their source
    evidence, run, tool/version and observation ids. Correlations are not proof of causation."""
    from .graph.engine import duplicate_groups
    from .graph.rules import RULES
    from .graph.timeline import build_timeline
    from .graph.view import ASSURANCE_MEANING, EPISTEMIC
    runs = [r for r in repo.graph_runs_for_case(case_id) if r.status == "succeeded"]
    if not runs:
        limitations.append("No correlation run has been computed for this case: the report contains NO correlations. This does not mean "
                           "none exist.")
        return {"status": "not_computed"}
    from .graph.freshness import Freshness
    fr = Freshness(repo, case_id)
    run = fr.latest
    stale = fr.latest_status["status"] == "stale"
    for why in (fr.latest_status["reasons"] if stale else []):
        limitations.append(f"The correlation run {run.id} is STALE ({why['code']}): {why['detail']}. Request a new correlation.")
    # The report shows what the LATEST run stands for. Rows whose freshness is `superseded` (other rule/normalizer versions) or
    # `source_unavailable` (evidence quarantined/not available) are left out and counted; they stay in the database and the API.
    all_arts = repo.artifacts_for_case(case_id)
    arts = {a.id: a for a in all_arts if fr.artifact(a)["status"] in ("current", "stale")}
    ents = {e.id: e for e in repo.entities_for_case(case_id)}
    members: dict = {}
    for m in repo.memberships_for_case(case_id):
        if m.artifact_id in arts and fr.membership(m)["status"] in ("current", "stale"):
            members.setdefault(m.entity_id, []).append(m.artifact_id)
    all_rels = repo.relationships_for_case(case_id)
    rels = [r for r in all_rels if fr.relationship(r)["status"] in ("current", "stale")]
    left_out = (len(all_arts) - len(arts)) + (len(all_rels) - len(rels))
    if left_out:
        limitations.append(f"{left_out} stored graph row(s) (artifacts/relationships) are not shown: they were written under other rule or "
                           "normalizer versions than the latest correlation run used, or come from evidence that is no longer available. "
                           "They remain in the database and the API.")
    rel_out = []
    for r in rels[:MAX_REPORT_RELATIONSHIPS]:
        sup = [arts[i] for i in r.supports if i in arts]
        rel_out.append({
            "id": r.id, "rule_id": r.rule_id, "rule_version": r.rule_version, "rel_type": r.rel_type, "assurance": r.assurance, "epistemic": EPISTEMIC[r.assurance],
            "interpretation": ASSURANCE_MEANING[r.assurance], "explanation": r.explanation,
            "src_entity": {"id": r.src_entity_id, "type": ents[r.src_entity_id].type, "key": ents[r.src_entity_id].key},
            "dst_entity": {"id": r.dst_entity_id, "type": ents[r.dst_entity_id].type, "key": ents[r.dst_entity_id].key},
            "independent_sources": len({a.evidence_id for a in sup}),
            "supporting_artifacts": [{"id": a.id, "type": a.type, "evidence_id": a.evidence_id, "run_id": a.run_id, "tool": a.tool,
                                      "tool_version": a.tool_version, "record_ref": a.record_ref,
                                      "observation_ids": list(a.observation_ids)} for a in sup]})
    if len(rels) > MAX_REPORT_RELATIONSHIPS:
        limitations.append(f"Only the first {MAX_REPORT_RELATIONSHIPS} of {len(rels)} relationships are listed; the rest are available through the API.")
    related = {r["src_entity"]["id"] for r in rel_out} | {r["dst_entity"]["id"] for r in rel_out}
    ent_out = [{"id": e.id, "type": e.type, "key": e.key, "artifact_ids": sorted(members.get(e.id, [])),
                "evidence_ids": sorted({arts[a].evidence_id for a in members.get(e.id, []) if a in arts})}
               for e in sorted(ents.values(), key=lambda e: e.id) if len(members.get(e.id, [])) > 1 or e.id in related]
    tl = build_timeline(list(arts.values()), limit=MAX_REPORT_TIMELINE, undated_limit=MAX_REPORT_TIMELINE)
    if tl["totals"]["anchored"] > MAX_REPORT_TIMELINE:
        limitations.append(f"The timeline lists only the first {MAX_REPORT_TIMELINE} of {tl['totals']['anchored']} anchored entries.")
    if tl["totals"]["unanchored"] > MAX_REPORT_TIMELINE:
        limitations.append(f"The undated/uncertain timeline section lists only the first {MAX_REPORT_TIMELINE} of {tl['totals']['unanchored']} entries.")
    if tl["totals"]["unanchored"]:
        limitations.append(f"{tl['totals']['unanchored']} timeline item(s) have no UTC time (zone unknown, uninterpretable, or no time attributed): "
                           "they are listed apart and are not ordered against dated entries.")
    limitations.append("Timeline order is not causal order; clocks of different sources can be skewed. A listing's filesystem times are not "
                       "deletion times.")
    if run.counts.get("notes"):
        limitations.append(f"The correlation run skipped or could not evaluate {run.counts['notes']} input(s) (see correlations.graph_run.notes).")
    limitations.append("Correlations are deterministic matches under the documented rule conditions; they are not proof of causation, "
                       "intent or ownership. Assurance 'bounded_inference' is circumstantial.")
    return {
        "status": "computed",
        "graph_run": {"id": run.id, "request_id": run.request_id, "finished_at": run.finished_at, "params": run.params,
                      "input_digest": run.input_digest, "rule_versions": run.rule_versions, "counts": run.counts,
                      "notes": run.notes, "stale": stale, "freshness": fr.latest_status,
                      "stale_data_changed": fr.data_changed, "stale_versions_changed": fr.version_changes},
        "assurance_meaning": ASSURANCE_MEANING,
        "rules": [{"id": r.id, "version": r.version, "requires": r.requires, "matching": r.matching, "limitations": r.limitations}
                  for r in RULES.values()],
        "relationships": rel_out, "entities": ent_out, "duplicate_artifact_groups": duplicate_groups(list(arts.values())),
        "timeline": tl}


def build_capabilities(run_refs: list, limitations: list) -> dict:
    """The `capabilities` section (report v3): what the Capability Registry says about the tools that produced THIS report's runs. Advisory only:
    an unavailable registry is stated as such (no claim is made); an `unverified` label never changes a run, its observations or its status."""
    from .analysis import capabilities as cap
    view = cap.load()
    if view.state != "available":
        limitations.append("The Capability Registry is UNAVAILABLE (" + "; ".join(view.problems) + "): this report makes NO statement about how well "
                           "any tool or capability has been verified. Analysis results are unaffected.")
        return {"status": "unavailable", "registry": view.as_dict(), "capabilities": [], "run_labels": []}
    used = {r["tool"] for r in run_refs}
    caps = [{"capability": c["capability"], "adapter": c["adapter"], "adapter_version": c["adapter_version"], "status": c["status"],
             "declared_ceiling": c["declared_ceiling"], "derived_status": c["derived_status"], "evidence_basis": c["evidence_basis"],
             "observed_tool_versions": c["observed_tool_versions"], "stale_components": c["stale_components"], "runtime_mismatch": c["runtime_mismatch"],
             "reason_codes": sorted(x["code"] for x in c["reasons"]), "limitations": c["limitations"]} for c in view.capabilities if c["adapter"] in used]
    labels = []
    for r in sorted(run_refs, key=lambda r: r["run_id"]):
        lab = cap.label_run(view, r["tool"], r["adapter_version"], r["tool_version"])
        labels.append({"run_id": r["run_id"], "tool": r["tool"], "tool_version": r["tool_version"], "adapter_version": r["adapter_version"], **lab})
        if lab["status"] == "unverified":
            limitations.append(f"Run {r['run_id']} ({r['tool']} {r['tool_version']}): capability status UNVERIFIED - " + "; ".join(lab["reasons"]) +
                               ". The run and its observations are recorded as produced; only the registry's verification claim does not cover them.")
    if run_refs:
        gt = sum(c["evidence_basis"].get("builder_ground_truth", 0) + c["evidence_basis"].get("independent_ground_truth", 0) for c in caps)
        par = sum(c["evidence_basis"].get("parity", 0) for c in caps)
        limitations.append("Capability statuses come from recorded tests (see the `capabilities` section). 'tested' means the golden regression evidence "
                           "(recorded tool output) and the mapped tests passed; it is not independent validation or a certification of forensic "
                           f"correctness. For the capabilities used here: {gt} passing ground-truth test(s) over builder-written inputs, {par} parity "
                           "test(s) against an independent implementation.")
    return {"status": "available", "registry": view.as_dict(), "capabilities": caps, "run_labels": labels}


def build_content(svc, case_id: str, generated_by: str, generated_at: str) -> dict:
    repo = svc.repo
    case = repo.get_case(case_id)
    evidence_out, tools, limitations, run_refs, no_provenance = [], {}, [], [], []
    obs_index: dict[str, dict] = {}
    for rec in repo.list_evidence(case_id):
        runs_out = []
        for run in repo.runs_for_evidence(rec.id):
            obs = repo.observations_for_run(run.id)
            for o in obs:
                obs_index[o.id] = {"id": o.id, "run_id": o.run_id, "evidence_id": o.evidence_id, "kind": o.kind,
                                   "key": o.key, "value": json.loads(o.value)}
            run_refs.append({"run_id": run.id, "tool": run.tool, "tool_version": run.tool_version, "adapter_version": run.adapter_version})
            tools[(run.tool, run.tool_version)] = {"tool": run.tool, "version": run.tool_version,
                                                   "path": run.tool_path, "adapter_version": run.adapter_version}
            d = dataclasses.asdict(run)
            prov = repo.get_provenance(run.id)       # None for runs recorded by the in-process (CLI/development) path
            if prov is None:
                no_provenance.append(run.id)
            if prov is not None:
                d["provenance"] = {"job_id": prov.job_id, "worker": prov.worker, "attempt": prov.attempt,
                                   "backend": prov.backend, "rootfs_sha256": prov.rootfs_sha256, "profile": prov.profile,
                                   "sandboxed": bool(prov.isolation.get("rootfs_readonly")) and prov.backend == "runc"}
                if prov.backend != "runc":
                    limitations.append(f"Run {run.id}: executed by backend '{prov.backend}', which is NOT a sandbox.")
            d["observations"] = [obs_index[o.id] for o in obs]
            runs_out.append(d)
            if run.status != "completed":
                limitations.append(f"Run {run.id} ({run.tool} on {rec.original_filename}) ended with status "
                                   f"'{run.status}'{': ' + run.error if run.error else ''}; its results are "
                                   "incomplete or untrusted.")
            if run.truncated:
                limitations.append(f"Run {run.id}: output was truncated (observation or value size limits).")
            if run.tool in ("sleuthkit", "sleuthkit_fls_partition") and run.status == "completed":   # a listing is never reported as complete (Phase 11)
                q = [json.loads(o.value) for o in obs if o.key == "fls:quality"]
                if run.tool == "sleuthkit_fls_partition":
                    pi = [json.loads(o.value) for o in obs if o.key == "fs:partition"]
                    limitations.append(f"Run {run.id} (sleuthkit_fls_partition on {rec.original_filename}): the listing is of partition "
                                       f"{pi[0]['slot'] if pi else '(unrecorded)'} only, read from a bounded copy of its bytes"
                                       + (f" (sectors {pi[0]['start_sector']}..{pi[0]['end_sector']}, view sha256 {pi[0]['view_sha256']})" if pi else "")
                                       + "; other partitions of the disk are not covered by this run.")
                if not q:
                    limitations.append(f"Run {run.id} (sleuthkit on {rec.original_filename}): the listing quality was NOT assessed (recorded before "
                                       "quality assessment existed); an exit status of 0 does not establish that the listing is complete.")
                else:
                    codes = ", ".join(r["code"] for r in q[0]["reasons"]) or "none"
                    limitations.append(f"Run {run.id} (sleuthkit on {rec.original_filename}): filesystem listing quality '{q[0]['listing_quality']}' "
                                       f"(checks that fired: {codes}). Completeness of the listing is NOT verified: the tool's exit status does not "
                                       "establish it and ARGUS can only detect some kinds of loss.")
            if run.tool in ("sleuthkit", "sleuthkit_fls_partition") and run.status == "completed":   # Phase 13: states, never conflated
                st = [json.loads(o.value) for o in obs if o.key == "fls:states"]
                if not st:
                    limitations.append(f"Run {run.id}: recorded before Phase 13: its entries carry no allocation states and no cross-check; a "
                                       "'(deleted)' suffix was the only indication and could be part of a file name.")
                else:
                    a, c = st[0]["allocation"], st[0]["crosscheck"]
                    limitations.append(
                        f"Run {run.id} filesystem entries as the listing printed them: {a.get('allocated_name', 0)} with an allocated directory "
                        f"entry, {a.get('unallocated_name', 0)} unallocated name(s), {a.get('unallocated_name_inode_reallocated', 0)} unallocated "
                        f"name(s) whose inode is reallocated (their size and times belong to another file and are not attributed), "
                        f"{a.get('ambiguous', 0)} ambiguous (the two renderings disagree), {st[0]['name_origin'].get('tsk_orphan_placeholder', 0)} "
                        f"orphan placeholder(s) (a name made up by the tool, not the file's name); cross-check: {c}. Recovered file content: 0 "
                        "(no content was read; an unallocated entry does not show that contents exist or can be recovered; no deletion time is "
                        "stated: the tool does not report one).")
            if run.tool == "sleuthkit_mmls" and run.status == "completed":
                q = [json.loads(o.value) for o in obs if o.key == "mmls:quality"]
                if not q:
                    limitations.append(f"Run {run.id} (sleuthkit_mmls on {rec.original_filename}): the partition table quality was NOT assessed.")
                else:
                    codes = ", ".join(r["code"] for r in q[0]["reasons"]) or "none"
                    limitations.append(f"Run {run.id} (sleuthkit_mmls on {rec.original_filename}): partition table quality '{q[0]['table_quality']}' "
                                       f"(checks that fired: {codes}). The table is NOT verified complete: mmls reads only the DOS tables it can reach "
                                       "(no GPT, no deleted or hidden partitions, 512-byte sectors assumed) and the files inside partitions are not listed.")
            if not run.limits.get("network_isolated", True):
                limitations.append(f"Run {run.id}: executed WITHOUT network isolation.")
        for jv in repo.jobs_for_evidence(rec.id):    # a job that never produced a run must still be visible
            if jv.status in ("queued", "running", "cancelling"):
                limitations.append(f"Analysis job {jv.job.id} ({jv.job.tool} on {rec.original_filename}) is still "
                                   f"{jv.status}: its results are NOT part of this report.")
            elif jv.run_id is None:
                limitations.append(f"Analysis job {jv.job.id} ({jv.job.tool} on {rec.original_filename}) ended "
                                   f"'{jv.status}' ({jv.detail.get('reason', 'no reason recorded')}) without a recorded "
                                   "run: no results exist for it.")
        chain = svc._report(f"custody-{rec.id}", repo.custody_chain(rec.id))
        status = _evidence_analysis_status(runs_out)
        if status != "analyzed":
            limitations.append(f"Evidence {rec.id} ({rec.original_filename}) has NO completed analysis: nothing can be "
                               "concluded about its content.")
        if rec.state == "quarantined":
            limitations.append(f"Evidence {rec.id} is QUARANTINED (integrity failure); results derived from it are "
                               "not reliable.")
        evidence_out.append({
            "id": rec.id, "original_filename": rec.original_filename, "size_bytes": rec.size_bytes,
            "sha256": rec.sha256, "sha1": rec.sha1, "md5": rec.md5, "state": rec.state,
            "uploaded_by": rec.uploaded_by, "uploaded_at": rec.uploaded_at,
            "source_description": rec.source_description, "acquisition": rec.acquisition,
            "analysis_status": status,
            "integrity_checks": repo.integrity_checks(rec.id),
            "custody_chain_verification": dataclasses.asdict(chain),
            "custody_history": [dataclasses.asdict(e) for e in repo.custody_events(rec.id)],
            "analysis_runs": runs_out})
        if not chain.ok:
            limitations.append(f"Custody chain of evidence {rec.id} FAILED verification: {chain.reason}")
    if not evidence_out:
        limitations.append("The case contains no evidence.")

    findings_out = []
    for f in repo.findings_for_case(case_id):
        reviews = repo.reviews_for_finding(f.id)
        findings_out.append({
            "id": f.id, "title": f.title, "description": f.description, "classification": f.classification,
            "status": finding_status(f, reviews), "author": f.author, "created_at": f.created_at,
            "observations": [obs_index.get(o) or {"id": o, "missing": True} for o in f.observation_ids],
            "reviews": [dataclasses.asdict(r) for r in reviews]})
    if not any(f["status"] == "verified" for f in findings_out):
        limitations.append("No finding in this case is verified. Absence of findings does not mean the evidence is clean.")

    from .analysis.registry import PLANNED, default_registry
    integrated = ", ".join(default_registry().names())
    planned = ", ".join(sorted(PLANNED))
    limitations += [
        f"Only the tools listed under 'tools' were run; each reports only what it can parse. Integrated tools (adapters): {integrated}. "
        f"Planned tools ({planned}) are NOT integrated and were not used.",
        "Observations are tool output stored verbatim; the platform does not interpret or score them.",
    ]
    if no_provenance:      # v3: stated per run, instead of a blanket sentence that was wrong for sandboxed worker runs
        limitations.append(f"{len(no_provenance)} run(s) have no worker/sandbox provenance ({', '.join(sorted(no_provenance))}): they were executed by "
                           "the in-process (CLI/development) path, whose isolation is resource limits, a timeout and a no-network namespace; it is not a full "
                           "sandbox (no seccomp, no container).")
    limitations.append("Runs executed by a worker record their backend in their provenance; a run whose backend is not the runc sandbox is listed above as "
                       "NOT a sandbox. The sandbox is a containment measure, not a certification.")
    correlations = build_correlations(repo, case_id, limitations)
    capabilities_section = build_capabilities(run_refs, limitations)
    if type(svc.authenticator).__name__ == "DevIdentityAuthenticator":
        limitations.append("Actors are recorded from a DEVELOPMENT identity source that asserts, but does not "
                           "authenticate, identities.")
    return {
        "report_format_version": REPORT_FORMAT_VERSION,
        "generated_at": generated_at, "generated_by": generated_by,
        "case": dataclasses.asdict(case), "members": repo.case_members(case_id),
        "evidence": evidence_out, "tools": sorted(tools.values(), key=lambda t: (t["tool"], t["version"])),
        "findings": findings_out, "correlations": correlations, "capabilities": capabilities_section,
        "summary": {"evidence_items": len(evidence_out),
                    "evidence_analyzed": sum(e["analysis_status"] == "analyzed" for e in evidence_out),
                    "findings": len(findings_out),
                    "findings_verified": sum(f["status"] == "verified" for f in findings_out)},
        "limitations": limitations}


# ---- PDF -----------------------------------------------------------------------------------------------------
def _font():
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    base = "/usr/share/fonts/truetype/dejavu/"
    try:
        pdfmetrics.registerFont(TTFont("ArgusSans", base + "DejaVuSans.ttf"))
        pdfmetrics.registerFont(TTFont("ArgusSans-Bold", base + "DejaVuSans-Bold.ttf"))
        pdfmetrics.registerFontFamily("ArgusSans", normal="ArgusSans", bold="ArgusSans-Bold")
        return "ArgusSans"
    except Exception:  # noqa: BLE001 - font missing: fall back to the built-in Latin-1 font
        return "Helvetica"


def render_pdf(content: dict, content_sha256: str, *, max_observations_per_run: int = 60) -> bytes:
    """PDF rendered from the stored JSON content. Limits: Latin/Cyrillic/Greek glyphs only (no Arabic shaping or
    right-to-left layout); observations beyond `max_observations_per_run` per run are listed in the JSON only."""
    try:
        import io
        from xml.sax.saxutils import escape
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
        from reportlab.lib.units import mm
        from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
    except ImportError as e:
        raise ToolUnavailableError("PDF rendering needs reportlab (pip install -r requirements/reporting.txt)") from e

    font = _font()
    ss = getSampleStyleSheet()
    body = ParagraphStyle("b", parent=ss["BodyText"], fontName=font, fontSize=9, leading=12)
    small = ParagraphStyle("s", parent=body, fontSize=7.5, leading=9.5)
    h1 = ParagraphStyle("h1", parent=ss["Heading1"], fontName=font, fontSize=18)
    h2 = ParagraphStyle("h2", parent=ss["Heading2"], fontName=font, fontSize=13, spaceBefore=10)
    h3 = ParagraphStyle("h3", parent=ss["Heading3"], fontName=font, fontSize=10.5, spaceBefore=6)

    def t(x: Any) -> str:
        return escape(_CTRL.sub("", str(x)))

    def P(x, style=body) -> Paragraph:
        return Paragraph(t(x), style)

    def table(rows, widths=None):
        tb = Table([[P(c, small) for c in r] for r in rows], colWidths=widths, repeatRows=1)
        tb.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.3, colors.grey),
                                ("BACKGROUND", (0, 0), (-1, 0), colors.lightgrey), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
        return tb

    c = content
    story = [P("ARGUS DFIR - Investigation report", h1),
             P(f"Case: {c['case']['name']} ({c['case']['id']})"),
             P(f"Generated {c['generated_at']} by {c['generated_by']}. Content sha256: {content_sha256}"),
             P("This report contains only recorded data. Tool observations are reported verbatim; hypotheses are "
               "labelled and are not findings of fact.", small),
             P("Summary", h2),
             table([["Evidence items", "Analyzed", "Findings", "Verified findings"],
                    [c["summary"]["evidence_items"], c["summary"]["evidence_analyzed"], c["summary"]["findings"],
                     c["summary"]["findings_verified"]]])]
    story += [P("Case", h2), table([["Field", "Value"], ["Description", c["case"]["description"] or "-"],
                                    ["Created by", c["case"]["created_by"]], ["Created at", c["case"]["created_at"]],
                                    ["Members", ", ".join(c["members"])]], [40 * mm, 130 * mm])]
    story.append(P("Tools and versions", h2))
    story.append(table([["Tool", "Version", "Adapter", "Path"]] + [[x["tool"], x["version"], x["adapter_version"], x["path"]]
                                                                    for x in c["tools"]]) if c["tools"]
                 else P("No tool was run."))

    story.append(P("Evidence", h2))
    for e in c["evidence"]:
        story += [P(f"{e['original_filename']}  [{e['analysis_status'].replace('_', ' ').upper()}]", h3),
                  table([["Field", "Value"], ["Evidence id", e["id"]], ["Size (bytes)", e["size_bytes"]],
                         ["SHA-256", e["sha256"]], ["SHA-1", e["sha1"]], ["MD5", e["md5"]], ["State", e["state"]],
                         ["Uploaded", f"{e['uploaded_at']} by {e['uploaded_by']}"],
                         ["Source", e["source_description"] or "-"],
                         ["Custody chain", "VERIFIED" if e["custody_chain_verification"]["ok"] else
                          "FAILED: " + str(e["custody_chain_verification"]["reason"])]], [32 * mm, 138 * mm])]
        for r in e["analysis_runs"]:
            story += [P(f"Analysis run {r['id']}: {r['tool']} {r['tool_version']} - {r['status']}", body),
                      P(f"Started {r['started_at']}, finished {r['finished_at']}; exit code {r['exit_code']}; "
                        f"file type {r['detected_type'].get('kind')}; sha256 before/after: "
                        f"{r['evidence_sha256_before'][:16]}../{r['evidence_sha256_after'][:16]}.. "
                        f"({'identical' if r['evidence_sha256_before'] == r['evidence_sha256_after'] else 'DIFFERENT'})",
                        small)]
            if r["error"]:
                story.append(P(f"Error: {r['error']}", small))
            obs = r["observations"][:max_observations_per_run]
            if obs:
                story.append(table([["Observation id", "Key", "Value (verbatim)"]] +
                                   [[o["id"][:8], o["key"], json.dumps(o["value"], ensure_ascii=False)[:300]] for o in obs],
                                   [22 * mm, 48 * mm, 100 * mm]))
            if len(r["observations"]) > len(obs):
                story.append(P(f"{len(r['observations']) - len(obs)} more observations are in the JSON report.", small))
        story.append(P("Custody history", body))
        story.append(table([["#", "At", "Actor", "Action"]] + [[ev["seq"], ev["at"], ev["actor"], ev["action"]]
                                                                for ev in e["custody_history"]],
                           [10 * mm, 60 * mm, 55 * mm, 45 * mm]))

    groups = (("Verified observations (author-classified, cited, confirmed by a different reviewer)", "verified"),
              ("Findings awaiting review", "unreviewed"), ("Rejected findings", "rejected"),
              ("Hypotheses (NOT established facts)", "hypothesis"))
    story.append(P("Findings", h2))
    for title, status in groups:
        items = [f for f in c["findings"] if f["status"] == status]
        story.append(P(title, h3))
        if not items:
            story.append(P("None.", small))
        for f in items:
            story.append(P(f"{f['title']} - by {f['author']} at {f['created_at']}", body))
            story.append(P(f["description"], small))
            for o in f["observations"]:
                story.append(P("cites observation " + (f"{o['id'][:8]} {o['key']} = {json.dumps(o['value'], ensure_ascii=False)[:200]}"
                                                       if not o.get("missing") else f"{o['id']} (not found)"), small))
            for rv in f["reviews"]:
                story.append(P(f"review: {rv['decision']} by {rv['reviewer']} at {rv['at']} {rv['comment']}", small))
    cor = c.get("correlations")             # absent in version-1 reports
    story.append(P("Correlations", h2))
    if not cor or cor.get("status") != "computed":
        story.append(P("No correlation run is part of this report.", small))
    else:
        g = cor["graph_run"]
        story.append(P(f"Correlation run {g['id']} finished {g['finished_at']}; input digest {g['input_digest']}; "
                       f"{'STALE (data or versions changed since; see limitations)' if g['stale'] else 'current at report time'}. Correlations are not proof of causation.", small))
        for r in cor["relationships"][:100]:
            story.append(P(f"{r['rel_type']} [{r['assurance']}] rule {r['rule_id']} v{r['rule_version']}: "
                           f"{r['src_entity']['key'][:80]} -> {r['dst_entity']['key'][:80]} "
                           f"({r['independent_sources']} independent evidence source(s))", body))
            for a in r["supporting_artifacts"]:
                story.append(P(f"supported by artifact {a['id'][:8]} ({a['type']}) evidence {a['evidence_id'][:8]} "
                               f"{a['tool']} {a['tool_version']} observations {', '.join(o[:8] for o in a['observation_ids']) or '-'}", small))
        if len(cor["relationships"]) > 100:
            story.append(P(f"{len(cor['relationships']) - 100} more relationships are in the JSON report.", small))
        story.append(P(f"Timeline: {cor['timeline']['totals']['anchored']} anchored entries, {cor['timeline']['totals']['unanchored']} undated or uncertain (see JSON); order is not causal order.", small))
    capsec = c.get("capabilities")          # absent in version-1 and version-2 reports
    if capsec:
        story.append(P("Capability registry", h2))
        if capsec.get("status") != "available":
            story.append(P("The capability registry was unavailable when this report was generated: no verification claim is made about any tool.", small))
        else:
            story.append(table([["Capability", "Status", "Ceiling", "Adapter version"]] +
                               [[x["capability"], x["status"], x["declared_ceiling"], x["adapter_version"]] for x in capsec["capabilities"]]) if capsec["capabilities"]
                         else P("No registered capability corresponds to a tool run in this report.", small))
            for lab in capsec["run_labels"]:
                if lab["status"] != "tested":
                    story.append(P(f"Run {lab['run_id'][:8]} ({lab['tool']}): {lab['status']} - {'; '.join(lab['reasons'])}", small))
    story.append(P("Limitations", h2))
    for lim in c["limitations"]:
        story.append(P("- " + lim, body))

    def footer(canvas, doc):
        canvas.setFont(font, 7)
        canvas.drawString(15 * mm, 8 * mm, f"ARGUS DFIR report - content sha256 {content_sha256}")
        canvas.drawRightString(195 * mm, 8 * mm, f"page {doc.page}")

    buf = io.BytesIO()
    SimpleDocTemplate(buf, pagesize=A4, leftMargin=15 * mm, rightMargin=15 * mm, topMargin=15 * mm, bottomMargin=15 * mm,
                      title=f"ARGUS DFIR report {c['case']['id']}", author="ARGUS DFIR",
                      invariant=1).build(story, onFirstPage=footer, onLaterPages=footer)
    return buf.getvalue()
