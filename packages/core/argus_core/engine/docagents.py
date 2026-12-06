"""Document metadata specialist (PDF, OOXML docx/xlsx/pptx, JPEG EXIF): one in-process tool over the bounded analysis gate, one agent with deterministic, evidence-linked rules.
Nothing is opened by an application, no macro is run, no external reference is followed. Metadata times are what the file CLAIMS (an author's tool or clock), never when it was really made."""
from __future__ import annotations

from typing import Any, Mapping

from ..errors import ValidationError
from .agents import Agent, AgentSpec, CapabilitySpec
from .builtin import _ID, _SHA, _actor, _guard, _in_case, _obj
from .contracts import ExecutionContext, Task, TaskRejected, ToolFailed
from .forensics import _ANY, _IN, SUM_OUT
from .parsers import docmeta as DM
from .results import EvidenceRef, Result
from .tools import AVAILABLE, DEGRADED, ToolRegistry, ToolSpec

MAX_DOC = 64 * 1024 * 1024
OUT = _obj({"evidence_id": _ID, "evidence_sha256": _SHA, "input_truncated": {"type": "boolean"}, "document": _ANY}, ["evidence_id", "evidence_sha256", "input_truncated", "document"])


def register_document_tools(tools: ToolRegistry, svc: Any) -> None:
    def doc_tool(call, p: Mapping[str, Any]) -> Mapping[str, Any]:
        _in_case(svc, call, p["evidence_id"])
        r = svc._read_for_parse_as(_actor(call), p["evidence_id"], "document.metadata", MAX_DOC)
        if r["truncated"]:
            raise ToolFailed("document larger than the 64 MiB analysis limit: not analysed", code="input_too_large")
        try:
            d = DM.parse(r["data"])
        except ValueError as e:
            raise ToolFailed(str(e)[:200], code="unsupported_input")
        return {"evidence_id": r["evidence_id"], "evidence_sha256": r["evidence_sha256"], "input_truncated": False, "document": d}

    tools.register(ToolSpec("document.metadata", "Document metadata reader", "1.0.0",
                            "Reads PDF (header, literal Info strings, risky-name counts), OOXML (core/app properties, macro project and its VBA source, external relationships, embedded objects) and "
                            "JPEG EXIF (camera, software, times, GPS) from bytes held in memory (<=64 MiB). No rendering, no macro execution, no external fetch, no PDF stream decompression (VBA source is decompressed per MS-OVBA, bounded).",
                            _IN, OUT, frozenset({"document.metadata.analyze"}), _guard(doc_tool), permissions=frozenset({"evidence.open_for_analysis"}),
                            evidence_params=("evidence_id",), timeout_s=120, restrictions={"reads_content": True, "network": "none", "shell": False, "max_bytes": MAX_DOC}))


class DocumentAgent(Agent):
    spec = AgentSpec("document.metadata.agent", "Document Metadata Agent", "1.0.0",
                     "Extracts metadata and active-content indicators from PDF, OOXML and JPEG evidence; findings only from literal bytes of the file.",
                     (CapabilitySpec("document.metadata.analyze", "Document metadata and active-content indicators", _IN, SUM_OUT, timeout_s=180),),
                     frozenset({"tool.invoke:document.metadata", "evidence.open_for_analysis"}))

    def __init__(self, tools: ToolRegistry) -> None:
        self._tools = tools

    def accepts(self, task: Task) -> None:
        st = self._tools.status("document.metadata")
        if st["status"] not in (AVAILABLE, DEGRADED):
            raise TaskRejected(f"document.metadata is {st['status']}: {st['detail']}", code="tool_unavailable")

    def run(self, ctx: ExecutionContext) -> Result:
        ev = ctx.inputs["evidence_id"]
        out = ctx.tools.invoke("document.metadata", {"evidence_id": ev}).output
        d = out["document"]
        ref = EvidenceRef(ev, out["evidence_sha256"])
        fmt = d["format"]
        r = Result("ok", f"{fmt} document metadata extracted", output={"counts": {"format_" + fmt: 1}}, evidence_refs=[ref])
        if fmt == "pdf":
            self._pdf(r, d, ev, out["evidence_sha256"], ref)
        elif fmt == "ooxml":
            self._ooxml(r, d, ev, out["evidence_sha256"], ref)
        else:
            self._jpeg(r, d, ev, out["evidence_sha256"], ref)
        return r

    @staticmethod
    def _claimed(r: Result, kind: str, what: str, raw: Any, ref: EvidenceRef, field: str) -> None:
        try:
            r.timeline_event(kind, what, raw, ts_kind="iso", basis=[ref], source_field=field, data={"claimed_by_file": True})
        except ValidationError:
            r.observation(f"{what}: timestamp '{raw}' is not a usable ISO time; no timeline event was created", basis=[ref])

    def _pdf(self, r: Result, d: dict, ev: str, sha: str, ref: EvidenceRef) -> None:
        rk = d["risk_names"]
        r.observation(f"PDF {d['version']}: {d['size']} bytes, {d['eof_markers']} %%EOF marker(s)", basis=[ref],
                      data={"info": d["info"], "risk_names": {k: v for k, v in rk.items() if v}, "uris": d["uris"], "objstm": d["objstm"]})
        for k, label in (("CreationDate", "created"), ("ModDate", "modified")):
            if d["info"].get(k):
                self._claimed(r, f"doc.pdf_{label}_claimed", f"PDF metadata claims it was {label}", d["info"][k], ref, f"/Info/{k}")
        if d["eof_markers"] > 1:
            r.finding(f"PDF has {d['eof_markers']} %%EOF markers (incremental updates or appended data)", basis=[ref], severity="low", confidence=0.7,
                      detail="Multiple end-of-file markers mean the file was saved incrementally or has trailing content; this is common for edited PDFs and is not by itself malicious.",
                      data={"rule": "pdf_multiple_eof", "count": d["eof_markers"]})
        sev = None
        if rk["Launch"]:
            sev = "high"
        elif rk["JavaScript"] or rk["JS"] or rk["OpenAction"] or rk["AA"] or rk["RichMedia"]:
            sev = "medium"
        if sev:
            hit = {k: v for k, v in rk.items() if v and k in ("JavaScript", "JS", "OpenAction", "AA", "Launch", "RichMedia", "EmbeddedFile", "SubmitForm", "XFA")}
            r.finding("PDF contains active-content names: " + ", ".join(f"{k} x{v}" for k, v in sorted(hit.items())), basis=[ref], severity=sev, confidence=0.75,
                      detail="Counted as literal names in the uncompressed bytes. Names inside compressed object streams are not visible, and presence does not show that anything executes.",
                      data={"rule": "pdf_active_content", "names": hit})
        elif rk["EmbeddedFile"]:
            r.finding(f"PDF embeds {rk['EmbeddedFile']} file attachment name(s)", basis=[ref], severity="low", confidence=0.7,
                      detail="Attachments are not extracted by this analysis.", data={"rule": "pdf_embedded_file", "count": rk["EmbeddedFile"]})
        if d["objstm"]:
            r.warnings.append("PDF uses compressed object streams (/ObjStm): active-content names inside them were NOT examined; absence of findings is not evidence of absence")
        if d["info"].get("CreationDate") and d["info"].get("ModDate") and d["info"]["ModDate"] < d["info"]["CreationDate"]:
            r.finding("PDF metadata modification time precedes its creation time", basis=[ref], severity="low", confidence=0.6,
                      detail="Both values are self-declared by the producing tool.", data={"rule": "doc_time_inconsistent", "created": d["info"]["CreationDate"], "modified": d["info"]["ModDate"]})

    def _ooxml(self, r: Result, d: dict, ev: str, sha: str, ref: EvidenceRef) -> None:
        p = d["properties"]
        r.observation(f"OOXML {d['kind']}: {d['entries']} part(s), creator {p['creator'] or 'n/a'}, last modified by {p['last_modified_by'] or 'n/a'}, application {p['application'] or 'n/a'}", basis=[ref],
                      data={"properties": p, "compression_ratio": d["compression_ratio"], "embedded_objects": d["embedded_objects"]})
        for k, label in (("created", "created"), ("modified", "last modified")):
            if p.get(k):
                self._claimed(r, f"doc.ooxml_{k}_claimed", f"{d['kind']} metadata claims it was {label}", p[k], ref, f"docProps/core.xml:{k}")
        if d["macro_project"]:
            r.finding("Document contains a VBA macro project (vbaProject.bin)", basis=[ref], severity="medium" if d["macro_enabled_type"] else "high", confidence=0.9,
                      detail=("The macro source was read, never run. " if (d.get("vba") or {}).get("read") else "The macro source could not be read; nothing was run. ")
                             + ("The package declares a macro-enabled type." if d["macro_enabled_type"] else
                                                                       "The package does NOT declare a macro-enabled content type, which is unusual for a legitimate file."),
                      data={"rule": "ooxml_macro_project", "macro_enabled_type": d["macro_enabled_type"], "kind": d["kind"]})
            vba = d.get("vba") or {"modules": [], "errors": []}
            for m in vba["modules"]:
                if m["code_lines"] <= 0:
                    continue
                loc = [EvidenceRef(ev, sha, f"vbaProject.bin module {m['name']}")]
                risky = sorted(k for k in m["indicators"] if k in ("shell", "process_creation", "download", "powershell", "api_declare", "obfuscation"))
                if m["autoexec"]:
                    r.finding(f"VBA module {m['name']} runs automatically ({', '.join(m['autoexec'])})", basis=loc, severity="high" if risky else "medium",
                              confidence=0.75 if risky else 0.6, detail="Auto-run procedures execute when the document is opened or closed if macros are allowed. "
                              + (f"The same module also uses: {', '.join(risky)}." if risky else "No risky call was matched in the same module."),
                              data={"rule": "ole_vba_autoexec", "module": m["name"], "procedures": m["autoexec"], "indicators": risky})
                if risky:
                    r.finding(f"VBA module {m['name']} uses {', '.join(risky)}", basis=loc,
                              severity="high" if {"shell", "process_creation", "download", "powershell"} & set(risky) else "medium", confidence=0.6,
                              detail="Matched in the decompressed source: " + "; ".join(f"{k}: {', '.join(m['indicators'][k])}" for k in risky)[:600],
                              data={"rule": "ole_vba_suspicious_calls", "module": m["name"], "indicators": risky})
            for e in vba["errors"][:10]:
                r.warnings.append(e)
        ext_t = [x for x in d["external_relationships"] if x["type"] in ("attachedTemplate", "oleObject", "frame", "externalLink", "subDocument", "package")]
        if ext_t:
            r.finding(f"Document references {len(ext_t)} external resource(s) loaded by Office (" + ", ".join(sorted({x['type'] for x in ext_t})) + ")", basis=[ref],
                      severity="high" if any(x["type"] == "attachedTemplate" for x in ext_t) else "medium", confidence=0.8,
                      detail="Targets are listed with query strings removed. Nothing was fetched. A remote template or linked object is a known delivery technique but can also be legitimate.",
                      data={"rule": "ooxml_external_reference", "targets": ext_t[:10]})
        if d["activex"] or d["embedded_objects"]:
            r.finding("Document contains ActiveX or embedded OLE objects", basis=[ref], severity="low", confidence=0.7, detail="Embedded objects were not extracted.",
                      data={"rule": "ooxml_embedded_objects", "activex": d["activex"], "embedded": d["embedded_objects"][:10]})
        if d["encrypted_entries"]:
            r.warnings.append(f"{d['encrypted_entries']} zip entr(y/ies) are encrypted and could not be read")
        if p.get("created") and p.get("modified") and p["modified"] < p["created"]:
            r.finding("Document modification time precedes its creation time", basis=[ref], severity="low", confidence=0.6, detail="Both values are self-declared by the producing application.",
                      data={"rule": "doc_time_inconsistent", "created": p["created"], "modified": p["modified"]})

    def _jpeg(self, r: Result, d: dict, ev: str, sha: str, ref: EvidenceRef) -> None:
        if not d["exif"]:
            r.observation("JPEG has no EXIF segment", basis=[ref], data={"size": d["size"]})
            return
        r.observation(f"JPEG EXIF: {d['make'] or 'n/a'} {d['model'] or ''}".strip() + f", software {d['software'] or 'n/a'}", basis=[ref],
                      data={"make": d["make"], "model": d["model"], "software": d["software"], "datetime": d["datetime"], "datetime_original": d["datetime_original"]})
        for k in ("datetime", "datetime_original"):
            if d.get(k):
                r.observation(f"EXIF {k} '{d[k]}' carries no time zone; it was not placed on the timeline", basis=[ref])
        if d["gps"]:
            r.finding("Image carries embedded GPS coordinates", basis=[ref], severity="low", confidence=0.9,
                      detail="Coordinates are what the EXIF block states; they may be edited or stale. Privacy-relevant when the image is to be shared.",
                      data={"rule": "image_gps_present", "lat": d["gps"]["lat"], "lon": d["gps"]["lon"]})
