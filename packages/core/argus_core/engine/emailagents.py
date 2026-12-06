"""Email specialist: offline analysis of RFC 5322 messages (.eml) and mailboxes (mbox). One in-process tool over the bounded analysis gate;
deterministic rules only. Every finding cites the message numbers it rests on.

Nothing is opened, rendered, fetched or executed: attachments are hashed in memory and identified by their first bytes, links are text. The tool never
writes an attachment anywhere; to analyse one, the examiner exports it from the mail store and ingests it as separate evidence (its SHA-256 is listed
so the copy can be matched)."""
from __future__ import annotations

from typing import Any, Mapping

from ..errors import ValidationError
from .agents import Agent, AgentSpec, CapabilitySpec
from .builtin import _ID, _SHA, _actor, _guard, _in_case, _obj
from .contracts import ExecutionContext, Task, TaskRejected, ToolFailed
from .forensics import _ANY, _IN, SUM_OUT
from .parsers import mailmsg as EM
from .results import EvidenceRef, Result
from .tools import AVAILABLE, DEGRADED, ToolRegistry, ToolSpec

MAX_MAIL = 64 * 1024 * 1024
MAX_TIMELINE = 500
OUT = _obj({"evidence_id": _ID, "evidence_sha256": _SHA, "input_truncated": {"type": "boolean"}, "mail": _ANY},
           ["evidence_id", "evidence_sha256", "input_truncated", "mail"])
AUTH_FAIL = {"spf": ("fail", "softfail"), "dkim": ("fail",), "dmarc": ("fail",)}


def register_email_tools(tools: ToolRegistry, svc: Any) -> None:
    def email_tool(call, p: Mapping[str, Any]) -> Mapping[str, Any]:
        _in_case(svc, call, p["evidence_id"])
        r = svc._read_for_parse_as(_actor(call), p["evidence_id"], "email.messages", MAX_MAIL)
        data = r["data"]
        d = EM.detect(data[:4096])
        if d is None:
            raise ToolFailed("content is not a recognised RFC 5322 message or mbox", code="unsupported_input")
        mail = EM.parse(data, d[0])
        if not mail["messages"]:
            raise ToolFailed(f"no readable message ({mail['messages_total']} found, {mail['unreadable']} unreadable)", code="unsupported_input")
        return {"evidence_id": r["evidence_id"], "evidence_sha256": r["evidence_sha256"], "input_truncated": r["truncated"], "mail": mail}

    tools.register(ToolSpec("email.messages", "Email message parser", "1.0.0",
                            "Reads RFC 5322 messages and mbox files (<=64 MiB) by CONTENT: headers, Received chain, Authentication-Results, links (query "
                            "strings removed) and attachments (hashed and identified in memory; never written, opened or run).", _IN, OUT,
                            frozenset({"email.analyze"}), _guard(email_tool), permissions=frozenset({"evidence.open_for_analysis"}),
                            evidence_params=("evidence_id",), timeout_s=180,
                            restrictions={"reads_content": True, "network": "none", "shell": False, "max_bytes": MAX_MAIL, "writes_files": False}))


def _nums(lst, n=20):
    return sorted({m["number"] for m in lst})[:n]


class EmailAgent(Agent):
    spec = AgentSpec("email.agent", "Email Agent", "1.0.0",
                     "Analyses email messages and mailboxes with deterministic, message-referenced rules: failed sender authentication, display-name and "
                     "reply-to impersonation, links whose visible text names another site, and risky attachments (executable content, double "
                     "extensions, type mismatch, macros, encrypted archives).",
                     (CapabilitySpec("email.analyze", "Email message and attachment indicators", _IN, SUM_OUT, timeout_s=240),),
                     frozenset({"tool.invoke:email.messages", "evidence.open_for_analysis"}))

    def __init__(self, tools: ToolRegistry) -> None:
        self._tools = tools

    def accepts(self, task: Task) -> None:
        st = self._tools.status("email.messages")
        if st["status"] not in (AVAILABLE, DEGRADED):
            raise TaskRejected(f"email.messages is {st['status']}: {st['detail']}", code="tool_unavailable")

    def _at(self, msgs):
        ns = _nums(msgs)
        loc = f"message {ns[0]}" if len(ns) == 1 else f"messages {', '.join(map(str, ns[:10]))}{' …' if len(ns) > 10 else ''}"
        return [EvidenceRef(self._ev, self._sha, loc)]

    def run(self, ctx: ExecutionContext) -> Result:
        ev = ctx.inputs["evidence_id"]
        out = ctx.tools.invoke("email.messages", {"evidence_id": ev}).output
        mail, sha = out["mail"], out["evidence_sha256"]
        self._ev, self._sha = ev, sha
        ms = mail["messages"]
        atts = [a for m in ms for a in m["attachments"]]
        partial = out["input_truncated"] or mail["truncated"]
        r = Result("partial" if partial else "ok", f"email: {len(ms)} message(s), {len(atts)} attachment(s)",
                   output={"counts": {"messages": mail["messages_total"], "read": len(ms), "unreadable": mail["unreadable"], "attachments": len(atts),
                                      "container": mail["container"], "urls": sum(len(m["urls"]) for m in ms)}},
                   evidence_refs=[EvidenceRef(ev, sha)])
        r.observation(f"Email {mail['container']}: {len(ms)} message(s) from {len({m['from_domain'] for m in ms if m['from_domain']})} sender domain(s)",
                      basis=[EvidenceRef(ev, sha)],
                      data={"container": mail["container"], "senders": sorted({m["from"] for m in ms if m["from"]})[:25],
                            "attachments": [{"message": m["number"], "filename": a["filename"], "sha256": a["sha256"], "size": a["size"],
                                             "detected_type": a["detected_type"]} for m in ms for a in m["attachments"]][:200],
                            "url_hosts": sorted({h for m in ms for h in m["url_hosts"]})[:100]})
        self._rules(r, ms)
        self._timeline(r, ms)
        if mail["unreadable"]:
            r.warnings.append(f"{mail['unreadable']} message(s) could not be parsed and were not interpreted")
        if any(m["parts_truncated"] for m in ms):
            r.warnings.append(f"some messages have more than {EM.MAX_PARTS} MIME parts; parts beyond that were not examined")
        if partial:
            r.warnings.append("the mailbox was larger than the analysis limit: results cover only the part read")
        r.warnings.append("Header fields other than the topmost Received and Authentication-Results headers are written by the sender and can be forged")
        r.warnings.append("Attachments were hashed and identified by signature only; none was extracted, opened or run. Links were not visited")
        return r

    def _rules(self, r: Result, ms: list) -> None:
        fails = [m for m in ms if any(m["auth"].get(k) in v for k, v in AUTH_FAIL.items())]
        if fails:
            dm = [m for m in fails if m["auth"].get("dmarc") == "fail"]
            r.finding(f"Sender authentication failed for {len(fails)} message(s)", basis=self._at(fails), severity="high" if dm else "medium",
                      confidence=0.8, detail="The receiving system's Authentication-Results header records SPF, DKIM or DMARC failure. Forwarding and "
                                             "mailing lists can break SPF and DKIM for legitimate mail. From domains: "
                                             + ", ".join(sorted({m['from_domain'] for m in fails})[:10]),
                      data={"rule": "email_auth_failure", "messages": _nums(fails), "from_domains": sorted({m["from_domain"] for m in fails})[:20],
                            "results": [{"message": m["number"], **m["auth"], "authserv_id": m["authserv_id"]} for m in fails][:20]})
        spoof = [m for m in ms if m["display_name_domains"]]
        if spoof:
            r.finding(f"Display name shows a different address than the sender ({len(spoof)} message(s))", basis=self._at(spoof), severity="medium",
                      confidence=0.8, detail="The From display name contains an address or domain other than the actual sending address, a common "
                                             "impersonation technique. Examples: " + "; ".join(f"'{m['from_name'][:60]}' <{m['from']}>" for m in spoof[:5]),
                      data={"rule": "email_display_name_spoof", "messages": _nums(spoof), "senders": sorted({m["from"] for m in spoof})[:20],
                            "shown_domains": sorted({d for m in spoof for d in m["display_name_domains"]})[:20]})
        rt = [m for m in ms if m["reply_to_domain"] and m["from_domain"] and m["reply_to_domain"] != m["from_domain"]]
        if rt:
            r.finding(f"Replies go to a different domain than the sender ({len(rt)} message(s))", basis=self._at(rt), severity="low", confidence=0.6,
                      detail="Reply-To names a domain other than the From domain. Mailing lists, ticketing and marketing systems do this legitimately; in "
                             "payment fraud it diverts the answer to the attacker.",
                      data={"rule": "email_reply_to_mismatch", "messages": _nums(rt),
                            "pairs": sorted({f"{m['from_domain']} -> {m['reply_to_domain']}" for m in rt})[:20]})
        lk = [m for m in ms if m["link_mismatches"]]
        if lk:
            pairs = sorted({f"{x['shown']} -> {x['target_host']}" for m in lk for x in m["link_mismatches"]})
            r.finding(f"Links whose visible text names another site ({len(lk)} message(s))", basis=self._at(lk), severity="medium", confidence=0.75,
                      detail="An HTML link displays one domain but points to another. Click-tracking services do this legitimately. Shown -> actual: "
                             + ", ".join(pairs[:10]),
                      data={"rule": "email_link_text_mismatch", "messages": _nums(lk), "pairs": pairs[:30],
                            "targets": sorted({x["target"] for m in lk for x in m["link_mismatches"]})[:30]})
        seen: dict = {}
        for m in ms:
            for a in m["attachments"]:
                if a["risk_reasons"]:
                    seen.setdefault(a["sha256"], (a, []))[1].append(m)
        for sha, (a, msgs) in sorted(seen.items(), key=lambda kv: (kv[1][0]["severity"] != "high", kv[0]))[:50]:
            r.finding(f"Risky attachment {a['filename'] or '(unnamed)'} ({', '.join(a['risk_reasons'][:2])})", basis=self._at(msgs), severity=a["severity"],
                      confidence=0.85, detail="Reasons: " + "; ".join(a["risk_reasons"]) + f". SHA-256 {sha}, {a['size']} bytes, declared "
                                              f"{a['declared_type']}. It was not opened or run; export it as separate evidence for static analysis.",
                      data={"rule": "email_risky_attachment", "sha256": sha, "sha1": a["sha1"], "filename": a["filename"], "size": a["size"],
                            "detected_type": a["detected_type"], "declared_type": a["declared_type"], "reasons": a["risk_reasons"], "messages": _nums(msgs),
                            "zip": a["zip"]})

    def _timeline(self, r: Result, ms: list) -> None:
        n = 0
        for m in ms:
            top = m["received"][0] if m["received"] else None
            if top and top["time"] and top["time_zone"] == "offset":
                t, src = top["time"], "received"
            elif m["date"] and m["date_zone"] == "offset":
                t, src = m["date"], "date"
            else:
                continue
            if n >= MAX_TIMELINE:
                break
            risky = [a for a in m["attachments"] if a["risk_reasons"]]
            desc = f"email from {m['from'] or '?'}: {m['subject'] or '(no subject)'}" + (f" [{len(m['attachments'])} attachment(s)]" if m["attachments"] else "")
            try:
                r.timeline_event("email.received", desc[:400], t, ts_kind="iso", basis=self._at([m]),
                                 source_field=f"message {m['number']}: {'top Received header' if src == 'received' else 'Date header (sender clock)'}",
                                 data={"sender": m["from"], "from_domain": m["from_domain"], "reply_to": m["reply_to"], "subject": m["subject"],
                                       "message_id": m["message_id"], "recipients": m["recipients"], "time_source": src, "auth": m["auth"],
                                       "attachment_names": [a["filename"] for a in m["attachments"]][:20],
                                       "attachment_sha256": [a["sha256"] for a in m["attachments"]][:20], "risky_attachments": len(risky),
                                       "link_mismatches": len(m["link_mismatches"]), "url_hosts": m["url_hosts"][:20],
                                       "ip": (m["received"][0]["ip"] if m["received"] else "") or m["x_originating_ip"]})
                n += 1
            except ValidationError:
                pass
