"use client";

import Link from "next/link";
import { useMemo, useState, type FormEvent } from "react";
import { ChevronDown, ChevronRight, FileWarning, Lightbulb, MessageSquare } from "lucide-react";
import { Card, Confidence, Empty, Sev, StatusBadge, Time, errText, useToast } from "@/components/ui";
import { api, useApi } from "@/lib/api";
import { actor, sevRank, SEVERITIES } from "@/lib/format";
import { useMe } from "@/lib/session";
import type { EngineRequest, Evidence, FindingReview, FindingReviews, ResultItem } from "@/lib/types";

const DECISIONS: { v: FindingReview["decision"]; label: string }[] = [
  { v: "confirmed", label: "Confirmed" },
  { v: "false_positive", label: "False positive" },
  { v: "needs_more_analysis", label: "Needs more analysis" },
];

export function evidenceName(evidence: Evidence[] | undefined, id: string): string {
  return evidence?.find((e) => e.id === id)?.original_filename || id.slice(0, 8);
}

export function BasisList({ item, evidence, caseId }: { item: { basis: ResultItem["basis"] }; evidence?: Evidence[]; caseId: string }) {
  if (!item.basis?.length) return <span className="faint small">No evidence reference</span>;
  return (
    <ul style={{ margin: 0, paddingInlineStart: 18 }} className="small">
      {item.basis.map((b, i) => (
        <li key={i}>
          <Link href={`/cases/${caseId}/evidence/${b.evidence_id}`}>{evidenceName(evidence, b.evidence_id)}</Link>
          {b.locator && <span className="muted"> · {b.locator}</span>}
          {b.sha256 && <span className="faint mono" title={b.sha256}> · sha256 {b.sha256.slice(0, 12)}…</span>}
        </li>
      ))}
    </ul>
  );
}

function DataTable({ data }: { data: Record<string, unknown> }) {
  const entries = Object.entries(data || {}).filter(([k]) => k !== "members");
  if (!entries.length) return null;
  return (
    <dl className="kv small" style={{ gridTemplateColumns: "minmax(110px,160px) minmax(0,1fr)" }}>
      {entries.map(([k, v]) => (
        <div key={k} style={{ display: "contents" }}>
          <dt>{k}</dt>
          <dd className="break mono" style={{ fontSize: 12 }}>{typeof v === "string" || typeof v === "number" || typeof v === "boolean" ? String(v) : JSON.stringify(v)}</dd>
        </div>
      ))}
    </dl>
  );
}

function ReviewForm({ req, item, onDone }: { req: EngineRequest; item: ResultItem; onDone: () => void }) {
  const toast = useToast();
  const [decision, setDecision] = useState<FindingReview["decision"]>("confirmed");
  const [comment, setComment] = useState("");
  const [busy, setBusy] = useState(false);
  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      await api.post(`/engine/requests/${req.id}/findings/${item.item_id}/review`, { decision, comment });
      toast("ok", "Review recorded in the audit chain");
      setComment("");
      onDone();
    } catch (err) {
      toast("error", errText(err));
    } finally {
      setBusy(false);
    }
  }
  return (
    <form onSubmit={submit} className="stack-sm">
      <div className="seg" role="group" aria-label="Review decision" style={{ alignSelf: "flex-start", flexWrap: "wrap" }}>
        {DECISIONS.map((d) => (
          <button type="button" key={d.v} aria-pressed={decision === d.v} onClick={() => setDecision(d.v)}>
            {d.label}
          </button>
        ))}
      </div>
      <div className="row" style={{ flexWrap: "nowrap" }}>
        <input className="input input-sm" placeholder="Comment (kept in the report and the audit chain)" value={comment} maxLength={1000} onChange={(e) => setComment(e.target.value)} aria-label="Review comment" />
        <button className="btn btn-primary btn-sm" disabled={busy}>
          {busy && <span className="spinner" />} Record review
        </button>
      </div>
    </form>
  );
}

function FindingCard({ req, item, history, evidence, caseId, related, onReviewed, canReview }: {
  req: EngineRequest; item: ResultItem; history: FindingReview[]; evidence?: Evidence[]; caseId: string;
  related: { id: string; title: string }[]; onReviewed: () => void; canReview: boolean;
}) {
  const me = useMe();
  const [open, setOpen] = useState(false);
  const latest = history[history.length - 1];
  return (
    <div className="card" style={{ borderInlineStart: `3px solid var(--sev-${item.severity || "info"})` }}>
      <button
        type="button"
        onClick={() => setOpen((o) => !o)}
        aria-expanded={open}
        style={{ all: "unset", cursor: "pointer", display: "grid", gridTemplateColumns: "18px minmax(0,1fr) auto", gap: 10, padding: "13px 16px", width: "100%", boxSizing: "border-box", alignItems: "center" }}
      >
        {open ? <ChevronDown size={16} /> : <ChevronRight size={16} />}
        <span style={{ minWidth: 0 }}>
          <span style={{ fontWeight: 600, display: "block" }}>{item.title}</span>
          <span className="small faint">
            {String(item.data?.rule || item.kind)} · {item.source?.agent || "engine"} · {item.basis.length} evidence reference(s)
          </span>
        </span>
        <span className="row nowrap" style={{ gap: 12 }}>
          <Sev s={item.severity} />
          <Confidence v={item.confidence} />
          <StatusBadge value={latest?.decision || "unreviewed"} label={latest ? latest.decision.replace(/_/g, " ") : "unreviewed"} pulse={false} />
        </span>
      </button>
      {open && (
        <div className="card-body stack" style={{ borderTop: "1px solid var(--border)" }}>
          {item.detail && <p className="fact">{item.detail}</p>}
          <div className="grid grid-2">
            <div className="stack-sm">
              <div className="section-title">Supporting evidence</div>
              <BasisList item={item} evidence={evidence} caseId={caseId} />
            </div>
            <div className="stack-sm">
              <div className="section-title">Recorded values</div>
              <DataTable data={item.data} />
            </div>
          </div>
          {related.length > 0 && (
            <div className="stack-sm">
              <div className="section-title">Related correlations</div>
              {related.map((r) => (
                <Link key={r.id} href={`/cases/${caseId}/correlation?run=${req.id}#${r.id}`} className="small">
                  {r.title}
                </Link>
              ))}
            </div>
          )}
          <div className="stack-sm">
            <div className="section-title">Analyst review</div>
            {history.length === 0 ? (
              <p className="small muted">Not reviewed yet.</p>
            ) : (
              <ul style={{ margin: 0, paddingInlineStart: 18 }} className="small">
                {history.map((h) => (
                  <li key={h.audit_seq}>
                    <b>{h.decision.replace(/_/g, " ")}</b> by {actor(h.reviewer, me)} · <Time iso={h.at} /> {h.comment && <span className="muted">— “{h.comment}”</span>}
                  </li>
                ))}
              </ul>
            )}
            {canReview && <ReviewForm req={req} item={item} onDone={onReviewed} />}
          </div>
        </div>
      )}
    </div>
  );
}

export function FindingsView({ req, evidence, caseId }: { req: EngineRequest; evidence?: Evidence[]; caseId: string }) {
  const reviews = useApi<FindingReviews>(req.result ? `/engine/requests/${req.id}/finding-reviews` : null);
  const [sev, setSev] = useState<string>("all");
  const [state, setState] = useState<string>("all");
  const result = req.result;
  const related = useMemo(() => {
    const m: Record<string, { id: string; title: string }[]> = {};
    for (const c of result?.correlations || []) for (const mem of c.members) (m[mem] ||= []).push({ id: c.correlation_id, title: c.title });
    return m;
  }, [result]);

  if (!result) return <Empty title="No result yet">Findings appear when the investigation finishes.</Empty>;
  const findings = [...result.findings].sort((a, b) => sevRank(a.severity) - sevRank(b.severity));
  const hist = reviews.data || {};
  const status = (f: ResultItem) => hist[f.item_id]?.at(-1)?.decision || "unreviewed";
  const shown = findings.filter((f) => (sev === "all" || f.severity === sev) && (state === "all" || status(f) === state));

  return (
    <div className="stack">
      <div className="row-between">
        <div className="seg" role="group" aria-label="Severity filter">
          {["all", ...SEVERITIES].map((s) => (
            <button key={s} aria-pressed={sev === s} onClick={() => setSev(s)}>
              {s === "all" ? "All severities" : s}
              {s !== "all" && ` (${findings.filter((f) => f.severity === s).length})`}
            </button>
          ))}
        </div>
        <select className="select input-sm" style={{ width: 210 }} value={state} onChange={(e) => setState(e.target.value)} aria-label="Review state filter">
          <option value="all">All review states</option>
          <option value="unreviewed">Unreviewed</option>
          <option value="confirmed">Confirmed</option>
          <option value="false_positive">False positive</option>
          <option value="needs_more_analysis">Needs more analysis</option>
        </select>
      </div>
      {findings.length === 0 ? (
        <Empty icon={<FileWarning size={20} />} title="No findings">
          No deterministic rule fired on the analysed evidence. This is a statement about the rules that ran, not proof of absence; see the coverage and limitations.
        </Empty>
      ) : shown.length === 0 ? (
        <Empty title="No findings match the filters" />
      ) : (
        shown.map((f) => (
          <FindingCard key={f.item_id} req={req} item={f} history={hist[f.item_id] || []} evidence={evidence} caseId={caseId} related={related[f.item_id] || []} onReviewed={reviews.reload} canReview />
        ))
      )}
      {result.hypotheses.length > 0 && (
        <Card title={<span className="row"><Lightbulb size={15} /> Hypotheses</span>} hint="Possible explanations that the evidence does NOT establish. Never reported as findings.">
          <div className="stack-sm">
            {result.hypotheses.map((h) => (
              <div key={h.item_id} className="hypo">
                <div style={{ fontWeight: 600 }}>{h.title}</div>
                {h.detail && <div className="small muted">{h.detail}</div>}
              </div>
            ))}
          </div>
        </Card>
      )}
      {reviews.error && (
        <p className="small faint">
          <MessageSquare size={12} /> Review history could not be loaded: {reviews.error.message}
        </p>
      )}
    </div>
  );
}
