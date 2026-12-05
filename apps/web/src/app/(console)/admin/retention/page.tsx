"use client";

import { useState } from "react";
import { Archive, Gavel, ShieldCheck, Trash2 } from "lucide-react";
import { Async, Card, Notice, PageHeader, Time, errText, useToast } from "@/components/ui";
import { api, useApi } from "@/lib/api";
import { isAdmin, useMe } from "@/lib/session";

interface RetentionCase {
  case_id: string; status: string; created_at: string; closed_at?: string | null; eligible_at?: string | null; evidence_items: number;
  evidence_bytes: number; legal_hold: boolean; disposed: boolean; open_incidents: number; eligible: boolean; blocking_reasons: string[];
}
interface Overview { retention_days?: number | null; disposal_enabled: boolean; cases: RetentionCase[] }
interface Disposal {
  id: string; case_id: string; reason: string; requested_by: string; requested_at: string; state: "pending" | "approved" | "rejected" | "executed";
  approved_by?: string | null; rejected_by?: string | null; rejection_reason?: string | null; executed_by?: string | null; executed_at?: string | null;
  bytes_remaining: string[]; certificate?: { sha256: string; items: { evidence_id: string; sha256: string; size_bytes: number }[] } | null;
}

const STATE_TONE: Record<string, string> = { pending: "warn", approved: "outline", rejected: "outline", executed: "ok" };

function bytes(n: number) {
  if (n < 1024) return `${n} B`;
  const u = ["KiB", "MiB", "GiB", "TiB"];
  let v = n / 1024, i = 0;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return `${v.toFixed(1)} ${u[i]}`;
}

function CaseRow({ c, onDone }: { c: RetentionCase; onDone: () => void }) {
  const toast = useToast();
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  async function post(path: string, body: object, ok: string) {
    setBusy(true);
    try { await api.post(path, body); toast("ok", ok); setReason(""); onDone(); } catch (x) { toast("error", errText(x)); } finally { setBusy(false); }
  }
  return (
    <tr>
      <td><code className="small">{c.case_id.slice(0, 8)}</code></td>
      <td>{c.status}{c.closed_at && <div className="faint small">closed <Time iso={c.closed_at} /></div>}</td>
      <td>{c.evidence_items} · {bytes(c.evidence_bytes)}</td>
      <td>
        {c.disposed ? <span className="badge badge-outline">disposed</span>
          : c.legal_hold ? <span className="badge badge-danger"><Gavel size={12} /> legal hold</span>
          : c.eligible ? <span className="badge badge-warn">eligible</span>
          : <span className="small muted">{c.blocking_reasons.join("; ")}</span>}
        {!c.eligible && c.eligible_at && !c.legal_hold && !c.disposed && <div className="faint small">from <Time iso={c.eligible_at} /></div>}
      </td>
      <td>
        {!c.disposed && (
          <div className="row" style={{ gap: 6, flexWrap: "wrap" }}>
            <input className="input" style={{ maxWidth: 220 }} placeholder="Reason (required)" aria-label={`Reason for ${c.case_id}`} value={reason}
              onChange={(e) => setReason(e.target.value)} />
            <button className="btn btn-sm" disabled={busy || !reason.trim()}
              onClick={() => post(`/cases/${c.case_id}/legal-hold`, { action: c.legal_hold ? "release" : "place", reason }, c.legal_hold ? "Hold released" : "Hold placed")}>
              <Gavel size={13} /> {c.legal_hold ? "Release hold" : "Place hold"}
            </button>
            {c.eligible && (
              <button className="btn btn-sm" disabled={busy || !reason.trim()} onClick={() => post(`/cases/${c.case_id}/disposals`, { reason }, "Disposal requested")}>
                <Trash2 size={13} /> Request disposal
              </button>
            )}
          </div>
        )}
      </td>
    </tr>
  );
}

function DisposalCard({ d, me, onDone }: { d: Disposal; me: string; onDone: () => void }) {
  const toast = useToast();
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  async function post(path: string, body: object, ok: string) {
    setBusy(true);
    try { await api.post(path, body); toast("ok", ok); onDone(); } catch (x) { toast("error", errText(x)); } finally { setBusy(false); }
  }
  const mine = d.requested_by === me;
  return (
    <div className="stack" style={{ padding: "10px 0", borderBottom: "1px solid var(--border)" }}>
      <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
        <span className={`badge badge-${STATE_TONE[d.state]}`}>{d.state}</span>
        <span className="small">Case <code>{d.case_id.slice(0, 8)}</code> — {d.reason}</span>
        <span className="faint small">requested by {d.requested_by} <Time iso={d.requested_at} /></span>
      </div>
      {d.state === "pending" && (mine
        ? <span className="small faint">Waiting for a second administrator to decide.</span>
        : <div className="row" style={{ gap: 6 }}>
            <input className="input" style={{ maxWidth: 260 }} placeholder="Note (required to reject)" aria-label={`Note for disposal ${d.id}`} value={note}
              onChange={(e) => setNote(e.target.value)} />
            <button className="btn btn-sm btn-primary" disabled={busy} onClick={() => post(`/disposals/${d.id}/decision`, { decision: "approve", note }, "Approved")}>Approve</button>
            <button className="btn btn-sm" disabled={busy || !note.trim()} onClick={() => post(`/disposals/${d.id}/decision`, { decision: "reject", note }, "Rejected")}>Reject</button>
          </div>)}
      {d.state === "rejected" && <span className="small muted">Rejected by {d.rejected_by}: {d.rejection_reason}</span>}
      {(d.state === "approved" || (d.state === "executed" && d.bytes_remaining.length > 0)) && (
        <div>
          <Notice tone="warn">Executing removes the evidence content of this case from the object store. The records, their hashes, findings and the audit chain remain. This cannot be undone.</Notice>
          <button className="btn btn-sm btn-danger" disabled={busy} onClick={() => post(`/disposals/${d.id}/execute`, {}, "Disposal executed")}>
            <Trash2 size={13} /> {d.state === "approved" ? "Execute disposal" : `Retry removal (${d.bytes_remaining.length} left)`}
          </button>
        </div>
      )}
      {d.certificate && (
        <div className="small">
          <ShieldCheck size={13} /> Certificate SHA-256 <code>{d.certificate.sha256}</code> — {d.certificate.items.length} item(s), approved by {d.approved_by},
          executed by {d.executed_by} <Time iso={d.executed_at} />
        </div>
      )}
    </div>
  );
}

export default function RetentionPage() {
  const me = useMe();
  const ov = useApi<Overview>("/retention");
  const ds = useApi<Disposal[]>("/disposals");
  const reload = () => { ov.reload(); ds.reload(); };
  if (!isAdmin(me)) return <Notice tone="warn">Retention and legal hold are managed by administrators.</Notice>;
  return (
    <>
      <PageHeader title="Retention and legal hold" sub="Holds, retention eligibility and two-person disposal. Case names and content are not shown here." />
      <Async q={ov}>
        {(o) => (
          <div className="stack">
            {!o.disposal_enabled
              ? <Notice tone="info" title="Disposal is disabled">No retention period is configured (ARGUS_RETENTION_DAYS). Evidence is kept indefinitely; legal holds can still be recorded.</Notice>
              : <Notice tone="info">Closed cases become eligible {o.retention_days} day(s) after closing, unless on hold or with an open incident.</Notice>}
            <Card title={<><Archive size={16} /> Cases</>} flush>
              <div className="table-wrap">
                <table className="table">
                  <thead><tr><th>Case</th><th>Status</th><th>Evidence</th><th>Retention</th><th>Actions</th></tr></thead>
                  <tbody>{o.cases.map((c) => <CaseRow key={c.case_id} c={c} onDone={reload} />)}</tbody>
                </table>
              </div>
            </Card>
          </div>
        )}
      </Async>
      <Card title={<><Trash2 size={16} /> Disposal requests</>}>
        <Async q={ds}>
          {(list) => list.length === 0 ? <p className="muted small">No disposal requests.</p>
            : <>{list.map((d) => <DisposalCard key={d.id} d={d} me={`user:${me.subject_id}`} onDone={reload} />)}</>}
        </Async>
      </Card>
    </>
  );
}
