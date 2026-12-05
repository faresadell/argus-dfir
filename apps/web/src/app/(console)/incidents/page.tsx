"use client";

import Link from "next/link";
import { useState } from "react";
import { Plus, Siren } from "lucide-react";
import { Async, Card, Empty, Modal, Notice, PageHeader, Time, errText, useToast } from "@/components/ui";
import { api, useApi } from "@/lib/api";
import type { CaseState, Incident } from "@/lib/types";
import { SEV_TONE } from "@/lib/format";

const CATEGORIES = ["ransomware", "account_compromise", "malware", "phishing", "data_exfiltration", "network_intrusion", "insider", "dos", "other"];

function NewIncident({ onDone }: { onDone: (id: string) => void }) {
  const toast = useToast();
  const cases = useApi<CaseState[]>("/cases");
  const [f, setF] = useState({ case_id: "", title: "", category: "ransomware", severity: "high", priority: "p2", summary: "" });
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string>();
  const set = (k: string, v: string) => setF({ ...f, [k]: v });
  return (
    <form className="stack" onSubmit={async (e) => {
      e.preventDefault();
      setBusy(true);
      setErr(undefined);
      try {
        const { case_id, ...body } = f;
        const inc = await api.post<Incident>(`/cases/${case_id}/incidents`, body);
        toast("ok", "Incident opened");
        onDone(inc.id);
      } catch (x) {
        setErr(errText(x));
      } finally {
        setBusy(false);
      }
    }}>
      {err && <Notice tone="danger">{err}</Notice>}
      <div className="field">
        <label htmlFor="ni-case">Case</label>
        <select id="ni-case" className="select" required value={f.case_id} onChange={(e) => set("case_id", e.target.value)}>
          <option value="">Select a case…</option>
          {(cases.data ?? []).map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
        </select>
        <small className="help">The incident inherits the case&apos;s members, evidence and audit trail.</small>
      </div>
      <div className="field"><label htmlFor="ni-title">Title</label>
        <input id="ni-title" className="input" required maxLength={200} value={f.title} onChange={(e) => set("title", e.target.value)} /></div>
      <div className="row" style={{ gap: 12 }}>
        <div className="field" style={{ flex: 1 }}><label htmlFor="ni-cat">Category</label>
          <select id="ni-cat" className="select" value={f.category} onChange={(e) => set("category", e.target.value)}>
            {CATEGORIES.map((c) => <option key={c} value={c}>{c.replace(/_/g, " ")}</option>)}</select></div>
        <div className="field" style={{ flex: 1 }}><label htmlFor="ni-sev">Severity</label>
          <select id="ni-sev" className="select" value={f.severity} onChange={(e) => set("severity", e.target.value)}>
            {["critical", "high", "medium", "low"].map((c) => <option key={c}>{c}</option>)}</select></div>
        <div className="field" style={{ flex: 1 }}><label htmlFor="ni-pri">Priority</label>
          <select id="ni-pri" className="select" value={f.priority} onChange={(e) => set("priority", e.target.value)}>
            {["p1", "p2", "p3", "p4"].map((c) => <option key={c}>{c}</option>)}</select></div>
      </div>
      <div className="field"><label htmlFor="ni-sum">Summary</label>
        <textarea id="ni-sum" className="input" rows={3} maxLength={4000} value={f.summary} onChange={(e) => set("summary", e.target.value)} /></div>
      <div className="row" style={{ justifyContent: "flex-end" }}>
        <button className="btn btn-primary" disabled={busy || !f.case_id || !f.title.trim()}><Plus size={14} /> Open incident</button>
      </div>
    </form>
  );
}

export default function IncidentsPage() {
  const q = useApi<Incident[]>("/incidents");
  const [open, setOpen] = useState(false);
  return (
    <>
      <PageHeader eyebrow="Incident response" title="Incidents" sub="Every incident in the cases you are a member of"
        actions={<button className="btn btn-primary" onClick={() => setOpen(true)}><Plus size={14} /> New incident</button>} />
      <Async q={q}>
        {(list) => list.length === 0 ? (
          <Empty icon={<Siren size={20} />} title="No incidents">Open an incident from an alert or an investigation case.</Empty>
        ) : (
          <Card flush>
            <div className="table-wrap"><table className="table">
              <thead><tr><th>Incident</th><th>Category</th><th>Severity</th><th>Priority</th><th>Status</th><th>Tasks</th><th>Approvals</th><th>Updated</th></tr></thead>
              <tbody>{list.map((i) => (
                <tr key={i.id}>
                  <td><Link href={`/incidents/${i.id}`}>{i.title}</Link></td>
                  <td>{i.category.replace(/_/g, " ")}</td>
                  <td><span className={`badge badge-${SEV_TONE[i.severity] || "outline"}`}>{i.severity}</span></td>
                  <td>{i.priority.toUpperCase()}</td>
                  <td><span className="badge badge-outline">{i.status.replace(/_/g, " ")}</span></td>
                  <td className="small">{i.task_counts ? `${(i.task_counts.done ?? 0) + (i.task_counts.skipped ?? 0)} / ${Object.values(i.task_counts).reduce((a, b) => a + b, 0)}` : "—"}</td>
                  <td>{i.open_approvals ? <span className="badge badge-warn">{i.open_approvals} pending</span> : <span className="faint">—</span>}</td>
                  <td><Time iso={i.updated_at} rel /></td>
                </tr>))}</tbody>
            </table></div>
          </Card>
        )}
      </Async>
      <Modal open={open} onClose={() => setOpen(false)} title="New incident">
        <NewIncident onDone={(id) => { setOpen(false); window.location.assign(`/incidents/${id}`); }} />
      </Modal>
    </>
  );
}
