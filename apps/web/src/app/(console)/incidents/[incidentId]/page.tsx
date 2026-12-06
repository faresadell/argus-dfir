"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { useState } from "react";
import { CheckCircle2, Download, ListChecks, ShieldAlert, ThumbsDown, ThumbsUp } from "lucide-react";
import { Async, Card, Notice, PageHeader, Time, errText, useToast } from "@/components/ui";
import { api, useApi } from "@/lib/api";
import { useMe } from "@/lib/session";
import type { Incident, IncidentTask, IncidentTimelineItem, Playbook } from "@/lib/types";
import { SEV_TONE } from "@/lib/format";

const PHASES = ["triage", "investigate", "contain", "eradicate", "recover", "post_incident"];
const STATUSES = ["new", "triage", "investigating", "containing", "eradicating", "recovering", "post_incident", "closed"];

function TaskRow({ t, me, onChange }: { t: IncidentTask; me?: string; onChange: () => void }) {
  const toast = useToast();
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const act = async (path: string, body: Record<string, unknown>, ok: string) => {
    setBusy(true);
    try {
      await api.post(`/incident-tasks/${t.id}/${path}`, { ...body, ...(note ? { note } : {}) });
      toast("ok", ok);
      setNote("");
      onChange();
    } catch (x) {
      toast("error", errText(x));
    } finally {
      setBusy(false);
    }
  };
  const finished = t.status === "done" || t.status === "skipped";
  const mine = (who?: string | null) => !!who && !!me && who === me;
  return (
    <div className="card" style={{ padding: 12, marginBottom: 8 }} data-task={t.step_id ?? t.id}>
      <div className="row" style={{ justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
        <div style={{ minWidth: 0 }}>
          <b>{t.title}</b>{" "}
          <span className="badge badge-outline">{t.status.replace(/_/g, " ")}</span>{" "}
          {t.requires_approval && (
            <span className={`badge badge-${t.approval === "approved" ? "ok" : t.approval === "rejected" ? "danger" : "warn"}`}>
              <ShieldAlert size={12} /> approval: {t.approval.replace(/_/g, " ")}
            </span>
          )}
          {t.action && <span className="small faint"> · action <code>{t.action}</code></span>}
          <div className="small muted" style={{ marginTop: 4 }}>{t.guidance}</div>
          {t.success && <div className="small faint">Done when: {t.success}</div>}
          {(t.approved_by || t.executed_by || t.verified_by) && (
            <div className="small" style={{ marginTop: 4 }}>
              {t.approval_requested_by && <>requested by {t.approval_requested_by} · </>}
              {t.approved_by && <>{t.approval === "rejected" ? "rejected" : "approved"} by {t.approved_by} · </>}
              {t.executed_by && <>executed by {t.executed_by} · </>}
              {t.verified_by && <>verified by {t.verified_by}</>}
            </div>
          )}
          {t.notes.length > 0 && <ul className="small muted" style={{ margin: "6px 0 0 16px" }}>{t.notes.map((n, i) => <li key={i}>{n.text} — {n.by}</li>)}</ul>}
        </div>
      </div>
      {!finished && (
        <div className="row" style={{ gap: 6, marginTop: 8, flexWrap: "wrap" }}>
          <input className="input" style={{ maxWidth: 280 }} placeholder="Note (optional)" value={note} onChange={(e) => setNote(e.target.value)} aria-label={`Note for ${t.title}`} />
          {t.status === "open" && <button className="btn" disabled={busy} onClick={() => act("events", { kind: "status", status: "in_progress" }, "Started")}>Start</button>}
          {t.requires_approval && t.approval === "not_requested" && (
            <button className="btn" disabled={busy} onClick={() => act("events", { kind: "approval_requested" }, "Approval requested")}>Request approval</button>)}
          {t.requires_approval && t.approval === "pending" && !mine(t.approval_requested_by) && (<>
            <button className="btn btn-primary" disabled={busy} onClick={() => act("decision", { decision: "approve" }, "Approved")}><ThumbsUp size={14} /> Approve</button>
            <button className="btn" disabled={busy || !note} title="A rejection needs a reason (note)" onClick={() => act("decision", { decision: "reject" }, "Rejected")}><ThumbsDown size={14} /> Reject</button>
          </>)}
          {t.requires_approval && t.approval === "pending" && mine(t.approval_requested_by) && <span className="small faint">Waiting for a second responder to decide.</span>}
          {t.requires_approval && t.approval === "approved" && !t.executed_by && (
            <button className="btn" disabled={busy} onClick={() => act("events", { kind: "executed" }, "Execution recorded")}>Record execution</button>)}
          {t.requires_approval && t.executed_by && !t.verified_by && !mine(t.executed_by) && (
            <button className="btn" disabled={busy} onClick={() => act("events", { kind: "verified" }, "Verified")}>Verify</button>)}
          {(!t.requires_approval || t.verified_by) && (
            <button className="btn" disabled={busy} onClick={() => act("events", { kind: "status", status: "done" }, "Done")}><CheckCircle2 size={14} /> Done</button>)}
          <button className="btn btn-ghost" disabled={busy} onClick={() => act("events", { kind: "status", status: "skipped" }, "Skipped")}>Skip</button>
        </div>
      )}
    </div>
  );
}

export default function IncidentPage() {
  const { incidentId } = useParams<{ incidentId: string }>();
  const me = useMe();
  const toast = useToast();
  const q = useApi<Incident>(`/incidents/${incidentId}`);
  const pbs = useApi<Playbook[]>("/playbooks");
  const tl = useApi<IncidentTimelineItem[]>(`/incidents/${incidentId}/timeline`);
  const [pb, setPb] = useState("");
  const [lesson, setLesson] = useState({ kind: "lesson", text: "" });
  const reload = () => { q.reload(); tl.reload(); };
  const post = async (path: string, body: unknown, ok: string) => {
    try {
      await api.post(path, body);
      toast("ok", ok);
      reload();
    } catch (x) {
      toast("error", errText(x));
    }
  };
  return (
    <Async q={q}>
      {(inc) => (
        <>
          <PageHeader eyebrow={<Link href="/incidents">Incidents</Link>} title={inc.title}
            sub={<>{inc.category.replace(/_/g, " ")} · opened <Time iso={inc.created_at} /> by {inc.created_by} · <Link href={`/cases/${inc.case_id}`}>case</Link></>}
            actions={<a className="btn" href={api.url(`/incidents/${inc.id}/report`, { format: "html" })}><Download size={14} /> Report (HTML)</a>} />
          {inc.open_approvals > 0 && <Notice tone="warn" title="Approvals pending">{inc.open_approvals} action(s) wait for a second responder.</Notice>}
          <div className="grid" style={{ display: "grid", gridTemplateColumns: "minmax(0,2fr) minmax(0,1fr)", gap: 16 }}>
            <div className="stack">
              <Card title={<><ListChecks size={16} /> Response tasks</>}>
                {(inc.tasks ?? []).length === 0 && <p className="muted small">No tasks yet: apply a playbook.</p>}
                {PHASES.map((ph) => {
                  const ts = (inc.tasks ?? []).filter((t) => t.phase === ph);
                  if (!ts.length) return null;
                  return (<div key={ph} style={{ marginBottom: 12 }}>
                    <h3 className="small" style={{ textTransform: "uppercase", letterSpacing: ".05em" }}>{ph.replace(/_/g, " ")}</h3>
                    {ts.map((t) => <TaskRow key={t.id} t={t} me={me ? `user:${me.subject_id}` : undefined} onChange={reload} />)}
                  </div>);
                })}
              </Card>
              <Card title="Timeline (recording order)">
                <Async q={tl}>{(items) => (
                  <ol className="small" style={{ margin: 0, paddingLeft: 18 }}>
                    {items.map((i, n) => <li key={n}><Time iso={i.at} /> · <b>{i.kind}</b> · {i.text} <span className="faint">— {i.actor}</span></li>)}
                  </ol>)}</Async>
                <p className="small faint">Times are when actions were recorded in ARGUS. Order is not causation.</p>
              </Card>
            </div>
            <div className="stack">
              <Card title="State">
                <dl className="kv">
                  <dt>Status</dt><dd>
                    <select className="select" aria-label="Status" value={inc.status} onChange={(e) => post(`/incidents/${inc.id}/update`, { status: e.target.value }, "Status changed")}>
                      {STATUSES.map((s) => <option key={s} value={s}>{s.replace(/_/g, " ")}</option>)}</select></dd>
                  <dt>Severity</dt><dd>
                    <select className="select" aria-label="Severity" value={inc.severity} onChange={(e) => post(`/incidents/${inc.id}/update`, { severity: e.target.value }, "Severity changed")}>
                      {["critical", "high", "medium", "low"].map((s) => <option key={s}>{s}</option>)}</select>{" "}
                    <span className={`badge badge-${SEV_TONE[inc.severity] || "outline"}`}>{inc.severity}</span></dd>
                  <dt>Priority</dt><dd>
                    <select className="select" aria-label="Priority" value={inc.priority} onChange={(e) => post(`/incidents/${inc.id}/update`, { priority: e.target.value }, "Priority changed")}>
                      {["p1", "p2", "p3", "p4"].map((s) => <option key={s}>{s}</option>)}</select></dd>
                  <dt>Assignee</dt><dd>{inc.assignee ?? <span className="faint">—</span>}</dd>
                </dl>
                {inc.summary && <p className="small muted">{inc.summary}</p>}
              </Card>
              <Card title="Playbooks">
                {inc.playbooks.map((p) => <div key={p.id} className="small">{p.id} {p.version} <span className="faint">applied <Time iso={p.at} /></span></div>)}
                <div className="row" style={{ gap: 6, marginTop: 8 }}>
                  <select className="select" aria-label="Playbook" value={pb} onChange={(e) => setPb(e.target.value)}>
                    <option value="">Choose a playbook…</option>
                    {(pbs.data ?? []).filter((p) => !inc.playbooks.some((a) => a.id === p.id)).map((p) => <option key={p.id} value={p.id}>{p.title}</option>)}
                  </select>
                  <button className="btn" disabled={!pb} onClick={() => { post(`/incidents/${inc.id}/playbooks`, { playbook_id: pb }, "Playbook applied"); setPb(""); }}>Apply</button>
                </div>
                <p className="small faint">Playbook guidance is a recommendation. Actions on customer systems need a second responder&apos;s approval.</p>
              </Card>
              <Card title="Post-incident review">
                {inc.lessons.map((l, i) => <div key={i} className="small"><span className="badge badge-outline">{l.kind}</span> {l.text} <span className="faint">— {l.by}</span></div>)}
                <div className="stack" style={{ marginTop: 8 }}>
                  <select className="select" aria-label="Review entry kind" value={lesson.kind} onChange={(e) => setLesson({ ...lesson, kind: e.target.value })}>
                    <option value="lesson">Lesson learned</option><option value="followup">Follow-up task</option></select>
                  <textarea className="input" rows={2} aria-label="Review entry" value={lesson.text} onChange={(e) => setLesson({ ...lesson, text: e.target.value })} />
                  <button className="btn" disabled={!lesson.text.trim()} onClick={() => { post(`/incidents/${inc.id}/lessons`, lesson, "Recorded"); setLesson({ ...lesson, text: "" }); }}>Record</button>
                </div>
              </Card>
            </div>
          </div>
        </>
      )}
    </Async>
  );
}
