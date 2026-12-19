"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { useEffect, useMemo, useState } from "react";
import { AlertTriangle, Ban, CheckCircle2, CircleSlash, Clock, Layers, ListTree, XCircle } from "lucide-react";
import { useCase } from "@/components/case-context";
import { VerifierCard } from "@/components/advice";
import { BehaviorView, hasBehavior } from "@/components/behavior";
import { CorrelationView } from "@/components/correlation";
import { BasisList, evidenceName, FindingsView } from "@/components/findings";
import { TeamMap } from "@/components/team-map";
import { Review } from "@/components/director";
import { ReportView } from "@/components/report";
import { TimelineView } from "@/components/timeline";
import { Async, Card, Empty, KV, Modal, Notice, StatusBadge, Time, errText, useToast } from "@/components/ui";
import { api, useApi } from "@/lib/api";
import { classifications, coverage, isActive, nodePrefix, prefixToEvidence, scopeEvidence, taskDepths } from "@/lib/engine";
import { actor, capLabel, duration, evidenceTypeLabel, explainError, TASK_STATE_LABEL } from "@/lib/format";
import { useMe } from "@/lib/session";
import type { EngineRequest, EngineTask, InvestigationPlan, TaskSummary } from "@/lib/types";

type Tab = "team" | "review" | "tasks" | "findings" | "correlation" | "timeline" | "behavior" | "observations" | "issues" | "report";

function TaskDetail({ id, onClose }: { id: string; onClose: () => void }) {
  const q = useApi<EngineTask>(`/engine/tasks/${id}`);
  const me = useMe();
  return (
    <Modal open onClose={onClose} title="Task detail">
      <Async q={q}>
        {(t) => (
          <div className="stack">
            <KV
              items={[
                ["Task", <code key="n">{t.node}</code>],
                ["Capability", `${capLabel(t.capability)} (${t.capability})`],
                ["State", <StatusBadge key="s" value={t.state} />],
                ["Agent", t.agent_id || "—"],
                ["Attempts", `${t.attempt} of ${t.max_attempts}`],
                ["Time limit", `${t.timeout_s} s`],
                ["Ran", t.started_at ? `${duration(t.started_at, t.finished_at)} (started ${new Date(t.started_at).toISOString().slice(11, 19)}Z)` : "Did not run"],
                ...(t.error_code ? ([["Outcome", <span key="e">{explainError(t.error_code, t.error_message)} <code className="faint">{t.error_code}</code></span>]] as [string, React.ReactNode][]) : []),
                [
                  "Event chain",
                  t.event_chain_valid ? (
                    <span key="c" style={{ color: "var(--ok)" }}><CheckCircle2 size={13} /> intact ({t.events.length} events)</span>
                  ) : (
                    <span key="c" style={{ color: "var(--danger)" }}><XCircle size={13} /> BROKEN</span>
                  ),
                ],
              ]}
            />
            <div>
              {t.capability.startsWith("review.") && t.result && <>
                <div className="section-title">Recorded specialist output</div>
                <pre className="small" style={{whiteSpace:"pre-wrap",overflowWrap:"anywhere",maxHeight:320,overflow:"auto"}}>{JSON.stringify((t.result.result as { output?: unknown } | undefined)?.output,null,2)}</pre>
              </>}
              <div className="section-title">Granted tools and permissions</div>
              <code className="small break">{JSON.stringify((t.spec as { grant?: unknown }).grant ?? {}, null, 0)}</code>
            </div>
            <div>
              <div className="section-title">Events</div>
              <table className="table">
                <tbody>
                  {t.events.map((e) => (
                    <tr key={e.seq}>
                      <td className="mono faint small">{e.seq}</td>
                      <td className="small"><code>{e.event}</code></td>
                      <td className="small muted">{actor(e.actor, me)}</td>
                      <td className="small muted"><Time iso={e.at} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </Async>
    </Modal>
  );
}

function TaskGraph({ tasks, req, onPick }: { tasks: TaskSummary[]; req: EngineRequest; onPick: (id: string) => void }) {
  const { evidence } = useCase();
  const prefixes = prefixToEvidence(req.result);
  const types = classifications(req.result);
  const groups = useMemo(() => {
    const g = new Map<string, TaskSummary[]>();
    for (const t of tasks) {
      const p = nodePrefix(t.node) || "shared";
      g.set(p, [...(g.get(p) || []), t]);
    }
    return [...g.entries()].sort(([a], [b]) => a.localeCompare(b));
  }, [tasks]);
  const depths = useMemo(() => taskDepths(tasks), [tasks]);
  const stageName = ["Integrity", "Description & classification", "Specialists", "Follow-up", "Follow-up"];
  return (
    <div className="stack">
      {groups.map(([p, ts]) => {
        const ev = prefixes[p];
        const maxD = Math.max(...ts.map((t) => depths[t.node] || 0));
        const cols = Array.from({ length: maxD + 1 }, (_, d) => ts.filter((t) => (depths[t.node] || 0) === d));
        const cov = coverage(ts);
        return (
          <Card
            key={p}
            title={
              <span className="row">
                <Layers size={15} /> {ev ? evidenceName(evidence.data, ev) : p === "shared" ? "Cross-evidence tasks" : `Evidence branch ${p}`}
              </span>
            }
            hint={ev ? `${evidenceTypeLabel(types[ev])} · ${cov.completed.length} completed · ${cov.skipped.length} not applicable/skipped · ${cov.failed.length} failed${cov.pending.length ? ` · ${cov.pending.length} pending` : ""}` : undefined}
          >
            <div className="dag">
              {cols.map((col, d) => (
                <div className="dag-col" key={d}>
                  <div className="dag-col-head">{stageName[d] || `Stage ${d + 1}`}</div>
                  {col
                    .sort((a, b) => (a.state === "cancelled" ? 1 : 0) - (b.state === "cancelled" ? 1 : 0) || a.node.localeCompare(b.node))
                    .map((t) => (
                      <button key={t.id} className="task" data-state={t.state} onClick={() => onPick(t.id)} title={explainError(t.error_code, t.error_message)}>
                        <span className="row-between" style={{ flexWrap: "nowrap" }}>
                          <span className="task-cap truncate">{capLabel(t.capability)}</span>
                          <TaskIcon t={t} />
                        </span>
                        <span className="task-node">{t.node}</span>
                        <span className="small faint">
                          {t.state === "cancelled" && t.error_code === "condition_not_met" ? "Not applicable to this content" : TASK_STATE_LABEL[t.state]}
                          {t.started_at && t.finished_at && ` · ${duration(t.started_at, t.finished_at)}`}
                        </span>
                      </button>
                    ))}
                </div>
              ))}
            </div>
          </Card>
        );
      })}
    </div>
  );
}

function TaskIcon({ t }: { t: TaskSummary }) {
  switch (t.state) {
    case "completed":
      return <CheckCircle2 size={14} color="var(--ok)" />;
    case "failed":
    case "timed_out":
      return <XCircle size={14} color="var(--danger)" />;
    case "cancelled":
      return <CircleSlash size={14} color="var(--text-faint)" />;
    case "running":
      return <span className="spinner" style={{ width: 13, height: 13 }} />;
    default:
      return <Clock size={14} color="var(--text-faint)" />;
  }
}

function Issues({ req }: { req: EngineRequest }) {
  const r = req.result;
  const failed = req.tasks.filter((t) => t.state === "failed" || t.state === "timed_out");
  if (!r && !failed.length) return <Empty title="Nothing to report yet" />;
  return (
    <div className="stack">
      {failed.length > 0 && (
        <Card title="Failed tasks" flush>
          <table className="table">
            <tbody>
              {failed.map((t) => (
                <tr key={t.id}>
                  <td><code>{t.node}</code></td>
                  <td>{capLabel(t.capability)}</td>
                  <td className="small">{explainError(t.error_code, t.error_message)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
      )}
      {r && r.errors.length > 0 && (
        <Card title="Errors recorded">
          <pre className="code-block">{JSON.stringify(r.errors, null, 2)}</pre>
        </Card>
      )}
      {r && (
        <Card title="Warnings and stated limits" hint="What each specialist did NOT examine — read these before relying on an absence of findings">
          {r.warnings.length === 0 ? (
            <p className="small muted">No warnings recorded.</p>
          ) : (
            <ul style={{ margin: 0, paddingInlineStart: 18 }} className="small">
              {r.warnings.map((w, i) => (
                <li key={i}>
                  <code className="faint">{w.node}</code> {w.warning}
                </li>
              ))}
            </ul>
          )}
        </Card>
      )}
    </div>
  );
}

function Observations({ req }: { req: EngineRequest }) {
  const { caseId, evidence } = useCase();
  const [q, setQ] = useState("");
  const obs = (req.result?.observations || []).filter((o) => !q || `${o.title} ${JSON.stringify(o.data)}`.toLowerCase().includes(q.toLowerCase()));
  const ind = req.result?.indicators || [];
  return (
    <div className="stack">
      {ind.length > 0 && (
        <Card title="Indicators" flush>
          <table className="table">
            <tbody>
              {ind.map((i) => (
                <tr key={i.item_id}>
                  <td>{i.title}</td>
                  <td><BasisList item={i} evidence={evidence.data} caseId={caseId} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
      )}
      <Card title="Observations" hint="Facts recorded by the specialists (not conclusions)" flush actions={<input className="input input-sm" style={{ width: 220 }} placeholder="Filter" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Filter observations" />}>
        {obs.length === 0 ? (
          <p className="muted small" style={{ padding: 16 }}>No observations.</p>
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Observation</th>
                  <th>Specialist</th>
                  <th>Evidence</th>
                </tr>
              </thead>
              <tbody>
                {obs.map((o) => (
                  <tr key={o.item_id}>
                    <td>
                      <div>{o.title}</div>
                      <details className="small faint">
                        <summary>values</summary>
                        <pre className="code-block">{JSON.stringify(o.data, null, 2)}</pre>
                      </details>
                    </td>
                    <td className="small muted">{o.source?.agent}</td>
                    <td><BasisList item={o} evidence={evidence.data} caseId={caseId} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  );
}

export default function InvestigationWorkspace() {
  const { requestId } = useParams<{ requestId: string }>();
  const { caseId, evidence, requests } = useCase();
  const me = useMe();
  const toast = useToast();
  const q = useApi<EngineRequest>(`/engine/requests/${requestId}`, undefined, { poll: (d) => isActive(d?.status), intervalMs: 2000 });
  const [tab, setTab] = useState<Tab>("team");
  const [taskId, setTaskId] = useState<string | null>(null);
  const [plan, setPlan] = useState<InvestigationPlan | null>(null);
  const wasActive = useMemo(() => ({ v: false }), []);

  useEffect(() => {
    try {
      const s = sessionStorage.getItem(`argus-plan-${requestId}`);
      if (s) setPlan(JSON.parse(s) as InvestigationPlan);
    } catch {
      /* ignore */
    }
  }, [requestId]);

  useEffect(() => {
    if (!q.data) return;
    if (isActive(q.data.status)) wasActive.v = true;
    else if (wasActive.v) {
      wasActive.v = false;
      requests.reload();
      toast(q.data.status === "completed" ? "ok" : "error", `Investigation ${q.data.status}`);
    }
  }, [q.data, requests, toast, wasActive]);

  async function cancel() {
    if (!window.confirm("Cancel this investigation? Running tasks are stopped; finished tasks keep their results.")) return;
    try {
      await api.post(`/engine/requests/${requestId}/cancel`);
      toast("ok", "Cancellation requested");
      q.reload();
    } catch (e) {
      toast("error", errText(e));
    }
  }

  return (
    <Async q={q}>
      {(req) => {
        const cov = coverage(req.tasks);
        const total = req.tasks.length || 1;
        const done = cov.completed.length + cov.skipped.length + cov.failed.length;
        const r = req.result;
        const finished = !isActive(req.status);
        const tabs: { k: Tab; label: string; n?: number }[] = [
          { k: "team", label: "Agent activity" },
          { k: "tasks", label: "Tasks", n: req.tasks.length },
          { k: "findings", label: "Findings", n: r?.findings.length },
          { k: "correlation", label: "Correlation", n: r?.correlations.length },
          { k: "timeline", label: "Timeline", n: r ? r.timeline.length + r.timeline_unplaced.length : undefined },
          ...(r && hasBehavior(r.observations, r.warnings) ? [{ k: "behavior" as Tab, label: "Detections & behaviour" }] : []),
          { k: "observations", label: "Observations", n: r?.observations.length },
          { k: "review", label: "Verifier & Advisor · Next steps" },
          { k: "issues", label: "Warnings & errors", n: r ? r.warnings.length + r.errors.length + cov.failed.length : undefined },
          { k: "report", label: "Report" },
        ];
        return (
          <div className="stack">
            <div className="row-between">
              <div>
                <Link href={`/cases/${caseId}/investigations`} className="small">← All investigations</Link>
                <div className="row" style={{ marginTop: 4 }}>
                  <h2 style={{ fontSize: 18 }}>Investigation <span className="mono">{req.id.slice(0, 8)}</span></h2>
                  <StatusBadge value={req.status} />
                </div>
                <div className="small muted">
                  {actor(req.requested_by, me)} · <Time iso={req.requested_at} /> {req.finished_at && `· ran ${duration(req.requested_at, req.finished_at)}`} · {scopeEvidence(req).length} evidence item(s)
                </div>
              </div>
              <div className="row">
                {isActive(req.status) && !req.cancel_requested && (
                  <button className="btn btn-danger btn-sm" onClick={cancel}>
                    <Ban size={14} /> Cancel
                  </button>
                )}
                {finished && (
                  <button className="btn btn-sm" onClick={() => setTab("report")}>
                    Report
                  </button>
                )}
              </div>
            </div>
            <Card>
              <div className="stack-sm">
                <div className="row-between small">
                  <span>
                    {isActive(req.status) ? (
                      <span className="row"><span aria-hidden="true" className="task-cube">{[0,1,2,3,4,5].map(i=><i key={i}/>)}</span> {req.status === "queued" ? "Waiting for an engine runner to pick up the investigation…" : "Specialists are running…"}</span>
                    ) : (
                      <span>
                        {cov.completed.length} completed · {cov.skipped.length} not applicable / skipped · {cov.failed.length} failed
                      </span>
                    )}
                  </span>
                  <span className="muted">{done}/{total} tasks settled</span>
                </div>
                <div className="stackbar" style={{ height: 8 }}>
                  <span style={{ width: `${(cov.completed.length / total) * 100}%`, background: "var(--ok)" }} />
                  <span style={{ width: `${(cov.failed.length / total) * 100}%`, background: "var(--danger)" }} />
                  <span style={{ width: `${(cov.skipped.length / total) * 100}%`, background: "var(--border-strong)" }} />
                </div>
                {req.status === "queued" && (
                  <p className="small faint">
                    Investigations are executed by the Ravnir engine runner service (<code>argus_runner</code>), never inside the web or API process. If this stays queued, check the runner on the System page.
                  </p>
                )}
              </div>
            </Card>
            {plan?.director && <Notice tone="info">Director · {plan.director.goal_title} · {plan.director.selection.rule} · serial ceiling {plan.director.budget.worst_case_serial_seconds}s</Notice>}
            {plan && plan.unplanned.length > 0 && (
              <Notice tone="warn" title="Capabilities that could not be planned on this server">
                <ul style={{ margin: "4px 0 0", paddingInlineStart: 18 }}>
                  {plan.unplanned.map((u) => (
                    <li key={u.capability} className="small">
                      <b>{capLabel(u.capability)}</b> — {u.reason}
                    </li>
                  ))}
                </ul>
              </Notice>
            )}
            {req.status === "failed" && <Notice tone="danger" title="The investigation failed">See “Warnings & errors” for the failed tasks and their recorded reasons. Completed tasks keep their results.</Notice>}
            <div className="tabs" role="tablist">
              {tabs.map((t) => (
                <button key={t.k} role="tab" className="tab" aria-selected={tab === t.k} onClick={() => setTab(t.k)}>
                  {t.label}
                  {t.n !== undefined && <span className="count">{t.n}</span>}
                </button>
              ))}
            </div>
            {tab === "team" && <TeamMap tasks={req.tasks} onPick={setTaskId}/>}
            {tab === "tasks" && <TaskGraph tasks={req.tasks} req={req} onPick={setTaskId} />}
            {tab === "findings" && <FindingsView req={req} evidence={evidence.data} caseId={caseId} />}
            {tab === "correlation" && (r ? <CorrelationView result={r} evidence={evidence.data} caseId={caseId} /> : <Empty title="Not finished yet" />)}
            {tab === "timeline" && (r ? <TimelineView result={r} evidence={evidence.data} caseId={caseId} /> : <Empty title="Not finished yet" />)}
            {tab === "behavior" && r && <BehaviorView observations={r.observations} findings={r.findings} evidence={evidence.data} caseId={caseId} warnings={r.warnings} />}
            {tab === "observations" && <Observations req={req} />}
            {tab === "review" && (finished && r ? <Review req={req}/> : <p>Waiting for investigation results.</p>)}
            {tab === "issues" && <Issues req={req} />}
            {tab === "issues" && finished && r && <VerifierCard requestId={req.id} />}
            {tab === "report" && <ReportView requestId={req.id} finished={finished && !!r} />}
            {taskId && <TaskDetail id={taskId} onClose={() => setTaskId(null)} />}
            {r && cov.failed.length === 0 && r.findings.length === 0 && tab === "tasks" && (
              <p className="small faint">
                <AlertTriangle size={12} /> No findings were produced. Absence of findings is not proof of absence; check the warnings for what was not examined.
              </p>
            )}
            <p className="small faint">
              <ListTree size={12} /> Click any task for its agent, granted tools, timing and hash-chained event log.
            </p>
          </div>
        );
      }}
    </Async>
  );
}
