"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { useState } from "react";
import { Crosshair, Flag, Play, RotateCcw, Siren, StickyNote } from "lucide-react";
import { Async, Card, Notice, PageHeader, Time, errText, useToast } from "@/components/ui";
import { api, useApi } from "@/lib/api";
import { RUN_LABEL, RUN_TONE } from "@/lib/hunts";
import type { AttackCoverage, Hunt, HuntRun, IocSet } from "@/lib/types";

function RunResult({ runId }: { runId: string }) {
  const q = useApi<HuntRun>(`/hunt-runs/${runId}`);
  return (
    <Async q={q}>
      {(r) => (
        <div className="stack" data-run-status={r.status}>
          <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
            <span className={`badge badge-${RUN_TONE[r.status]}`}>{RUN_LABEL[r.status]}</span>
            <span className="small">{r.match_count} match(es) · {r.examined} record(s) of the needed type examined
              {r.result.iocs_matched != null && <> · {r.result.iocs_matched} IOC(s) matched</>}</span>
            <span className="faint small">run by {r.actor} <Time iso={r.at} /></span>
          </div>
          {r.status === "no_data" && (
            <Notice tone="warn" title="No data to hunt over">
              This case has none of the data the hunt needs, so the result says nothing either way. Ingest and investigate the relevant evidence, then run
              the hunt again.
            </Notice>
          )}
          <div className="small">
            <b>Coverage.</b>{" "}
            {r.result.coverage.present.map((c) => <span key={`p${c.source}${c.type}`} className="badge badge-ok" style={{ marginRight: 4 }}>{c.source}:{c.type} ({c.records})</span>)}
            {r.result.coverage.missing.map((c) => <span key={`m${c.source}${c.type}`} className="badge badge-outline" style={{ marginRight: 4 }}>{c.source}:{c.type} — none</span>)}
          </div>
          <div className="small faint">
            Data examined: {r.result.artifacts_examined ?? 0} graph artefact(s), {r.result.engine_requests?.length ?? 0} completed investigation(s). {r.result.notes}
          </div>
          {r.result.truncated && <Notice tone="warn">Only the first {r.result.matches?.length} matches are stored; narrow the hunt to see all.</Notice>}
          {(r.result.matches?.length ?? 0) > 0 && (
            <div className="table-wrap"><table className="table">
              <thead><tr><th>Time (UTC)</th><th>Record</th><th>Matched</th><th>Assurance</th><th>Evidence</th></tr></thead>
              <tbody>{r.result.matches!.map((m, i) => (
                <tr key={i}>
                  <td className="small nowrap">{m.time_utc ?? <span className="faint">unplaced</span>}</td>
                  <td className="small"><code>{m.source}:{m.type}</code><div className="muted">{m.summary}</div></td>
                  <td className="small">{m.matched.map((x, j) => <div key={j}><code>{x.field}</code> {x.ioc ? <>= IOC {x.ioc_type} <code>{x.ioc}</code></> : x.op} → <code>{String(x.observed)}</code></div>)}</td>
                  <td><span className={`badge badge-${m.assurance === "exact" ? "ok" : "warn"}`} title={m.assurance === "text" ? "Substring in free text: weaker, more false positives" : "Equal value in a typed field"}>{m.assurance}</span></td>
                  <td className="small">{m.evidence_ids.map((e) => <code key={e}>{e.slice(0, 8)} </code>)}</td>
                </tr>))}</tbody>
            </table></div>
          )}
        </div>
      )}
    </Async>
  );
}

function IocSetInfo({ id }: { id: string }) {
  const q = useApi<IocSet>(`/ioc-sets/${id}`);
  return (
    <Async q={q}>
      {(s) => (
        <div className="small">
          IOC set <b>{s.name}</b> ({s.format}), {s.iocs?.length ?? 0} indicator(s), source SHA-256 <code>{s.source_sha256.slice(0, 16)}…</code>
          {(s.unsupported?.length ?? 0) > 0 && (
            <details style={{ marginTop: 4 }}><summary>{s.unsupported!.length} entr{s.unsupported!.length === 1 ? "y" : "ies"} not used</summary>
              <ul>{s.unsupported!.map((u, i) => <li key={i}><code>{u.entry}</code>: {u.reason}</li>)}</ul></details>
          )}
        </div>
      )}
    </Async>
  );
}

function Coverage({ caseId }: { caseId: string }) {
  const q = useApi<AttackCoverage>(`/cases/${caseId}/attack-coverage`);
  return (
    <Card title="ATT&CK coverage in this case" hint="Latest run of each hunt, plus engine findings that carry technique ids">
      <Async q={q}>
        {(c) => Object.keys(c.techniques).length === 0 ? <p className="muted small">Nothing hunted or detected yet. {c.note}</p> : (
          <>
            <div className="table-wrap"><table className="table">
              <thead><tr><th>Technique</th><th>Hunts (latest run)</th><th>Engine findings</th></tr></thead>
              <tbody>{Object.entries(c.techniques).map(([t, v]) => (
                <tr key={t}><td><code>{t}</code></td>
                  <td className="small">{v.hunts.map((x) => <div key={x.hunt_id}><Link href={`/hunts/${x.hunt_id}`}>{x.title}</Link>{" "}
                    <span className={`badge badge-${RUN_TONE[x.status]}`}>{RUN_LABEL[x.status]}</span></div>)}</td>
                  <td>{v.findings || <span className="faint">—</span>}</td></tr>))}</tbody>
            </table></div>
            <p className="small faint">{c.note}</p>
          </>
        )}
      </Async>
    </Card>
  );
}

export default function HuntPage() {
  const { huntId } = useParams<{ huntId: string }>();
  const toast = useToast();
  const q = useApi<Hunt>(`/hunts/${huntId}`);
  const runs = useApi<HuntRun[]>(`/hunts/${huntId}/runs`);
  const [text, setText] = useState("");
  const [conclusion, setConclusion] = useState("inconclusive");
  const [sev, setSev] = useState("high");
  const [busy, setBusy] = useState(false);
  const [shown, setShown] = useState<string>();
  const reload = () => { q.reload(); runs.reload(); };
  async function post(path: string, body: object | undefined, ok: string, clear = true) {
    setBusy(true);
    try {
      const r = await api.post<HuntRun | Hunt>(`/hunts/${huntId}/${path}`, body ?? {});
      toast("ok", ok);
      if (path === "runs") setShown((r as HuntRun).id);
      if (clear) setText("");
      reload();
    } catch (x) {
      toast("error", errText(x));
    } finally {
      setBusy(false);
    }
  }
  return (
    <Async q={q}>
      {(h) => {
        const current = shown ?? h.last_run?.id;
        const def = h.definition as Record<string, unknown>;
        return (
          <>
            <PageHeader eyebrow={<Link href="/hunts">Threat hunting</Link>} title={h.title}
              sub={<>{h.kind} hunt{h.attack.length > 0 && <> · ATT&amp;CK {h.attack.join(", ")}</>} · created by {h.created_by} <Time iso={h.created_at} /></>}
              actions={<button className="btn btn-primary" disabled={busy || h.state === "concluded"} onClick={() => post("runs", undefined, "Hunt run recorded", false)}>
                <Play size={14} /> Run hunt</button>} />
            {h.state === "concluded" && (
              <Notice tone="info" title={`Concluded: ${h.conclusion}`}>{h.conclusion_note} — {h.concluded_by} <Time iso={h.concluded_at} /></Notice>
            )}
            {h.incident_id && <Notice tone="warn"><Siren size={14} /> Escalated to <Link href={`/incidents/${h.incident_id}`}>an incident</Link>.</Notice>}
            <Card title={<><Crosshair size={16} /> Hypothesis and definition</>}>
              <p>{h.hypothesis || <span className="faint">No hypothesis recorded.</span>}</p>
              {h.kind === "library" && (
                <div className="small">Library hunt <code>{String(def.library_id)}</code> v{String(def.version)}, file SHA-256 <code>{String(def.sha256).slice(0, 16)}…</code>
                  <div className="muted">False positives: {String(def.false_positives)}</div>
                  {def.next_steps ? <div className="muted">Next steps: {String(def.next_steps)}</div> : null}</div>
              )}
              {h.kind === "ioc" && <IocSetInfo id={String(def.ioc_set_id)} />}
              {def.query ? <pre className="mono small" style={{ whiteSpace: "pre-wrap" }}>{JSON.stringify(def.query, null, 2)}</pre> : null}
            </Card>
            <Card title={<><Play size={16} /> {shown ? "Run result" : "Last run"}</>}>
              {current ? <RunResult key={current} runId={current} /> : <p className="muted small">This hunt has not been run yet.</p>}
            </Card>
            <Card title="Runs">
              <Async q={runs}>
                {(list) => list.length === 0 ? <p className="muted small">No runs.</p> : (
                  <ul className="small" style={{ margin: 0, paddingLeft: 16 }}>
                    {list.map((r) => <li key={r.id}><button className="btn btn-ghost btn-sm" onClick={() => setShown(r.id)}>
                      <span className={`badge badge-${RUN_TONE[r.status]}`}>{RUN_LABEL[r.status]}</span> {r.match_count} match(es) · <Time iso={r.at} /> · {r.actor}</button></li>)}
                  </ul>)}
              </Async>
            </Card>
            <Card title={<><StickyNote size={16} /> Notes, conclusion and escalation</>}>
              {h.notes.length > 0 && <ul className="small" style={{ marginTop: 0 }}>{h.notes.map((n, i) => <li key={i}>{n.text} — {n.actor} <Time iso={n.at} /></li>)}</ul>}
              <div className="field"><label htmlFor="hunt-text">Text</label>
                <textarea id="hunt-text" className="input" rows={2} maxLength={4000} value={text} onChange={(e) => setText(e.target.value)}
                  placeholder="A note, the rationale for a conclusion, or the reason to reopen" /></div>
              <div className="row" style={{ gap: 6, flexWrap: "wrap" }}>
                <button className="btn" disabled={busy || !text.trim()} onClick={() => post("notes", { text }, "Note added")}><StickyNote size={14} /> Add note</button>
                {h.state === "open" ? (<>
                  <select className="select" style={{ maxWidth: 160 }} aria-label="Conclusion" value={conclusion} onChange={(e) => setConclusion(e.target.value)}>
                    {["confirmed", "refuted", "inconclusive"].map((c) => <option key={c}>{c}</option>)}</select>
                  <button className="btn" disabled={busy || !text.trim() || h.run_count === 0} title={h.run_count === 0 ? "Run the hunt first" : ""}
                    onClick={() => post("conclude", { conclusion, note: text }, "Hunt concluded")}><Flag size={14} /> Conclude</button>
                </>) : (
                  <button className="btn" disabled={busy || !text.trim()} onClick={() => post("reopen", { note: text }, "Hunt reopened")}><RotateCcw size={14} /> Reopen</button>
                )}
                {!h.incident_id && (<>
                  <select className="select" style={{ maxWidth: 130 }} aria-label="Incident severity" value={sev} onChange={(e) => setSev(e.target.value)}>
                    {["critical", "high", "medium", "low"].map((c) => <option key={c}>{c}</option>)}</select>
                  <button className="btn btn-danger" disabled={busy} onClick={() => post("escalate", { severity: sev, priority: sev === "critical" ? "p1" : "p2", ...(text.trim() ? { summary: text } : {}) }, "Incident opened")}>
                    <Siren size={14} /> Escalate to incident</button>
                </>)}
              </div>
            </Card>
            <Coverage caseId={h.case_id} />
          </>
        );
      }}
    </Async>
  );
}
