"use client";

import Link from "next/link";
import { useMemo } from "react";
import { GitBranch, ShieldQuestion, CheckSquare } from "lucide-react";
import { Card, Confidence, Empty, Sev } from "@/components/ui";
import { evidenceName } from "@/components/findings";
import { utc } from "@/lib/format";
import type { EngineResult, Evidence } from "@/lib/types";

/** A small graph: evidence items on one side, correlations on the other, edges where a correlation draws on an item. */
function Graph({ result, evidence }: { result: EngineResult; evidence?: Evidence[] }) {
  const evs = Array.from(new Set(result.correlations.flatMap((c) => c.evidence_ids)));
  const cs = result.correlations;
  const rowH = 46;
  const H = Math.max(evs.length, cs.length) * rowH + 16;
  const W = 900;
  const ey = (i: number) => 8 + i * rowH + rowH / 2 + ((Math.max(evs.length, cs.length) - evs.length) * rowH) / 2;
  const cy = (i: number) => 8 + i * rowH + rowH / 2 + ((Math.max(evs.length, cs.length) - cs.length) * rowH) / 2;
  return (
    <svg viewBox={`0 0 ${W} ${H}`} style={{ width: "100%", height: "auto" }} role="img" aria-label="Correlation graph between evidence items and correlations">
      {cs.map((c, j) =>
        c.evidence_ids.map((e) => {
          const i = evs.indexOf(e);
          return <path key={c.correlation_id + e} d={`M 250 ${ey(i)} C 420 ${ey(i)}, 480 ${cy(j)}, 600 ${cy(j)}`} fill="none" stroke={`var(--sev-${c.severity})`} strokeOpacity={0.55} strokeWidth={2} />;
        }),
      )}
      {evs.map((e, i) => (
        <g key={e}>
          <rect x={10} y={ey(i) - 16} width={240} height={32} rx={8} fill="var(--surface-2)" stroke="var(--border-strong)" />
          <text x={22} y={ey(i) + 4} fill="var(--text)" fontSize={12.5}>{evidenceName(evidence, e).slice(0, 30)}</text>
        </g>
      ))}
      {cs.map((c, j) => (
        <g key={c.correlation_id}>
          <rect x={600} y={cy(j) - 16} width={290} height={32} rx={8} fill="var(--surface-2)" stroke={`var(--sev-${c.severity})`} />
          <text x={612} y={cy(j) + 4} fill="var(--text)" fontSize={12}>{c.rule.replace(/_/g, " ").slice(0, 40)}</text>
        </g>
      ))}
    </svg>
  );
}

export function CorrelationView({ result, evidence, caseId }: { result: EngineResult; evidence?: Evidence[]; caseId: string }) {
  const items = useMemo(() => {
    const m: Record<string, { title: string; kind: string }> = {};
    for (const x of [...result.findings, ...result.observations, ...result.indicators]) m[x.item_id] = { title: x.title, kind: x.kind };
    for (const e of result.timeline) m[e.event_id] = { title: `${utc(e.normalized_utc)} — ${e.description}`, kind: "timeline event" };
    return m;
  }, [result]);

  if (!result.correlations.length) {
    return (
      <Empty icon={<GitBranch size={20} />} title="No correlations">
        No correlation rule matched across the analysed evidence. Correlations need at least two related observations (for example the same address in a log and a capture).
      </Empty>
    );
  }
  return (
    <div className="stack">
      <Card title="Relationship map" hint="Which evidence each correlation draws on. A link is a correlation, never proof of causation.">
        <Graph result={result} evidence={evidence} />
      </Card>
      {result.correlations.map((c) => (
        <section key={c.correlation_id} id={c.correlation_id} className="card" style={{ borderInlineStart: `3px solid var(--sev-${c.severity})` }}>
          <div className="card-head">
            <div style={{ minWidth: 0 }}>
              <h2>{c.title}</h2>
              <div className="hint"><code>{c.rule}</code>{c.window_utc && ` · window ${utc(c.window_utc[0])} → ${utc(c.window_utc[1])}`}</div>
            </div>
            <div className="row nowrap" style={{ gap: 12 }}>
              {c.link && (
                <span className={`badge badge-${c.link === "verified" ? "ok" : "warn"}`}
                      title={c.link === "verified" ? "Exact identity (same hash): a fact about the records" : "Matched under the rule's conditions: circumstantial, not proof"}>
                  {c.link}
                </span>
              )}
              <Sev s={c.severity} />
              <Confidence v={c.confidence} />
            </div>
          </div>
          <div className="card-body stack">
            <div className="grid grid-2">
              <div className="fact stack-sm">
                <div className="section-title row" style={{ marginBottom: 0 }}><CheckSquare size={13} /> Why these are linked (recorded facts)</div>
                <p className="small">{c.explanation}</p>
              </div>
              <div className="hypo stack-sm">
                <div className="section-title row" style={{ marginBottom: 0 }}><ShieldQuestion size={13} /> Not established</div>
                <p className="small">{c.not_established}</p>
              </div>
            </div>
            <div className="grid grid-2">
              <div className="stack-sm">
                <div className="section-title">Evidence involved</div>
                {c.evidence_ids.map((e) => (
                  <Link key={e} href={`/cases/${caseId}/evidence/${e}`} className="small">{evidenceName(evidence, e)}</Link>
                ))}
              </div>
              <div className="stack-sm">
                <div className="section-title">Supporting items ({c.members.length})</div>
                <ul style={{ margin: 0, paddingInlineStart: 18 }} className="small">
                  {c.members.map((m) => (
                    <li key={m}>
                      {items[m] ? (
                        <>
                          <span className="badge badge-outline" style={{ height: 18, fontSize: 10.5 }}>{items[m]!.kind}</span> {items[m]!.title}
                        </>
                      ) : (
                        <code>{m}</code>
                      )}
                    </li>
                  ))}
                </ul>
              </div>
            </div>
          </div>
        </section>
      ))}
    </div>
  );
}
