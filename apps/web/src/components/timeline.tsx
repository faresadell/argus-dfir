"use client";

import Link from "next/link";
import { useMemo, useState } from "react";
import { AlertTriangle, Clock } from "lucide-react";
import { Card, Empty, Notice } from "@/components/ui";
import { evidenceName } from "@/components/findings";
import { utc } from "@/lib/format";
import type { EngineResult, Evidence, TimelineEvent } from "@/lib/types";

const LANE_COLORS = ["var(--chart-1)", "var(--chart-2)", "var(--chart-3)", "var(--chart-4)", "var(--chart-5)", "var(--chart-6)"];

function evOf(e: TimelineEvent): string {
  return e.basis?.[0]?.evidence_id || "unknown";
}

function toInputValue(ms: number): string {
  return new Date(ms).toISOString().slice(0, 19);
}

function Chart({ events, lanes, color, onPick, picked }: { events: TimelineEvent[]; lanes: string[]; color: (ev: string) => string; onPick: (id: string) => void; picked: string | null }) {
  const W = 1000;
  const laneH = 34;
  const padL = 8;
  const top = 8;
  const H = top + lanes.length * laneH + 26;
  const ts = events.map((e) => new Date(e.normalized_utc!).getTime());
  const min = Math.min(...ts);
  const max = Math.max(...ts);
  const span = Math.max(1, max - min);
  const x = (t: number) => padL + ((t - min) / span) * (W - 2 * padL);
  const ticks = 5;
  return (
    <svg className="tl-chart" viewBox={`0 0 ${W} ${H}`} role="img" aria-label={`Timeline of ${events.length} events from ${utc(new Date(min).toISOString())} to ${utc(new Date(max).toISOString())}`}>
      {lanes.map((l, i) => (
        <g key={l}>
          <rect x={0} y={top + i * laneH} width={W} height={laneH - 4} rx={6} fill="var(--surface-2)" />
        </g>
      ))}
      {Array.from({ length: ticks + 1 }, (_, i) => {
        const t = min + (span * i) / ticks;
        const xx = x(t);
        return (
          <g key={i}>
            <line x1={xx} x2={xx} y1={top} y2={top + lanes.length * laneH - 4} stroke="var(--border)" strokeDasharray="3 4" />
            <text x={Math.min(Math.max(xx, 40), W - 40)} y={H - 8} textAnchor="middle">
              {new Date(t).toISOString().slice(span > 2 * 86400000 ? 0 : 11, span > 2 * 86400000 ? 16 : 19).replace("T", " ")}
            </text>
          </g>
        );
      })}
      {events.map((e) => {
        const lane = lanes.indexOf(evOf(e));
        const cx = x(new Date(e.normalized_utc!).getTime());
        const cy = top + lane * laneH + (laneH - 4) / 2;
        const sel = picked === e.event_id;
        return (
          <g key={e.event_id} onClick={() => onPick(e.event_id)} style={{ cursor: "pointer" }}>
            <title>{`${utc(e.normalized_utc, { ms: true })} — ${e.kind}: ${e.description}`}</title>
            {e.uncertain ? (
              <rect x={cx - 5} y={cy - 5} width={10} height={10} transform={`rotate(45 ${cx} ${cy})`} fill="none" stroke={color(evOf(e))} strokeWidth={2} />
            ) : (
              <circle cx={cx} cy={cy} r={sel ? 7 : 5} fill={color(evOf(e))} stroke={sel ? "var(--text)" : "var(--surface)"} strokeWidth={sel ? 2 : 1.5} />
            )}
          </g>
        );
      })}
    </svg>
  );
}

export function TimelineView({ result, evidence, caseId, findingsHref }: { result: EngineResult; evidence?: Evidence[]; caseId: string; findingsHref?: string }) {
  const placed = useMemo(() => result.timeline.filter((e) => e.normalized_utc).sort((a, b) => a.normalized_utc!.localeCompare(b.normalized_utc!)), [result]);
  const lanes = useMemo(() => Array.from(new Set(placed.map(evOf))), [placed]);
  const kinds = useMemo(() => Array.from(new Set(placed.map((e) => e.kind))).sort(), [placed]);
  const [src, setSrc] = useState<string>("all");
  const [kind, setKind] = useState<string>("all");
  const [text, setText] = useState("");
  const [onlyUncertain, setOnlyUncertain] = useState(false);
  const bounds = placed.length ? [new Date(placed[0]!.normalized_utc!).getTime(), new Date(placed[placed.length - 1]!.normalized_utc!).getTime()] : [0, 0];
  const [from, setFrom] = useState<string>("");
  const [to, setTo] = useState<string>("");
  const [picked, setPicked] = useState<string | null>(null);

  const color = (ev: string) => LANE_COLORS[lanes.indexOf(ev) % LANE_COLORS.length]!;

  // Findings/correlations that cite each timeline event (by id), so the analyst can pivot.
  const citedBy = useMemo(() => {
    const m: Record<string, string[]> = {};
    for (const c of result.correlations) for (const mem of c.members) (m[mem] ||= []).push(c.title);
    for (const f of result.findings) for (const mem of ((f.data?.members as string[] | undefined) || [])) (m[mem] ||= []).push(f.title);
    return m;
  }, [result]);

  const shown = placed.filter((e) => {
    const t = new Date(e.normalized_utc!).getTime();
    if (src !== "all" && evOf(e) !== src) return false;
    if (kind !== "all" && e.kind !== kind) return false;
    if (onlyUncertain && !e.uncertain) return false;
    if (from && t < new Date(from + "Z").getTime()) return false;
    if (to && t > new Date(to + "Z").getTime()) return false;
    if (text && !`${e.description} ${e.kind} ${e.source_timestamp}`.toLowerCase().includes(text.toLowerCase())) return false;
    return true;
  });

  if (!placed.length && !result.timeline_unplaced.length) {
    return <Empty icon={<Clock size={20} />} title="No timeline events">The specialists that ran did not record timestamped events for this evidence.</Empty>;
  }

  return (
    <div className="stack">
      <Notice tone="info">
        Times are normalised to UTC from each source&apos;s own timestamp. Order on this timeline is <b>not</b> causal order; clocks of different sources may be skewed. Events with an uncertain time (◇) record why.
      </Notice>
      {placed.length > 0 && (
        <Card title="Event distribution" hint={`${placed.length} placed events · ${utc(new Date(bounds[0]!).toISOString())} → ${utc(new Date(bounds[1]!).toISOString())}`}>
          <div className="stack-sm">
            <div className="legend">
              {lanes.map((l) => (
                <span key={l}>
                  <i style={{ background: color(l) }} />
                  {evidenceName(evidence, l)}
                </span>
              ))}
            </div>
            <Chart events={shown.length ? shown : placed} lanes={lanes} color={color} onPick={(id) => { setPicked(id); document.getElementById(`ev-${id}`)?.scrollIntoView({ block: "center", behavior: "smooth" }); }} picked={picked} />
          </div>
        </Card>
      )}
      <Card
        title="Events"
        hint={`${shown.length} of ${placed.length} shown`}
        flush
        actions={
          <>
            <select className="select input-sm" style={{ width: 170 }} value={src} onChange={(e) => setSrc(e.target.value)} aria-label="Evidence source">
              <option value="all">All sources</option>
              {lanes.map((l) => (
                <option key={l} value={l}>{evidenceName(evidence, l)}</option>
              ))}
            </select>
            <select className="select input-sm" style={{ width: 170 }} value={kind} onChange={(e) => setKind(e.target.value)} aria-label="Event kind">
              <option value="all">All kinds</option>
              {kinds.map((k) => (
                <option key={k} value={k}>{k}</option>
              ))}
            </select>
          </>
        }
      >
        <div className="row" style={{ padding: "10px 16px", borderBottom: "1px solid var(--border)" }}>
          <input className="input input-sm" style={{ maxWidth: 240 }} placeholder="Filter text" value={text} onChange={(e) => setText(e.target.value)} aria-label="Filter text" />
          <label className="small muted row" style={{ gap: 6 }}>
            From (UTC)
            <input type="datetime-local" step={1} className="input input-sm" style={{ width: 200 }} value={from} min={placed.length ? toInputValue(bounds[0]!) : undefined} onChange={(e) => setFrom(e.target.value)} />
          </label>
          <label className="small muted row" style={{ gap: 6 }}>
            To (UTC)
            <input type="datetime-local" step={1} className="input input-sm" style={{ width: 200 }} value={to} onChange={(e) => setTo(e.target.value)} />
          </label>
          <label className="checkbox small">
            <input type="checkbox" checked={onlyUncertain} onChange={(e) => setOnlyUncertain(e.target.checked)} /> Uncertain only
          </label>
          {(src !== "all" || kind !== "all" || text || from || to || onlyUncertain) && (
            <button className="btn btn-ghost btn-sm" onClick={() => { setSrc("all"); setKind("all"); setText(""); setFrom(""); setTo(""); setOnlyUncertain(false); }}>
              Clear filters
            </button>
          )}
        </div>
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Time (UTC)</th>
                <th>Event</th>
                <th>Source</th>
                <th>Source timestamp</th>
                <th>Basis</th>
              </tr>
            </thead>
            <tbody>
              {shown.map((e) => (
                <tr key={e.event_id} id={`ev-${e.event_id}`} className="tl-row" style={picked === e.event_id ? { outline: "2px solid var(--accent)", outlineOffset: -2 } : undefined}>
                  <td className="mono small">
                    {utc(e.normalized_utc, { ms: e.precision === "microsecond" || e.precision === "millisecond" })}
                    {e.uncertain && (
                      <div className="tl-uncertain small" title={(e.notes || []).join(" ")}>
                        <AlertTriangle size={11} /> uncertain
                      </div>
                    )}
                  </td>
                  <td>
                    <div>{e.description}</div>
                    <div className="small faint"><code>{e.kind}</code></div>
                    {citedBy[e.event_id] && <div className="small" style={{ color: "var(--accent-text)" }}>Cited by: {Array.from(new Set(citedBy[e.event_id])).join("; ")}</div>}
                  </td>
                  <td className="small">
                    <span className="row nowrap" style={{ gap: 6 }}>
                      <i style={{ width: 8, height: 8, borderRadius: 2, background: color(evOf(e)), display: "inline-block" }} />
                      <Link href={`/cases/${caseId}/evidence/${evOf(e)}`}>{evidenceName(evidence, evOf(e))}</Link>
                    </span>
                    {e.basis?.[0]?.locator && <div className="faint">{e.basis[0].locator}</div>}
                  </td>
                  <td className="small">
                    <code className="break">{e.source_timestamp || "—"}</code>
                    {e.source_field && <div className="faint">{e.source_field}</div>}
                  </td>
                  <td className="small muted">
                    {e.timezone_basis || "—"}
                    {e.offset_minutes !== null && e.offset_minutes !== undefined && e.offset_minutes !== 0 && ` (UTC${e.offset_minutes > 0 ? "+" : ""}${e.offset_minutes / 60}h)`}
                    <div className="faint">{e.precision} precision</div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
      {result.timeline_unplaced.length > 0 && (
        <Card title="Unplaced events" hint="Timestamps that could not be normalised to UTC without guessing (e.g. no year or no timezone). They are kept, not dropped." flush>
          <table className="table">
            <tbody>
              {result.timeline_unplaced.map((e) => (
                <tr key={e.event_id}>
                  <td className="small"><code>{e.source_timestamp}</code></td>
                  <td>{e.description}</td>
                  <td className="small muted">{(e.notes || []).join(" ")}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
      )}
      {findingsHref && <Link href={findingsHref} className="small">Review the findings these events support →</Link>}
    </div>
  );
}
