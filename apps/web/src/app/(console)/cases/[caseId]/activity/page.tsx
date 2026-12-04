"use client";

import { useState } from "react";
import { ScrollText } from "lucide-react";
import { useCase } from "@/components/case-context";
import { Async, Card, Empty, Hash, Time } from "@/components/ui";
import { useApi } from "@/lib/api";
import { actor } from "@/lib/format";
import { useMe } from "@/lib/session";
import type { AuditEvent } from "@/lib/types";

const PAGE = 100;

function summarize(e: AuditEvent): string {
  const d = e.details || {};
  const parts: string[] = [];
  for (const k of ["status", "decision", "evidence_type", "result", "capability", "node", "tool", "format", "note", "name"]) {
    const v = d[k];
    if (typeof v === "string" && v) parts.push(`${k}: ${v}`);
  }
  return parts.join(" · ");
}

export default function CaseActivity() {
  const { caseId } = useCase();
  const me = useMe();
  const [before, setBefore] = useState<number | undefined>(undefined);
  const [hideEngine, setHideEngine] = useState(true);
  // the engine-step filter runs in the API query, so each page holds PAGE entries of what is shown (never an empty page with older entries)
  const q = useApi<AuditEvent[]>(`/cases/${caseId}/activity`, { limit: PAGE, before_seq: before, engine_steps: hideEngine ? "hide" : "show" });
  return (
    <Card
      title={<span className="row"><ScrollText size={15} /> Case activity</span>}
      hint="Entries of the global hash-chained audit log that concern this case"
      flush
      actions={
        <label className="checkbox small">
          <input type="checkbox" checked={hideEngine} onChange={(e) => { setHideEngine(e.target.checked); setBefore(undefined); }} /> Hide per-task engine events
        </label>
      }
    >
      <Async q={q}>
        {(ev) => {
          const rows = ev;
          return ev.length === 0 ? (
            <Empty title="No activity" />
          ) : (
            <>
              <div className="table-wrap">
                <table className="table">
                  <thead>
                    <tr>
                      <th>#</th>
                      <th>When</th>
                      <th>Action</th>
                      <th>Actor</th>
                      <th>Details</th>
                      <th>Entry hash</th>
                    </tr>
                  </thead>
                  <tbody>
                    {rows.map((e) => (
                      <tr key={e.seq}>
                        <td className="mono faint small">{e.seq}</td>
                        <td className="small muted"><Time iso={e.at} /></td>
                        <td><code>{e.action}</code><div className="small faint">{e.object_type}</div></td>
                        <td className="small">{actor(e.actor, me)}</td>
                        <td className="small muted" style={{ maxWidth: 360 }}>{summarize(e)}</td>
                        <td><Hash value={e.entry_hash} label="entry hash" /></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <div className="row" style={{ padding: 12, justifyContent: "space-between" }}>
                <span className="small faint">{rows.length} shown{hideEngine && rows.length !== ev.length ? ` (${ev.length - rows.length} engine task events hidden)` : ""}</span>
                <span className="row">
                  {before !== undefined && <button className="btn btn-sm" onClick={() => setBefore(undefined)}>Newest</button>}
                  {ev.length === PAGE && <button className="btn btn-sm" onClick={() => setBefore(ev[ev.length - 1]!.seq)}>Older →</button>}
                </span>
              </div>
            </>
          );
        }}
      </Async>
    </Card>
  );
}
