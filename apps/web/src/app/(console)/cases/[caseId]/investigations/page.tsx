"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState, type FormEvent } from "react";
import { ArrowRight, FileSearch, Play } from "lucide-react";
import { useCase } from "@/components/case-context";
import { Async, Card, Empty, Notice, StatusBadge, Time, errText, useToast } from "@/components/ui";
import { api } from "@/lib/api";
import { actor, bytes, duration } from "@/lib/format";
import { useMe } from "@/lib/session";
import type { EngineInvestigation } from "@/lib/types";

const MAX_ITEMS = 3; // enforced by the API (EngineInvestigationIn.evidence_ids: 1..3)

function Launch() {
  const { caseId, evidence, requests } = useCase();
  const router = useRouter();
  const toast = useToast();
  const [selected, setSelected] = useState<string[]>([]);
  const [preserve, setPreserve] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const items = evidence.data || [];
  const usable = items.filter((e) => e.state === "available");

  function toggle(id: string) {
    setSelected((s) => (s.includes(id) ? s.filter((x) => x !== id) : s.length >= MAX_ITEMS ? s : [...s, id]));
  }

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (!selected.length) return;
    setBusy(true);
    setError(null);
    try {
      const inv = await api.post<EngineInvestigation>(`/cases/${caseId}/engine/investigations`, { evidence_ids: selected, preserve_recovered_files: preserve });
      try {
        sessionStorage.setItem(`argus-plan-${inv.id}`, JSON.stringify(inv.plan));
      } catch {
        /* storage unavailable: the plan is still visible through the tasks */
      }
      toast("ok", `Investigation queued: ${inv.tasks.length} tasks planned`);
      requests.reload();
      router.push(`/cases/${caseId}/investigations/${inv.id}`);
    } catch (err) {
      setError(errText(err));
    } finally {
      setBusy(false);
    }
  }

  if (!items.length) {
    return (
      <Card title="Start an investigation">
        <Empty icon={<FileSearch size={20} />} title="Add evidence first" action={<Link className="btn btn-primary btn-sm" href={`/cases/${caseId}/evidence`}>Go to evidence</Link>}>
          An investigation analyses up to {MAX_ITEMS} evidence items of this case together and correlates them.
        </Empty>
      </Card>
    );
  }

  return (
    <Card title="Start an investigation" hint={`Select 1–${MAX_ITEMS} items. Each is verified, classified by content and routed to the matching specialists; items are then correlated.`}>
      <form onSubmit={submit} className="stack">
        <div className="stack-sm">
          {items.map((e) => {
            const disabled = e.state !== "available" || (!selected.includes(e.id) && selected.length >= MAX_ITEMS);
            return (
              <label key={e.id} className="checkbox" style={{ justifyContent: "space-between", padding: "8px 10px", border: "1px solid var(--border)", borderRadius: 8, opacity: disabled && !selected.includes(e.id) ? 0.55 : 1 }}>
                <span className="row" style={{ flexWrap: "nowrap", minWidth: 0 }}>
                  <input type="checkbox" checked={selected.includes(e.id)} disabled={disabled} onChange={() => toggle(e.id)} />
                  <span className="truncate" style={{ fontWeight: 550 }}>{e.original_filename}</span>
                </span>
                <span className="small faint nowrap">{e.state === "quarantined" ? "quarantined — excluded" : bytes(e.size_bytes)}</span>
              </label>
            );
          })}
        </div>
        <label className="checkbox">
          <input type="checkbox" checked={preserve} onChange={(e) => setPreserve(e.target.checked)} />
          Preserve recovered deleted-file content as new derived evidence items (custody and provenance recorded)
        </label>
        {usable.length === 0 && <Notice tone="warn">Every item of this case is quarantined; nothing can be analysed.</Notice>}
        {error && <Notice tone="danger">{error}</Notice>}
        <div className="row">
          <button className="btn btn-primary" disabled={busy || !selected.length}>
            {busy ? <span className="spinner" /> : <Play size={15} />} Run investigation
          </button>
          <span className="small faint">{selected.length}/{MAX_ITEMS} selected. Suspicious files are parsed, never executed.</span>
        </div>
      </form>
    </Card>
  );
}

export default function InvestigationsPage() {
  const { caseId, requests } = useCase();
  const me = useMe();
  return (
    <div className="grid grid-main">
      <Card title="Investigations" hint="Newest first. Each investigation is an immutable, hash-chained record." flush>
        <Async q={requests}>
          {(rs) =>
            rs.length === 0 ? (
              <Empty icon={<FileSearch size={20} />} title="No investigations yet">Use the form to analyse evidence of this case.</Empty>
            ) : (
              <div className="table-wrap">
                <table className="table">
                  <thead>
                    <tr>
                      <th>Investigation</th>
                      <th>Status</th>
                      <th>Requested</th>
                      <th>Duration</th>
                      <th />
                    </tr>
                  </thead>
                  <tbody>
                    {rs.map((r) => (
                      <tr key={r.id}>
                        <td>
                          <Link href={`/cases/${caseId}/investigations/${r.id}`} className="mono">{r.id.slice(0, 8)}</Link>
                          <div className="small faint">{actor(r.requested_by, me)}</div>
                        </td>
                        <td>
                          <StatusBadge value={r.status} />
                          {r.cancel_requested && r.status !== "cancelled" && <span className="badge badge-warn" style={{ marginInlineStart: 6 }}>cancel requested</span>}
                        </td>
                        <td className="small muted"><Time iso={r.requested_at} /></td>
                        <td className="small muted">{r.finished_at ? duration(r.requested_at, r.finished_at) : "—"}</td>
                        <td style={{ textAlign: "end" }}>
                          <Link className="btn btn-ghost btn-sm" href={`/cases/${caseId}/investigations/${r.id}`}>
                            Open <ArrowRight size={13} />
                          </Link>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )
          }
        </Async>
      </Card>
      <Launch />
    </div>
  );
}
