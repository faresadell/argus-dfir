"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { useState } from "react";
import { Link2, ShieldCheck } from "lucide-react";
import { useCase } from "@/components/case-context";
import { Async, Card, Empty, Hash, KV, Notice, StatusBadge, Time, errText, useToast } from "@/components/ui";
import { api, useApi } from "@/lib/api";
import { classifications, nodePrefix, prefixToEvidence, scopeEvidence } from "@/lib/engine";
import { actor, bytes, capLabel, evidenceTypeLabel, explainError } from "@/lib/format";
import { useMe } from "@/lib/session";
import type { ChainReport, CustodyEvent, EngineRequest, Evidence, IntegrityResult } from "@/lib/types";

function IntegrityCard({ ev, onChange }: { ev: Evidence; onChange: () => void }) {
  const toast = useToast();
  const [res, setRes] = useState<IntegrityResult | null>(null);
  const [busy, setBusy] = useState(false);
  async function verify() {
    setBusy(true);
    try {
      const r = await api.post<IntegrityResult>(`/evidence/${ev.id}/verify`);
      setRes(r);
      toast(r.result === "match" ? "ok" : "error", r.result === "match" ? "Integrity verified: hash matches the ingest record" : `Integrity check: ${r.result}`);
      onChange();
    } catch (e) {
      toast("error", errText(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <Card
      title="Integrity"
      actions={
        <button className="btn btn-sm" onClick={verify} disabled={busy}>
          {busy ? <span className="spinner" /> : <ShieldCheck size={14} />} Re-verify now
        </button>
      }
    >
      <div className="stack">
        {ev.state === "quarantined" ? (
          <Notice tone="danger" title="Quarantined">
            This item failed an integrity check. It is never given to any tool. Quarantine is sticky and recorded in the custody chain.
          </Notice>
        ) : (
          <Notice tone="ok">Stored read-only. Its SHA-256 is re-computed before every analysis; a mismatch quarantines it.</Notice>
        )}
        {res && (
          <KV
            items={[
              ["Result", <StatusBadge key="r" value={res.result} pulse={false} />],
              ["Expected", <Hash key="e" value={res.expected_sha256} />],
              ["Computed", <Hash key="c" value={res.computed_sha256} />],
              ["Checked", <Time key="t" iso={res.at} />],
              ...(res.detail ? ([["Detail", res.detail]] as [string, string][]) : []),
            ]}
          />
        )}
      </div>
    </Card>
  );
}

function CustodyCard({ id }: { id: string }) {
  const me = useMe();
  const q = useApi<CustodyEvent[]>(`/evidence/${id}/custody`);
  const [chain, setChain] = useState<ChainReport | null>(null);
  const [busy, setBusy] = useState(false);
  const toast = useToast();
  async function verifyChain() {
    setBusy(true);
    try {
      setChain(await api.get<ChainReport>(`/evidence/${id}/custody/verification`));
    } catch (e) {
      toast("error", errText(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <Card
      title={<span className="row"><Link2 size={15} /> Chain of custody</span>}
      hint="Hash-chained: each entry commits to the previous one"
      flush
      actions={
        <button className="btn btn-sm" onClick={verifyChain} disabled={busy}>
          {busy ? <span className="spinner" /> : <ShieldCheck size={14} />} Verify chain
        </button>
      }
    >
      {chain && (
        <div style={{ padding: "12px 16px 0" }}>
          <Notice tone={chain.ok ? "ok" : "danger"} title={chain.ok ? "Custody chain intact" : "Custody chain BROKEN"}>
            {chain.checked} entries checked, {chain.anchored_entries} matched against external anchors.
            {!chain.ok && ` Broken at #${chain.broken_at_seq}: ${chain.reason}`}
            {chain.notes.length > 0 && <div className="small muted">{chain.notes.join(" ")}</div>}
          </Notice>
        </div>
      )}
      <Async q={q}>
        {(ev) => (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>#</th>
                  <th>Action</th>
                  <th>By</th>
                  <th>When</th>
                  <th>Entry hash</th>
                </tr>
              </thead>
              <tbody>
                {ev.map((e) => (
                  <tr key={e.seq}>
                    <td className="mono faint">{e.seq}</td>
                    <td>
                      <code>{e.action}</code>
                      {typeof e.details.context === "string" && <span className="small faint"> · {e.details.context}</span>}
                      {typeof e.details.result === "string" && <span className="small faint"> · {e.details.result}</span>}
                    </td>
                    <td className="small muted">{actor(e.actor, me)}</td>
                    <td className="small muted"><Time iso={e.at} /></td>
                    <td><Hash value={e.entry_hash} label="entry hash" /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Async>
    </Card>
  );
}

function CoverageCard({ id }: { id: string }) {
  const { caseId, requests } = useCase();
  const done = (requests.data || []).filter((r) => r.status === "completed" || r.status === "failed").slice(0, 1);
  const latest = useApi<EngineRequest>(done[0] ? `/engine/requests/${done[0].id}` : null);
  return (
    <Card title="Analysis coverage" hint="What the latest finished investigation did with this item">
      {!done[0] ? (
        <Empty title="Not analysed yet">
          Start an investigation from the <Link href={`/cases/${caseId}/investigations`}>Investigations</Link> tab.
        </Empty>
      ) : (
        <Async q={latest}>
          {(r) => {
            if (!scopeEvidence(r).includes(id)) return <p className="muted">The latest investigation did not include this item.</p>;
            const map = prefixToEvidence(r.result);
            const prefix = Object.entries(map).find(([, ev]) => ev === id)?.[0];
            const tasks = r.tasks.filter((t) => nodePrefix(t.node) === prefix);
            const type = classifications(r.result)[id];
            return (
              <div className="stack">
                <KV items={[["Content type", evidenceTypeLabel(type)], ["Investigation", <Link key="i" href={`/cases/${caseId}/investigations/${r.id}`}>{r.id.slice(0, 8)} · {r.status}</Link>]]} />
                <div className="stack-sm">
                  {tasks.map((t) => (
                    <div key={t.id} className="row-between" style={{ borderBottom: "1px solid var(--border)", paddingBottom: 6 }}>
                      <span className="small">{capLabel(t.capability)}</span>
                      <span title={explainError(t.error_code, t.error_message)}>
                        <StatusBadge value={t.state} label={t.state === "cancelled" ? (t.error_code === "condition_not_met" ? "not applicable" : "skipped") : t.state} pulse={false} />
                      </span>
                    </div>
                  ))}
                  {!tasks.length && <p className="small muted">No specialist tasks were recorded for this item.</p>}
                </div>
              </div>
            );
          }}
        </Async>
      )}
    </Card>
  );
}

export default function EvidenceDetail() {
  const { evidenceId } = useParams<{ evidenceId: string }>();
  const { caseId, evidence } = useCase();
  const me = useMe();
  const q = useApi<Evidence>(`/evidence/${evidenceId}`);
  return (
    <Async q={q}>
      {(ev) => (
        <div className="stack">
          <div className="row-between">
            <div>
              <Link href={`/cases/${caseId}/evidence`} className="small">← All evidence</Link>
              <h2 style={{ fontSize: 18, marginTop: 4 }} className="break">{ev.original_filename}</h2>
            </div>
            <StatusBadge value={ev.state} pulse={false} />
          </div>
          <div className="grid grid-main">
            <div className="stack">
              <Card title="Identity and hashes">
                <KV
                  items={[
                    ["Evidence ID", <code key="id">{ev.id}</code>],
                    ["Size", `${bytes(ev.size_bytes)} (${ev.size_bytes.toLocaleString()} bytes)`],
                    ["SHA-256", <Hash key="s" value={ev.sha256} full label="SHA-256" />],
                    ["SHA-1", <Hash key="s1" value={ev.sha1} full label="SHA-1" />],
                    ["MD5", <Hash key="m" value={ev.md5} full label="MD5" />],
                    ["Source", ev.source_description || <span key="n" className="faint">Not recorded</span>],
                    ["Ingested", <span key="i"><Time iso={ev.uploaded_at} /> · {actor(ev.uploaded_by, me)}</span>],
                    [
                      "Acquisition",
                      Object.keys(ev.acquisition || {}).length ? <pre key="a" className="code-block">{JSON.stringify(ev.acquisition, null, 2)}</pre> : <span key="na" className="faint">No acquisition metadata recorded</span>,
                    ],
                  ]}
                />
              </Card>
              <CustodyCard id={ev.id} />
            </div>
            <div className="stack">
              <IntegrityCard ev={ev} onChange={() => { q.reload(); evidence.reload(); }} />
              <CoverageCard id={ev.id} />
            </div>
          </div>
        </div>
      )}
    </Async>
  );
}
