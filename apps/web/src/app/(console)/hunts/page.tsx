"use client";

import Link from "next/link";
import { useState } from "react";
import { BookOpen, Crosshair, Plus } from "lucide-react";
import { Async, Card, Empty, Modal, Notice, PageHeader, Time, errText, useToast } from "@/components/ui";
import { api, useApi } from "@/lib/api";
import type { CaseState, Hunt, IocSet, LibraryHunt } from "@/lib/types";
import { RUN_LABEL, RUN_TONE } from "@/lib/hunts";


const QUERY_EXAMPLE = JSON.stringify({ source: "event", type: "auth.*", all: [{ field: "data.ip", op: "cidr", value: "203.0.113.0/24" }] }, null, 2);

function NewHunt({ library, onDone }: { library: LibraryHunt[]; onDone: (id: string) => void }) {
  const toast = useToast();
  const cases = useApi<CaseState[]>("/cases");
  const [f, setF] = useState({ case_id: "", kind: "library", library_id: library[0]?.id ?? "", title: "", hypothesis: "", query: QUERY_EXAMPLE,
    attack: "", ioc_name: "", ioc_format: "csv", ioc_content: "" });
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string>();
  const set = (k: string, v: string) => setF({ ...f, [k]: v });
  const attack = f.attack.split(/[\s,]+/).filter(Boolean);
  return (
    <form className="stack" onSubmit={async (e) => {
      e.preventDefault();
      setBusy(true);
      setErr(undefined);
      try {
        let body: Record<string, unknown> = { kind: f.kind, title: f.title, hypothesis: f.hypothesis };
        if (f.kind === "library") body.library_id = f.library_id;
        if (f.kind === "query") {
          let q: unknown;
          try { q = JSON.parse(f.query); } catch { throw new Error("The query is not valid JSON."); }
          body = { ...body, query: q, ...(attack.length ? { attack } : {}) };
        }
        if (f.kind === "ioc") {
          const set_ = await api.post<IocSet>(`/cases/${f.case_id}/ioc-sets`, { name: f.ioc_name || "IOC set", format: f.ioc_format, content: f.ioc_content });
          if ((set_.unsupported?.length ?? 0) > 0) toast("ok", `IOC set imported; ${set_.unsupported!.length} entr${set_.unsupported!.length === 1 ? "y" : "ies"} could not be used (listed on the hunt page).`);
          body = { ...body, ioc_set_id: set_.id, ...(attack.length ? { attack } : {}) };
        }
        const h = await api.post<Hunt>(`/cases/${f.case_id}/hunts`, body);
        toast("ok", "Hunt created");
        onDone(h.id);
      } catch (x) {
        setErr(errText(x));
      } finally {
        setBusy(false);
      }
    }}>
      {err && <Notice tone="danger">{err}</Notice>}
      <div className="field">
        <label htmlFor="nh-case">Case</label>
        <select id="nh-case" className="select" required value={f.case_id} onChange={(e) => set("case_id", e.target.value)}>
          <option value="">Select a case…</option>
          {(cases.data ?? []).map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
        </select>
        <small className="help">A hunt runs only over what this case has recorded: graph artefacts and completed investigations.</small>
      </div>
      <div className="field">
        <label htmlFor="nh-kind">Hunt source</label>
        <select id="nh-kind" className="select" value={f.kind} onChange={(e) => set("kind", e.target.value)}>
          <option value="library">Hunt library</option><option value="query">Query</option><option value="ioc">IOC set (CSV, STIX 2.1, MISP)</option>
        </select>
      </div>
      {f.kind === "library" && (
        <div className="field"><label htmlFor="nh-lib">Library hunt</label>
          <select id="nh-lib" className="select" value={f.library_id} onChange={(e) => set("library_id", e.target.value)}>
            {library.map((h) => <option key={h.id} value={h.id}>{h.title} ({h.attack.join(", ")})</option>)}
          </select>
          <small className="help">{library.find((h) => h.id === f.library_id)?.hypothesis}</small>
        </div>
      )}
      {f.kind !== "library" && (
        <div className="field"><label htmlFor="nh-title">Title</label>
          <input id="nh-title" className="input" required maxLength={200} value={f.title} onChange={(e) => set("title", e.target.value)} /></div>
      )}
      <div className="field"><label htmlFor="nh-hyp">Hypothesis</label>
        <textarea id="nh-hyp" className="input" rows={2} maxLength={4000} placeholder={f.kind === "library" ? "Optional: defaults to the library hypothesis" : ""}
          value={f.hypothesis} onChange={(e) => set("hypothesis", e.target.value)} /></div>
      {f.kind === "query" && (
        <div className="field"><label htmlFor="nh-q">Query (JSON)</label>
          <textarea id="nh-q" className="input mono" rows={7} value={f.query} onChange={(e) => set("query", e.target.value)} />
          <small className="help">Operators: eq, ne, contains, startswith, endswith, in, contains_any, endswith_any, exists, cidr, gte, lte. No regular expressions. Unknown fields or operators are refused.</small>
        </div>
      )}
      {f.kind === "ioc" && (<>
        <div className="row" style={{ gap: 12 }}>
          <div className="field" style={{ flex: 2 }}><label htmlFor="nh-in">IOC set name</label>
            <input id="nh-in" className="input" maxLength={200} value={f.ioc_name} onChange={(e) => set("ioc_name", e.target.value)} /></div>
          <div className="field" style={{ flex: 1 }}><label htmlFor="nh-if">Format</label>
            <select id="nh-if" className="select" value={f.ioc_format} onChange={(e) => set("ioc_format", e.target.value)}>
              <option value="csv">CSV (type,value,note)</option><option value="stix">STIX 2.1 bundle</option><option value="misp">MISP event</option></select></div>
        </div>
        <div className="field"><label htmlFor="nh-ic">Indicators</label>
          <textarea id="nh-ic" className="input mono" rows={6} required value={f.ioc_content} placeholder={"ip,203.0.113.7,scanner\nsha256,<64 hex>\nuser,backdoor"}
            onChange={(e) => set("ioc_content", e.target.value)} />
          <small className="help">Types: sha256, sha1, md5, ip, domain, url, filename, user, email. Entries that cannot be used are listed with the reason, never dropped silently.</small>
        </div>
      </>)}
      {f.kind !== "library" && (
        <div className="field"><label htmlFor="nh-att">ATT&amp;CK techniques (optional)</label>
          <input id="nh-att" className="input" placeholder="T1078, T1059.001" value={f.attack} onChange={(e) => set("attack", e.target.value)} /></div>
      )}
      <div className="row" style={{ justifyContent: "flex-end" }}>
        <button className="btn btn-primary" disabled={busy || !f.case_id || (f.kind !== "library" && !f.title.trim())}><Plus size={14} /> Create hunt</button>
      </div>
    </form>
  );
}

export default function HuntsPage() {
  const q = useApi<Hunt[]>("/hunts");
  const lib = useApi<LibraryHunt[]>("/hunt-library");
  const [open, setOpen] = useState(false);
  return (
    <>
      <PageHeader eyebrow="Threat hunting" title="Hunts" sub="Hypothesis-driven hunts over the data your cases have recorded"
        actions={<button className="btn btn-primary" disabled={!lib.data} onClick={() => setOpen(true)}><Plus size={14} /> New hunt</button>} />
      <Notice tone="info">
        Hunts search what ARGUS recorded: graph artefacts and the findings, timeline events and indicators of completed investigations. They do not
        collect data or query endpoints. &ldquo;No matches&rdquo; only means no match in the covered data; a hunt without the data it needs reports &ldquo;no data&rdquo;.
      </Notice>
      <Async q={q}>
        {(list) => list.length === 0 ? (
          <Empty icon={<Crosshair size={20} />} title="No hunts">Start from the hunt library, a query or an IOC set.</Empty>
        ) : (
          <Card flush>
            <div className="table-wrap"><table className="table">
              <thead><tr><th>Hunt</th><th>Source</th><th>ATT&amp;CK</th><th>Last run</th><th>State</th><th>Created</th></tr></thead>
              <tbody>{list.map((h) => (
                <tr key={h.id}>
                  <td><Link href={`/hunts/${h.id}`}>{h.title}</Link></td>
                  <td>{h.kind}</td>
                  <td className="small">{h.attack.join(", ") || <span className="faint">—</span>}</td>
                  <td>{h.last_run
                    ? <span className={`badge badge-${RUN_TONE[h.last_run.status]}`}>{RUN_LABEL[h.last_run.status]}{h.last_run.status === "matches" ? ` (${h.last_run.match_count})` : ""}</span>
                    : <span className="faint">never run</span>}</td>
                  <td>{h.state === "concluded" ? <span className="badge badge-outline">{h.conclusion}</span> : <span className="badge badge-outline">open</span>}
                    {h.incident_id && <> <Link className="small" href={`/incidents/${h.incident_id}`}>incident</Link></>}</td>
                  <td><Time iso={h.created_at} rel /></td>
                </tr>))}</tbody>
            </table></div>
          </Card>
        )}
      </Async>
      <Card title={<><BookOpen size={16} /> Hunt library</>} hint="Shipped with this build; each hunt is validated against positive and negative examples before it loads">
        <Async q={lib}>
          {(l) => (
            <div className="table-wrap"><table className="table">
              <thead><tr><th>Hunt</th><th>ATT&amp;CK</th><th>Needs</th><th>False positives</th></tr></thead>
              <tbody>{l.map((h) => (
                <tr key={h.id}>
                  <td><b>{h.title}</b><div className="small muted">{h.hypothesis}</div></td>
                  <td className="small">{h.attack.join(", ")}</td>
                  <td className="small">{h.requires.map((r) => `${r.source}:${r.type}`).join(", ")}</td>
                  <td className="small muted">{h.false_positives}</td>
                </tr>))}</tbody>
            </table></div>
          )}
        </Async>
      </Card>
      <Modal open={open} onClose={() => setOpen(false)} title="New hunt">
        {lib.data && <NewHunt library={lib.data} onDone={(id) => { setOpen(false); window.location.assign(`/hunts/${id}`); }} />}
      </Modal>
    </>
  );
}
