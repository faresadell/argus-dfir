"use client";

import { Cpu, Network, Quote, ShieldAlert } from "lucide-react";
import { BasisList } from "@/components/findings";
import { Card, Empty, Notice, Sev } from "@/components/ui";
import type { Evidence, ResultItem } from "@/lib/types";

/* Static-behaviour view of executables: capa capabilities (ATT&CK / MBC), FLOSS strings and embedded network indicators.
   Everything shown here is an OBSERVATION recorded by the malware specialist; findings derived from it are on the Findings tab. */

type Capability = { name: string; namespace: string; attack: string[]; mbc: string[]; matches: number; addresses: string[] };

const s = (v: unknown) => (typeof v === "string" ? v : "");
const arr = <T,>(v: unknown) => (Array.isArray(v) ? (v as T[]) : []);

export function hasBehavior(obs: ResultItem[]): boolean {
  return obs.some((o) => ["capa_summary", "floss_summary", "binary_embedded_network_indicators", "sigma_summary"].includes(s(o.data?.rule)));
}

const SEV_ORDER: Record<string, number> = { high: 0, medium: 1, low: 2, info: 3 };

function SigmaCard({ summary, findings, evidence, caseId }: { summary: ResultItem; findings: ResultItem[]; evidence?: Evidence[]; caseId: string }) {
  const hits = findings
    .filter((f) => s(f.data?.rule) === "sigma" && f.basis.some((b) => summary.basis.some((x) => x.evidence_id === b.evidence_id)))
    .sort((a, b) => (SEV_ORDER[a.severity || "info"] ?? 9) - (SEV_ORDER[b.severity || "info"] ?? 9));
  const sources = arr<{ source: string; files: number; tree_sha256: string }>(summary.data.sources);
  return (
    <Card title={<span className="row"><ShieldAlert size={15} /> {summary.title}</span>}
          hint={<span className="small">{sources.map((x) => `${x.source}: ${x.files} file(s), tree ${x.tree_sha256.slice(0, 12)}…`).join(" · ")}</span>} flush>
      {hits.length === 0 ? (
        <p className="muted small" style={{ padding: 16 }}>No rule matched. This covers only the rules listed and the events in this log.</p>
      ) : (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Rule</th>
                <th>Level</th>
                <th>ATT&amp;CK</th>
                <th>Events</th>
                <th>Evidence</th>
              </tr>
            </thead>
            <tbody>
              {hits.map((f) => (
                <tr key={f.item_id}>
                  <td>
                    <div>{s(f.data.sigma_title)}</div>
                    <div className="small faint mono">{s(f.data.source)}</div>
                  </td>
                  <td className="small"><Sev s={f.severity} />{s(f.data.sigma_level) !== f.severity && <span className="faint"> (Sigma: {s(f.data.sigma_level)})</span>}</td>
                  <td className="small"><Ids ids={arr<string>(f.data.attack)} href={attackUrl} /></td>
                  <td className="small mono">{String(f.data.count ?? "")}</td>
                  <td><BasisList item={f} evidence={evidence} caseId={caseId} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {Number(summary.data.rules_refused) > 0 && (
        <p className="small faint" style={{ padding: "8px 16px" }}>
          {String(summary.data.rules_refused)} rule(s) use Sigma features the ARGUS evaluator does not support and were not evaluated.
        </p>
      )}
    </Card>
  );
}

function Ids({ ids, href }: { ids: string[]; href: (id: string) => string }) {
  if (!ids.length) return <span className="faint">—</span>;
  return (
    <span className="pill-list">
      {ids.map((id) => (
        <a key={id} className="badge badge-accent mono" href={href(id)} target="_blank" rel="noreferrer noopener">
          {id}
        </a>
      ))}
    </span>
  );
}

const attackUrl = (id: string) => `https://attack.mitre.org/techniques/${id.replace(".", "/")}/`;
const mbcUrl = () => "https://github.com/MBCProject/mbc-markdown";

export function BehaviorView({ observations, findings, evidence, caseId }: { observations: ResultItem[]; findings: ResultItem[]; evidence?: Evidence[]; caseId: string }) {
  const sigma = observations.filter((o) => s(o.data?.rule) === "sigma_summary");
  const capa = observations.filter((o) => s(o.data?.rule) === "capa_summary");
  const floss = observations.filter((o) => s(o.data?.rule) === "floss_summary");
  const recovered = observations.filter((o) => s(o.data?.rule) === "floss_recovered_strings");
  const net = observations.filter((o) => s(o.data?.rule) === "binary_embedded_network_indicators");
  if (!capa.length && !floss.length && !net.length && !sigma.length)
    return <Empty title="No detections or executable behaviour recorded">Sigma runs on Windows event logs; capa and FLOSS on executables where they are installed.</Empty>;
  return (
    <div className="stack">
      {sigma.map((o) => <SigmaCard key={o.item_id} summary={o} findings={findings} evidence={evidence} caseId={caseId} />)}
      {(capa.length > 0 || floss.length > 0 || net.length > 0) && <Notice tone="info" title="Static analysis: nothing was executed">
        capa reads the disassembly and reports what the code <i>can</i> do; it does not show that the code ran. FLOSS recovers strings; decoded strings come from
        emulation only when the deployment enables it. Legitimate software has many of these capabilities.
      </Notice>}
      {capa.map((o) => {
        const caps = arr<Capability>(o.data.capabilities);
        return (
          <Card key={o.item_id} title={<span className="row"><Cpu size={15} /> {o.title}</span>}
                hint={<span className="small">rule set sha256 <code>{s(o.data.rules_sha256).slice(0, 16)}…</code> · {String(o.data.rules_count ?? "?")} rules</span>} flush>
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th>Capability</th>
                    <th>ATT&amp;CK</th>
                    <th>MBC</th>
                    <th>Matches</th>
                  </tr>
                </thead>
                <tbody>
                  {caps.map((c) => (
                    <tr key={c.name}>
                      <td>
                        <div>{c.name}</div>
                        <div className="small faint mono">{c.namespace}{c.addresses.length > 0 && ` · ${c.addresses.slice(0, 3).join(", ")}`}</div>
                      </td>
                      <td className="small"><Ids ids={c.attack} href={attackUrl} /></td>
                      <td className="small"><Ids ids={c.mbc} href={mbcUrl} /></td>
                      <td className="small mono">{c.matches}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div style={{ padding: "8px 16px" }}><BasisList item={o} evidence={evidence} caseId={caseId} /></div>
          </Card>
        );
      })}
      {(floss.length > 0 || recovered.length > 0) && (
        <Card title={<span className="row"><Quote size={15} /> Strings (FLOSS)</span>} flush>
          <table className="table">
            <tbody>
              {floss.map((o) => (
                <tr key={o.item_id}>
                  <td>{o.title}{s(o.data.mode) === "static" && <div className="small faint">Static mode: stack, tight and decoded strings were not attempted (emulation is off by policy).</div>}</td>
                  <td><BasisList item={o} evidence={evidence} caseId={caseId} /></td>
                </tr>
              ))}
              {recovered.map((o) => (
                <tr key={o.item_id}>
                  <td>
                    <div>{o.title}</div>
                    {["stack_strings", "tight_strings", "decoded_strings"].map((k) =>
                      arr<{ string: string; function?: string }>(o.data[k]).length ? (
                        <div key={k} className="small" style={{ marginTop: 6 }}>
                          <div className="faint">{k.replace("_", " ")}</div>
                          <ul className="mono" style={{ margin: 0, paddingInlineStart: 18 }}>
                            {arr<{ string: string; function?: string }>(o.data[k]).slice(0, 50).map((x, i) => (
                              <li key={i}><bdi>{x.string}</bdi>{x.function && <span className="faint"> @ {x.function}</span>}</li>
                            ))}
                          </ul>
                        </div>
                      ) : null,
                    )}
                  </td>
                  <td><BasisList item={o} evidence={evidence} caseId={caseId} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
      )}
      {net.map((o) => (
        <Card key={o.item_id} title={<span className="row"><Network size={15} /> {o.title}</span>} hint="Literal strings only: nothing was resolved or contacted">
          <div className="stack-sm small">
            {(["ips", "hosts", "urls"] as const).map((k) =>
              arr<string>(o.data[k]).length ? (
                <div key={k}>
                  <span className="faint">{k === "ips" ? "IPv4 addresses" : k === "hosts" ? "Host names" : "URLs"}: </span>
                  <span className="mono">{arr<string>(o.data[k]).join(", ")}</span>
                </div>
              ) : null,
            )}
            <BasisList item={o} evidence={evidence} caseId={caseId} />
          </div>
        </Card>
      ))}
    </div>
  );
}
