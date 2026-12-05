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

type Warning = { node: string; warning: string };
// Recorded by the malware specialist when an executable tool did not run or failed: shown here so "not run" is never mistaken for "nothing found".
const TOOL_GAP = /^(capa analysis|FLOSS string extraction|YARA scan) (not performed|failed)/;

export function hasBehavior(obs: ResultItem[], warnings: Warning[] = []): boolean {
  return obs.some((o) => ["capa_summary", "floss_summary", "binary_embedded_network_indicators", "sigma_summary"].includes(s(o.data?.rule)))
    || warnings.some((w) => TOOL_GAP.test(w.warning));
}

type Iso = { filesystem?: { confined?: boolean; mechanism?: string; reason?: string }; tcp_denied_by_landlock?: boolean; network_namespace?: boolean;
  inet_sockets_denied_by_seccomp?: boolean;
  input_copy_unchanged?: boolean; signals_and_abstract_sockets_scoped?: boolean; timeout_s?: number };

/* How the external tool actually ran, straight from the recorded isolation profile: a mechanism that was not in force is shown as absent,
   never as present. */
function ToolRun({ tool, version, mode, iso }: { tool: string; version: string; mode: string; iso: Iso | undefined }) {
  const i = iso ?? {};
  const fs = i.filesystem;
  const items: [string, boolean | undefined, string?][] = [
    ["filesystem confined", fs?.confined, fs?.confined ? fs.mechanism : fs?.reason],
    ["TCP denied", i.tcp_denied_by_landlock],
    ["UDP/IP sockets denied", i.inet_sockets_denied_by_seccomp],
    ["network namespace", i.network_namespace],
    ["signals scoped", i.signals_and_abstract_sockets_scoped],
    ["input copy unchanged", i.input_copy_unchanged],
  ];
  return (
    <div className="small" style={{ padding: "8px 16px" }}>
      <div><span className="faint">Tool: </span><span className="mono">{tool} {version || "unknown version"}</span><span className="faint"> · mode: </span>{mode || "not recorded"}</div>
      {iso ? (
        <div className="pill-list" style={{ marginTop: 4 }}>
          {items.map(([label, on, why]) => (
            <span key={label} className={`badge ${on ? "badge-ok" : ""}`} title={why || (on === undefined ? "not recorded" : "")}>
              {on ? "✓" : "✗"} {label}{on === undefined ? " (not recorded)" : ""}
            </span>
          ))}
        </div>
      ) : (
        <div className="faint">No isolation profile recorded.</div>
      )}
    </div>
  );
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
        <details className="small" style={{ padding: "8px 16px" }}>
          <summary className="faint">
            {String(summary.data.rules_refused)} rule(s) were NOT evaluated: they use Sigma features the ARGUS evaluator does not support. A refused rule is never counted as a non-match.
          </summary>
          <ul className="mono" style={{ margin: "6px 0 0", paddingInlineStart: 18 }}>
            {arr<{ file: string; reason: string }>(summary.data.refused_sample).map((x) => (
              <li key={x.file}>{x.file} <span className="faint">— {x.reason}</span></li>
            ))}
          </ul>
          {arr(summary.data.refused_sample).length < Number(summary.data.rules_refused) && (
            <div className="faint">Only the first {arr(summary.data.refused_sample).length} are recorded with their reason.</div>
          )}
        </details>
      )}
      {Number(summary.data.rules_not_applicable) > 0 && (
        <p className="small faint" style={{ padding: "0 16px 8px" }}>{String(summary.data.rules_not_applicable)} rule(s) are for a non-Windows product and were not applicable.</p>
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

export function BehaviorView({ observations, findings, evidence, caseId, warnings = [] }: { observations: ResultItem[]; findings: ResultItem[]; evidence?: Evidence[]; caseId: string; warnings?: Warning[] }) {
  const gaps = warnings.filter((w) => TOOL_GAP.test(w.warning));
  const sigma = observations.filter((o) => s(o.data?.rule) === "sigma_summary");
  const capa = observations.filter((o) => s(o.data?.rule) === "capa_summary");
  const floss = observations.filter((o) => s(o.data?.rule) === "floss_summary");
  const recovered = observations.filter((o) => s(o.data?.rule) === "floss_recovered_strings");
  const net = observations.filter((o) => s(o.data?.rule) === "binary_embedded_network_indicators");
  if (!capa.length && !floss.length && !net.length && !sigma.length && !gaps.length)
    return <Empty title="No detections or executable behaviour recorded">Sigma runs on Windows event logs; capa and FLOSS on executables where they are installed.</Empty>;
  return (
    <div className="stack">
      {gaps.length > 0 && (
        <Notice tone="warn" title="Executable analysis that did not run">
          <ul style={{ margin: 0, paddingInlineStart: 18 }}>
            {gaps.map((w, i) => <li key={i}><code className="faint">{w.node}</code> {w.warning}</li>)}
          </ul>
          No result from these tools is shown below; their absence is not evidence that the file is benign.
        </Notice>
      )}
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
            <ToolRun tool="capa" version={s(o.data.capa_version)} mode={s((o.data.provenance as { mode?: string } | undefined)?.mode)} iso={o.data.isolation as Iso | undefined} />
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
                  <td>{o.title}{s(o.data.mode) === "static" && <div className="small faint">Static mode: stack, tight and decoded strings were not attempted (emulation is off by policy).</div>}
                    <ToolRun tool="FLOSS" version={s(o.data.floss_version)} mode={s(o.data.mode)} iso={o.data.isolation as Iso | undefined} /></td>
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
