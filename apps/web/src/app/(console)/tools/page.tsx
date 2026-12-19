"use client";

import Link from "next/link";
import { useMemo, useState } from "react";
import { Bot, Boxes, ShieldCheck, Wrench } from "lucide-react";
import { Async, Card, Empty, Notice, PageHeader, StatusBadge } from "@/components/ui";
import { useApi } from "@/lib/api";
import { capLabel } from "@/lib/format";
import { isExaminer, useMe } from "@/lib/session";
import type { AnalyzerTool, CapabilitiesOut, EngineAgent, EngineTool } from "@/lib/types";

type Tab = "specialists" | "tools" | "analyzers" | "registry";

function Specialists() {
  const q = useApi<EngineAgent[]>("/engine/agents");
  return (
    <Async q={q}>
      {(agents) => (
        <div className="grid grid-2">
          {agents.map((a) => (
            <Card key={a.id} title={<span className="row"><Bot size={15} /> {a.name}</span>} hint={<code>{a.id} v{a.version}</code>} actions={<StatusBadge value={a.status === "active" ? "available" : a.status} label={a.status} pulse={false} />}>
              <div className="stack-sm">
                <p className="small muted">{a.description}</p>
                <Link href={`/tools/${encodeURIComponent(a.id)}`}>Agent reference</Link>
                <div className="pill-list">
                  {a.capabilities.map((c, i) => {
                    const name = String(c.name ?? c.capability ?? c.id ?? i);
                    return (
                      <span key={name} className="badge badge-accent" title={name}>
                        {capLabel(name)}
                      </span>
                    );
                  })}
                </div>
                <div className="small faint">
                  {a.ai_assisted ? "AI-assisted (never decides findings)" : "Deterministic"} · max {a.max_concurrency} concurrent · permissions: {a.permissions.join(", ") || "none"}
                </div>
              </div>
            </Card>
          ))}
        </div>
      )}
    </Async>
  );
}

function EngineTools() {
  const agents = useApi<EngineAgent[]>("/engine/agents");
  const q = useApi<EngineTool[]>("/engine/tools");
  const [only, setOnly] = useState("all");
  const [query, setQuery] = useState("");
  return (
    <Async q={q}>
      {(tools) => {
        const states = [...new Set(tools.map(t => t.availability))].sort();
        const needle = query.trim().toLowerCase();
        const rows = tools.filter(t => (only === "all" || only === t.availability) &&
          [t.id, t.name, t.description, ...t.capabilities,
            ...(agents.data ?? []).filter(a => a.permissions.includes("tool.invoke:" + t.id)).flatMap(a => [a.name,a.id])
          ].some(field => field.toLowerCase().includes(needle)));
        return (
          <Card
            title="Engine tools"
            hint="Every tool call is authorised per task (deny by default) and recorded in the task's hash-chained events"
            flush
            actions={
              <div className="row">
                <input type="search" aria-label="Search engine tools" className="input" placeholder="Tool, capability or agent"
                  value={query} onChange={e=>setQuery(e.target.value)} />
                <select aria-label="Tool availability" className="input" value={only} onChange={e=>setOnly(e.target.value)}>
                  <option value="all">All states ({tools.length})</option>
                  {states.map(k=><option key={k} value={k}>{k.replaceAll("_"," ")} ({tools.filter(t=>t.availability===k).length})</option>)}
                </select>
              </div>
            }
          >
            <svg aria-hidden="true" width="0" height="0" style={{position:"absolute"}}>
              <defs><linearGradient id="tool-ready" x2="1" y2="1">
                <stop stopColor="var(--ok)" /><stop offset="1" stopColor="#559cf9" />
              </linearGradient></defs>
            </svg>
            {rows.length===0 && <p role="status">No tools match these filters.</p>}
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th>Tool</th>
                    <th>Availability</th>
                    <th>Capabilities</th>
                    <th>Limits &amp; licence</th>
                    <th>Validation</th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((t) => (
                    <tr key={t.id}>
                      <td style={{ maxWidth: 300 }}>
                        <div className="row"><Wrench size={24} color={t.availability === "available" ? "url(#tool-ready)" : "var(--muted)"} /> <strong>{t.name}</strong></div>
                        {agents.data?.filter(a => a.permissions.includes("tool.invoke:" + t.id)).map(a => (
                          <div key={a.id} className="small">Authorized · <Link href={`/tools/${encodeURIComponent(a.id)}`}>{a.name}</Link></div>
                        ))}
                        <div className="small faint"><code>{t.id}</code> · adapter v{t.version}{t.intrusive && <span className="badge badge-warn" style={{ marginInlineStart: 6 }}>intrusive</span>}</div>
                        <div className="small muted">{t.description}</div>
                      </td>
                      <td>
                        <StatusBadge value={t.availability} pulse={false} />
                        {t.availability_detail && <div className="small faint" style={{ maxWidth: 260 }}>{t.availability_detail}</div>}
                      </td>
                      <td className="small">{t.capabilities.map(capLabel).join(", ")}</td>
                      <td className="small muted" style={{ maxWidth: 240 }}>
                        <div className="nowrap">{t.timeout_s}s timeout</div>
                        {typeof t.restrictions?.execution === "string" && <div>Execution: {t.restrictions.execution}</div>}
                        {(() => {
                          const tp = t.restrictions?.third_party as { program?: string; license?: string } | undefined;
                          return tp?.program ? <div>Third-party: {tp.program} · {tp.license}</div> : null;
                        })()}
                      </td>
                      <td className="small"><StatusBadge value={t.validation_status} pulse={false} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Card>
        );
      }}
    </Async>
  );
}

function Analyzers() {
  const q = useApi<AnalyzerTool[]>("/tools");
  return (
    <Async q={q}>
      {(tools) => (
        <Card title="Sandboxed analyzer tools" hint="State as REPORTED BY WORKERS; the API never probes tools itself" flush>
          <table className="table">
            <thead>
              <tr>
                <th>Tool</th>
                <th>State</th>
                <th>Reported version</th>
                <th>Inputs</th>
                <th>Sandbox</th>
                <th>Licence</th>
              </tr>
            </thead>
            <tbody>
              {tools.map((t) => (
                <tr key={t.tool}>
                  <td><b>{t.tool}</b>{t.profile && <div className="small faint">{t.profile}</div>}</td>
                  <td>
                    <StatusBadge value={t.state || (t.available ? "available" : "unavailable")} pulse={false} />
                    {t.reason && <div className="small faint">{t.reason}</div>}
                    <div className="small faint">{t.workers_reporting ?? 0} worker(s) reporting</div>
                  </td>
                  <td className="small mono">{t.version || "Not reported"}</td>
                  <td className="small">{(t.kinds || []).join(", ")}</td>
                  <td className="small">{t.sandboxed ? <span className="row"><ShieldCheck size={13} color="var(--ok)" /> {t.backend}</span> : t.backend || "—"}</td>
                  <td className="small muted" style={{ maxWidth: 260 }}>{t.license_note}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
      )}
    </Async>
  );
}

function Registry() {
  const q = useApi<CapabilitiesOut>("/capabilities");
  return (
    <Async q={q}>
      {(c) => (
        <div className="stack">
          <Notice tone={c.registry.state === "available" ? "info" : "warn"} title={`Capability registry: ${c.registry.state}`}>
            Statuses are derived from recorded test evidence and capped by a declared ceiling. They are not a certification.
            {c.registry.problems.length > 0 && <div className="small">{c.registry.problems.join("; ")}</div>}
          </Notice>
          {c.capabilities.length === 0 ? (
            <Empty title="No capability claims">The registry is unavailable, so Ravnir makes no capability claim.</Empty>
          ) : (
            <Card flush>
              <table className="table">
                <thead>
                  <tr>
                    <th>Capability</th>
                    <th>Status</th>
                    <th>Ceiling</th>
                    <th>Observed tool versions</th>
                    <th>Limitations</th>
                  </tr>
                </thead>
                <tbody>
                  {c.capabilities.map((x) => (
                    <tr key={x.capability}>
                      <td><code>{x.capability}</code><div className="small faint">{x.adapter} {x.adapter_version}</div></td>
                      <td><StatusBadge value={x.status} pulse={false} /></td>
                      <td className="small">{x.declared_ceiling}</td>
                      <td className="small mono">{x.observed_tool_versions.join(", ") || "—"}</td>
                      <td className="small muted" style={{ maxWidth: 380 }}>{x.limitations.slice(0, 2).join(" ")}{x.limitations.length > 2 && ` (+${x.limitations.length - 2} more)`}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </Card>
          )}
        </div>
      )}
    </Async>
  );
}

export default function ToolsPage() {
  const me = useMe();
  const examiner = isExaminer(me);
  const [tab, setTab] = useState<Tab>(examiner ? "specialists" : "analyzers");
  const tabs = useMemo(
    () =>
      [
        { k: "specialists" as const, label: "Specialists", icon: <Bot size={14} />, show: examiner },
        { k: "tools" as const, label: "Engine tools", icon: <Wrench size={14} />, show: examiner },
        { k: "analyzers" as const, label: "Sandboxed analyzers", icon: <Boxes size={14} />, show: true },
        { k: "registry" as const, label: "Capability registry", icon: <ShieldCheck size={14} />, show: true },
      ].filter((t) => t.show),
    [examiner],
  );
  return (
    <>
      <PageHeader
        eyebrow="Platform"
        title="Tools & capabilities"
        sub="What this Ravnir server can actually analyse right now. Unavailable tools are never simulated: investigations record them as unavailable capabilities."
      />
      <div className="tabs" role="tablist">
        {tabs.map((t) => (
          <button key={t.k} role="tab" className="tab" aria-selected={tab === t.k} onClick={() => setTab(t.k)}>
            {t.icon} {t.label}
          </button>
        ))}
      </div>
      {tab === "specialists" && <Specialists />}
      {tab === "tools" && <EngineTools />}
      {tab === "analyzers" && <Analyzers />}
      {tab === "registry" && <Registry />}
    </>
  );
}
