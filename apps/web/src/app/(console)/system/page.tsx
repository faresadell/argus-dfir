"use client";

import { useCallback, useEffect, useState } from "react";
import { Activity, Database, Globe, RefreshCw, Server } from "lucide-react";
import { Async, Card, KV, Notice, PageHeader, StatusBadge } from "@/components/ui";
import { useApi } from "@/lib/api";
import { isExaminer, useMe } from "@/lib/session";
import type { AnalyzerTool, CapabilitiesOut, EngineTool } from "@/lib/types";

interface Probe {
  ok: boolean;
  status: number;
  ms: number;
}
interface Health {
  web: { ok: boolean; version: string; node: string };
  api: { live: Probe; ready: Probe };
}

function ProbeBadge({ p }: { p: Probe | undefined }) {
  if (!p) return <StatusBadge value="queued" label="checking" pulse={false} />;
  return <StatusBadge value={p.ok ? "available" : "unavailable"} label={p.ok ? `ok · ${p.ms} ms` : p.status ? `HTTP ${p.status}` : "unreachable"} pulse={false} />;
}

export default function SystemPage() {
  const me = useMe();
  const [health, setHealth] = useState<Health>();
  const [checkedAt, setCheckedAt] = useState<string>();
  const check = useCallback(async () => {
    try {
      const r = await fetch("/api/health", { cache: "no-store" });
      setHealth((await r.json()) as Health);
    } catch {
      setHealth({ web: { ok: false, version: "?", node: "?" }, api: { live: { ok: false, status: 0, ms: 0 }, ready: { ok: false, status: 0, ms: 0 } } });
    }
    setCheckedAt(new Date().toISOString());
  }, []);
  useEffect(() => {
    void check();
    const t = setInterval(check, 15000);
    return () => clearInterval(t);
  }, [check]);

  const tools = useApi<AnalyzerTool[]>("/tools");
  const caps = useApi<CapabilitiesOut>("/capabilities");
  const engineTools = useApi<EngineTool[]>(isExaminer(me) ? "/engine/tools" : null);

  return (
    <>
      <PageHeader
        eyebrow="Platform"
        title="System status"
        sub="Live checks of this deployment. Every value comes from a real probe or from state recorded by workers; nothing is assumed."
        actions={
          <button className="btn" onClick={() => void check()}>
            <RefreshCw size={14} /> Re-check
          </button>
        }
      />
      <div className="stack">
        <div className="grid grid-3">
          <Card title={<span className="row"><Globe size={15} /> Web console</span>}>
            <KV items={[["State", <ProbeBadge key="w" p={health ? { ok: health.web.ok, status: 200, ms: 0 } : undefined} />], ["Version", health?.web.version ?? "—"], ["Runtime", health?.web.node ?? "—"]]} />
          </Card>
          <Card title={<span className="row"><Server size={15} /> API liveness</span>} hint="GET /healthz, probed server-side">
            <ProbeBadge p={health?.api.live} />
          </Card>
          <Card title={<span className="row"><Database size={15} /> API readiness</span>} hint="GET /readyz: database reachable and schema present">
            <ProbeBadge p={health?.api.ready} />
          </Card>
        </div>
        {checkedAt && <p className="small faint">Last checked {new Date(checkedAt).toISOString().replace("T", " ").slice(0, 19)} UTC · refreshes every 15 s</p>}

        <div className="grid grid-2">
          <Card title={<span className="row"><Activity size={15} /> Sandboxed analyzers</span>} hint="Reported by workers">
            <Async q={tools}>
              {(ts) => {
                const reporting = Math.max(0, ...ts.map((t) => t.workers_reporting ?? 0));
                const avail = ts.filter((t) => t.available).length;
                return (
                  <div className="stack-sm">
                    {reporting === 0 && (
                      <Notice tone="warn" title="No worker has reported">
                        Analyzer jobs stay queued until a worker process is running and reports its tool inventory.
                      </Notice>
                    )}
                    <KV items={[["Workers reporting", reporting], ["Available tools", `${avail} of ${ts.length}`]]} />
                  </div>
                );
              }}
            </Async>
          </Card>
          <Card title="Capability registry" hint="Evidence-derived capability status">
            <Async q={caps}>
              {(c) => (
                <KV
                  items={[
                    ["Registry", <StatusBadge key="r" value={c.registry.state} pulse={false} />],
                    ["Capabilities", c.capabilities.length],
                    ["Problems", c.registry.problems.length ? c.registry.problems.join("; ") : "none"],
                  ]}
                />
              )}
            </Async>
          </Card>
        </div>

        {isExaminer(me) && (
          <Card title="Investigation engine tools" hint="Availability as determined on the API host right now">
            <Async q={engineTools}>
              {(ts) => {
                const by: Record<string, number> = {};
                for (const t of ts) by[t.availability] = (by[t.availability] || 0) + 1;
                return (
                  <div className="stack-sm">
                    <div className="pill-list">
                      {Object.entries(by).map(([k, v]) => (
                        <StatusBadge key={k} value={k} label={`${k}: ${v}`} pulse={false} />
                      ))}
                    </div>
                    <p className="small muted">
                      Investigations are executed by the engine runner process, not by the API. If no runner is running, submitted investigations stay queued.
                    </p>
                  </div>
                );
              }}
            </Async>
          </Card>
        )}
      </div>
    </>
  );
}
