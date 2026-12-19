"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { Async, Card, PageHeader, StatusBadge } from "@/components/ui";
import { useApi } from "@/lib/api";
import type { EngineAgent, EngineTool } from "@/lib/types";

export default function AgentReference() {
  const { agentId } = useParams<{ agentId: string }>();
  const agents = useApi<EngineAgent[]>("/engine/agents");
  const tools = useApi<EngineTool[]>("/engine/tools");
  return (
    <Async q={agents}>
      {(items) => {
        const a = items.find((item) => item.id === agentId);
        if (!a)
          return <Link href="/tools">Unknown specialist. Return to tools</Link>;
        return (
          <div className="stack">
            <Link href="/tools">← All specialists</Link>
            <PageHeader eyebrow={a.id} title={a.name} sub={a.description} />
            <p>
              Version {a.version} · {a.status} · {a.max_concurrency} concurrent
              tasks · {a.ai_assisted ? "AI hypotheses only" : "Deterministic"}
            </p>
            <Card title="Capabilities">
              {a.capabilities.map((c, i) => (
                <details key={i}>
                  <summary>
                    {c.name} · {c.description}
                  </summary>
                  <pre
                    style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}
                  >
                    {JSON.stringify(c, null, 2)}
                  </pre>
                </details>
              ))}
            </Card>
            <Card
              title="Authorized tools"
              hint="Runtime status is current. Use the task record to verify historical execution."
            >
              <Async q={tools}>
                {(registry) => {
                  const ids = a.permissions
                    .filter((p) => p.startsWith("tool.invoke:"))
                    .map((p) => p.slice("tool.invoke:".length));
                  if (!ids.length) return <p>No tool invocation grants.</p>;
                  return ids.map((id) => {
                    const tool = registry.find((t) => t.id === id);
                    return (
                      <section key={id} className="stack-sm">
                        <div className="row">
                          <strong>{tool?.name ?? id}</strong>
                          <StatusBadge
                            value={tool?.availability ?? "unregistered"}
                            pulse={false}
                          />
                        </div>
                        {tool && (
                          <>
                            <p>{tool.description}</p>
                            <p className="small muted">
                              {tool.availability_detail}
                            </p>
                            <p>
                              <code>{id}</code> · adapter v{tool.version} ·{" "}
                              {tool.timeout_s}s timeout
                            </p>
                            <details>
                              <summary>
                                Execution limits and dependencies
                              </summary>
                              <pre
                                style={{
                                  whiteSpace: "pre-wrap",
                                  overflowWrap: "anywhere",
                                }}
                              >
                                {JSON.stringify(tool.restrictions, null, 2)}
                              </pre>
                            </details>
                          </>
                        )}
                      </section>
                    );
                  });
                }}
              </Async>
            </Card>
            <Card
              title="Granted permissions"
              hint="Each task may use only the subset granted to it."
            >
              {a.permissions.map((p) => (
                <div key={p}>
                  <code>{p}</code>
                </div>
              ))}
            </Card>
          </div>
        );
      }}
    </Async>
  );
}
