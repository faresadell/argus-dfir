"use client";
import { AdviceView, VerifierCard } from "@/components/advice";
import { ForensicHandoff } from "@/components/forensic-handoff";
import { useState } from "react";
import { Async, Card } from "@/components/ui";
import { useApi } from "@/lib/api";
import type { EngineRequest } from "@/lib/types";

type Goal = { id: string; title: string; description: string };
const limits = [
  ["max_tasks", "Task limit", 78],
  ["max_attempts", "Attempts per task", 3],
  ["max_task_timeout_s", "Seconds per task", 3600],
  ["max_total_runtime_s", "Total serial seconds", 604800],
] as const;

export function DirectorFields({initialGoal="full_triage"}:{initialGoal?:string}) {
  const goals = useApi<Goal[]>("/engine/director/goals");
  const [goal, setGoal] = useState(initialGoal);
  return (
    <Async q={goals}>
      {(items) => (
        <fieldset className="stack-sm">
          <legend>Director · fixed rules</legend>
          <label>
            Investigation goal
            <select
              className="input"
              name="goal"
              value={goal}
              onChange={(e) => setGoal(e.target.value)}
            >
              {goal && !items.some(g=>g.id===goal) && <option value={goal} disabled>Unknown goal · select another</option>}
              {items.map((g) => (
                <option key={g.id} value={g.id}>
                  {g.title}
                </option>
              ))}
              <option value="">Match a sentence by keyword</option>
            </select>
          </label>
          {goal ? (
            <p className="small muted">
              {items.find((g) => g.id === goal)?.description}
            </p>
          ) : (
            <label>
              Objective (defaults to full triage if unmatched)
              <input
                className="input"
                name="objective"
                maxLength={300}
                required
                pattern=".*\S.*"
              />
            </label>
          )}
          <div className="grid grid-2">
            {limits.map(([name, label, max]) => (
              <label key={name}>
                {label}
                <input
                  className="input"
                  type="number"
                  min={1}
                  max={max}
                  name={name}
                  placeholder={name === "max_tasks" ? "40" : "Server default"}
                />
              </label>
            ))}
          </div>
          <label className="checkbox">
            <input type="checkbox" name="team_review" defaultChecked />
            Executive review · include six tasks for dispatch, proposals and
            summary
          </label>
          Plans exceeding the budget are refused in full.
        </fieldset>
      )}
    </Async>
  );
}

export function directorOptions(form: HTMLFormElement) {
  const data = new FormData(form);
  if (!data.has("goal")) throw new Error("Wait for Director goals to load.");
  const budget: Record<string, number> = {};
  for (const [key] of limits)
    if (data.get(key)) budget[key] = Number(data.get(key));
  return {
    budget,
    team_review: data.has("team_review"),
    goal: data.get("goal") || undefined,
    objective: data.get("objective") || undefined,
  };
}

export function Review({ req }: { req: EngineRequest }) {
  const [query, setQuery] = useState("");
  const records = [
    ...(req.result?.findings || []),
    ...(req.result?.hypotheses || []),
    ...(req.result?.observations || []),
  ];
  const hits = query.trim()
    ? records.filter((r) =>
        JSON.stringify(r).toLowerCase().includes(query.trim().toLowerCase()),
      )
    : [];
  return (
    <div className="stack">
      <ForensicHandoff req={req} />
      <VerifierCard requestId={req.id}/>
      <AdviceView req={req}/>
      <Card
        title="Search this investigation"
        hint="Local text search across findings, hypotheses and observations."
      >
        <input
          className="input"
          aria-label="Search records"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
        {query.trim() && <p>{hits.length} matches · showing up to 30</p>}
        {hits.slice(0, 30).map((r, i) => (
          <details key={i}>
            <summary>
              {r.kind} · {r.title} · {r.item_id}
            </summary>
            <pre style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>
              {JSON.stringify(r, null, 2)}
            </pre>
          </details>
        ))}
      </Card>
    </div>
  );
}

export type Preview = {
  title: string;
  rule: string;
  seconds: number;
  unavailable: string[];
  tasks: {
    node: string;
    capability: string;
    agents: string[];
    depends_on: string[];
    timeout_s: number;
    attempts: number;
  }[];
};

export function PlanPreview({ plan }: { plan: Preview }) {
  const specialists = new Set(plan.tasks.flatMap((t) => t.agents));
  return (
    <Card title={"Plan preview · " + plan.title} hint={plan.rule}>
      <div className="stack-sm">
        <strong>
          {plan.tasks.length} tasks · {specialists.size} eligible specialists ·{" "}
          {plan.seconds}s serial time limit
        </strong>
        <p className="small muted">
          Nothing queued. Conditional tasks depend on the evidence type. The
          runner assigns agents at execution time.
        </p>
        <div className="table-wrap">
          <table className="table" aria-label="Planned specialist work">
            <thead>
              <tr>
                <th>Task</th>
                <th>Eligible specialists</th>
                <th>Depends on</th>
                <th>Limits</th>
              </tr>
            </thead>
            <tbody>
              {plan.tasks.map((t) => (
                <tr key={t.node}>
                  <td>
                    {t.capability}
                    <div className="small muted">{t.node}</div>
                  </td>
                  <td>{t.agents.join(", ")}</td>
                  <td>{t.depends_on.join(", ") || "—"}</td>
                  <td>
                    {t.attempts} × {t.timeout_s}s
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {!!plan.unavailable.length && (
          <details>
            <summary>
              Unavailable on this server ({plan.unavailable.length})
            </summary>
            {plan.unavailable.map((c) => (
              <div key={c}>{c}</div>
            ))}
          </details>
        )}
      </div>
    </Card>
  );
}
