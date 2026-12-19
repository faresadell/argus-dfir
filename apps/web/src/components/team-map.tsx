"use client";

import { useState } from "react";
import { OperationsRoom } from "./operations-room";
import { Card, StatusBadge } from "@/components/ui";
import { taskDepths } from "@/lib/engine";
import { capLabel } from "@/lib/format";
import type { TaskSummary } from "@/lib/types";

const colors = {
  completed: "var(--ok)",
  failed: "var(--danger)",
  timed_out: "var(--danger)",
  running: "var(--accent)",
  assigned: "var(--warn)",
  validated: "var(--warn)",
  queued: "var(--text-muted)",
  cancelled: "var(--text-faint)",
};
const labels: Record<string, string> = {
  "review.dispatch": "Executive dispatch",
  "review.hunting": "Threat hunting",
  "review.endpoint": "Endpoint collection",
  "review.incident": "Incident response",
  "review.intel": "Threat intelligence",
  "review.brief": "Executive summary",
};
const label = (t: TaskSummary) =>
  labels[t.capability] || capLabel(t.capability);

export function TeamMap({
  tasks,
  onPick,
}: {
  tasks: TaskSummary[];
  onPick: (id: string) => void;
}) {
  const [angle, rotate] = useState(20);
  const [focus, select] = useState("");
  const [showSkipped, setShow] = useState(false);
  const team = tasks.filter((t) => t.capability.startsWith("review."));
  const visible = tasks.filter(
    (t) =>
      showSkipped ||
      !(
        t.state === "cancelled" &&
        ["condition_not_met", "dependency_skipped"].includes(t.error_code || "")
      ),
  );
  const depth = taskDepths(tasks);
  const max = Math.max(1, ...Object.values(depth));
  const selected =
    visible.find((t) => t.id === focus) ||
    visible.find((t) => t.state === "running") ||
    visible.find((t) => t.capability === "review.brief") ||
    visible[0];
  const theta = (angle * Math.PI) / 180;
  const nodes = visible
    .map((t) => {
      const peers = visible.filter(
        (other) => depth[other.node] === depth[t.node],
      );
      const n = peers.indexOf(t),
        cols = Math.min(peers.length, 6);
      const x = 620 * ((depth[t.node] || 0) / max - 0.5),
        z = 44 * ((n % cols) - (cols - 1) / 2);
      const y =
        36 * (Math.floor(n / cols) - (Math.ceil(peers.length / cols) - 1) / 2);
      const d = z * Math.cos(theta) + x * Math.sin(theta);
      const scale = 900 / (1050 + d * 0.45);
      return {
        t,
        x: 400 + (x * Math.cos(theta) - z * Math.sin(theta)) * scale,
        y: 215 + (y + d * 0.52) * scale,
        scale,
        d,
      };
    })
    .sort((a, b) => b.d - a.d);
  const byName = new Map(nodes.map((n) => [n.t.node, n]));
  return (
    <div className="stack">
      {team.length>0 && <OperationsRoom tasks={tasks} onPick={onPick}/>}
      <Card
        title="Agent activity"
        hint="Rotate the dependency graph or select a task to trace its inputs. The graph uses recorded task states."
      >
        <div className="row-between">
          <label className="row">
            Rotation
            <input
              type="range"
              min="-65"
              max="65"
              value={angle}
              onChange={(e) => rotate(Number(e.target.value))}
            />
          </label>
          <label className="checkbox">
            <input
              type="checkbox"
              checked={showSkipped}
              onChange={(e) => setShow(e.target.checked)}
            />
            Show inapplicable branches
          </label>
        </div>
        <svg
          className="team-space"
          viewBox="0 0 800 430"
          role="group"
          aria-label="Interactive investigation dependencies"
        >
          {nodes.flatMap((b) =>
            b.t.depends_on.map((key) => {
              const a = byName.get(key);
              if (!a) return null;
              const highlight = selected === a.t || selected === b.t;
              return (
                <line
                  key={key + "/" + b.t.id}
                  x1={a.x}
                  x2={b.x}
                  y1={a.y}
                  y2={b.y}
                  stroke={highlight ? "var(--accent)" : "var(--text-faint)"}
                  strokeWidth={highlight ? 2 : 1}
                  opacity={highlight ? 0.95 : 0.32}
                />
              );
            }),
          )}
          {nodes.map(({ t, x, y, scale }) => (
            <g
              key={t.id}
              role="button"
              tabIndex={0}
              aria-label={t.node + " " + t.state}
              aria-pressed={t === selected}
              transform={`translate(${x} ${y}) scale(${scale})`}
              onClick={() => select(t.id)}
              onKeyDown={(e) => {
                if (e.key === "Enter" || e.key === " ") {
                  e.preventDefault();
                  select(t.id);
                }
              }}
            >
              <title>
                {label(t)} · {t.agent_id || "Unassigned"} · {t.state}
              </title>
              <circle
                r={t === selected ? 15 : 11}
                fill="var(--surface)"
                stroke={t === selected ? "var(--accent-text)" : colors[t.state]}
                strokeWidth={2}
              />
              <circle
                r={6}
                fill={colors[t.state]}
                className={t.state === "running" ? "team-running" : ""}
              />
              {t === selected && (
                <text
                  y={-22}
                  textAnchor="middle"
                  fill="var(--text)"
                  stroke="var(--bg)"
                  strokeWidth="5"
                  paintOrder="stroke"
                  fontSize="14"
                >
                  {t.node}
                </text>
              )}
            </g>
          ))}
        </svg>
        {selected && (
          <div className="row-between">
            <div>
              <strong>{label(selected)}</strong> ·{" "}
              <StatusBadge value={selected.state} />
              <div className="small muted">
                {selected.agent_id || "No assigned agent"} · {selected.node}
              </div>
            </div>
            <button className="btn" onClick={() => onPick(selected.id)}>
              Inspect task
            </button>
          </div>
        )}
        <p className="small muted">
          Completed {tasks.filter((t) => t.state === "completed").length} ·
          Running {tasks.filter((t) => t.state === "running").length} · Hidden{" "}
          {tasks.length - visible.length} · Failed{" "}
          {
            tasks.filter((t) => ["failed", "timed_out"].includes(t.state))
              .length
          }
        </p>
      </Card>
      {team.length > 0 && (
        <Card
          title="Executive review"
          hint="Fixed rules route work to specialists. Open any task to see its recorded output."
        >
          <div className="grid grid-2">
            {team.map((t) => (
              <button key={t.id} className="btn" onClick={() => onPick(t.id)}>
                {label(t)} <StatusBadge value={t.state} />
              </button>
            ))}
          </div>
        </Card>
      )}
    </div>
  );
}
