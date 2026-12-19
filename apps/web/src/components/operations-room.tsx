"use client";
import { useState, useRef, useEffect } from "react";
import { Pause, Play, ScanLine } from "lucide-react";
import type { TaskSummary } from "@/lib/types";
import type { createRoom } from "@/lib/operations-scene";
import { capLabel } from "@/lib/format";
import { StatusBadge } from "@/components/ui";

const roles = [
  ["Director", "dispatch", "brief"],
  ["Forensics", "analysis"],
  ["Hunting", "hunting"],
  ["Endpoint", "endpoint"],
  ["Incident", "incident"],
  ["Intel", "intel"],
] as const;
const palette = {
  running: "--accent",
  completed: "--ok",
  queued: "--text-muted",
  assigned: "--warn",
  validated: "--warn",
  cancelled: "--text-faint",
  failed: "--danger",
  timed_out: "--danger",
};
function station(tasks: TaskSummary[], index: number) {
  const [name, ...keys] = roles[index]!;
  const jobs = tasks.filter((t) =>
    index === 1
      ? !t.capability.startsWith("review.")
      : keys.some((k) => t.capability === "review." + k),
  );
  const ranked = [
    "running",
    "failed",
    "timed_out",
    "assigned",
    "validated",
    "queued",
    "completed",
    "cancelled",
  ];
  const chosen = jobs.sort(
    (a, b) =>
      ranked.indexOf(a.state) - ranked.indexOf(b.state) ||
      Number(b.node === "team.brief") - Number(a.node === "team.brief"),
  )[0];
  const state = chosen?.state;
  const skipped =
    state === "cancelled" &&
    ["condition_not_met", "dependency_skipped"].includes(
      chosen?.error_code || "",
    );
  return {
    name,
    jobs,
    completed: jobs.filter((t) => t.state === "completed").length,
    chosen,
    running: state === "running",
    color: state ? palette[state] : "--text-faint",
    status: skipped ? "Skipped" : state?.replace("_", " ") || "Not planned",
  };
}

export function OperationsRoom({
  tasks,
  onPick,
}: {
  tasks: TaskSummary[];
  onPick: (id: string) => void;
}) {
  const canvas = useRef<HTMLCanvasElement>(null);
  const room = useRef<ReturnType<typeof createRoom>>(null);
  const [mode, change] = useState<"loading" | "3d" | "list">("loading");
  const [paused, pause] = useState(false);
  const [angle, rotate] = useState(0);
  const [selection, choose] = useState<number | null>(null);
  const groups = roles.map((_, i) => station(tasks, i));
  const live = groups.findIndex((s) => s.running);
  const focus = selection ?? Math.max(0, live);
  const current = groups[focus]!;
  const owners = new Map(
    groups.flatMap((g, i) => g.jobs.map((t) => [t.node, i] as const)),
  );
  const routes = tasks.flatMap((to) =>
    to.depends_on.flatMap((node) => {
      const source = owners.get(node),
        target = owners.get(to.node);
      if (
        source === undefined ||
        target === undefined ||
        source === target ||
        (source !== focus && target !== focus)
      )
        return [];
      return [{ source, target, node, to }];
    }),
  );
  const models = groups.map(({ name, color, running }, i) => ({
    name,
    color,
    running,
    selected: i === focus,
    returning: groups[0]!.jobs.some(
      (t) =>
        t.state === "running" &&
        t.depends_on.some(
          (key) =>
            owners.get(key) === i &&
            groups[i]!.jobs.some(
              (j) => j.node === key && j.state === "completed",
            ),
        ),
    ),
    receiving: groups[i]!.jobs.some(
      (t) =>
        t.state === "running" &&
        t.depends_on.some((key) => owners.get(key) === 0),
    ),
  }));
  useEffect(() => {
    const el = canvas.current;
    if (!el) return;
    let closed = false;
    const fallback = () => {
      if (!closed) change("list");
    };
    el.addEventListener("webglcontextlost", fallback);
    import("@/lib/operations-scene")
      .then(({ createRoom }) => {
        if (closed) return;
        const labels = Array.from(el.parentElement!.querySelectorAll("button"));
        room.current = createRoom(el, labels, []);
        change(room.current ? "3d" : "list");
      })
      .catch(fallback);
    return () => {
      closed = true;
      el.removeEventListener("webglcontextlost", fallback);
      room.current?.dispose();
      room.current = null;
    };
  }, []);
  useEffect(() => {
    if (mode === "3d") room.current?.update(models, angle, paused);
  }, [models, angle, paused, mode]);
  return (
    <section className="ops" aria-label="Investigation team" data-render={mode}>
      <header className="row-between">
        <div className="row">
          <ScanLine size={18} color="var(--accent)" />
          <strong>Operations room</strong>
          <span className="ops-caption">Rule-based dispatch</span>
        </div>
        {mode === "3d" && (
          <div className="row">
            <label className="row small">
              Orbit
              <input
                aria-label="Orbit team"
                type="range"
                min={-12}
                max={12}
                value={angle}
                onChange={(e) => rotate(Number(e.target.value))}
              />
            </label>
            <button
              className="ops-control"
              aria-label={paused ? "Resume animation" : "Pause animation"}
              onClick={() => pause(!paused)}
            >
              {paused ? <Play size={16} /> : <Pause size={16} />}
            </button>
          </div>
        )}
      </header>
      <div className="ops-floor" dir="ltr">
        <canvas ref={canvas} aria-hidden="true" />
        {groups.map((s, i) => (
          <button
            key={s.name}
            className="ops-label"
            aria-pressed={i === focus}
            onClick={() => choose(i)}
          >
            <span style={{ background: `var(${s.color})` }} />
            {s.name}
            <small>{s.status}</small>
            {!!s.jobs.length && (
              <progress
                aria-label={s.name + " completed tasks"}
                value={s.completed}
                max={s.jobs.length}
              />
            )}
          </button>
        ))}
      </div>
      {mode === "list" && (
        <p className="ops-caption">
          3D unavailable · Showing recorded team states
        </p>
      )}
      <div className="ops-detail">
        <div>
          <strong>{current.name}</strong> · {current.jobs.length} tasks{" "}
          <span className="ops-caption">
            {" "}
            · {current.jobs.filter((t) => t.state === "completed").length}{" "}
            completed
          </span>
        </div>
        <button
          className="ops-control"
          aria-pressed={selection === null}
          onClick={() => choose(null)}
        >
          Follow active task
        </button>
      </div>
      <nav className="ops-links" aria-label="Task hand-offs">
        {routes.map(({ source, target, node, to }) => (
          <button
            key={node + "-" + to.id}
            className="ops-control"
            dir="ltr"
            onClick={() => choose(source === focus ? target : source)}
          >
            {groups[source]!.name} → {groups[target]!.name}
            <small>
              {node} → {to.node} · {to.state}
            </small>
          </button>
        ))}
      </nav>
      <div className="ops-queue">
        {current.jobs.map((t) => (
          <button className="ops-task" key={t.id} onClick={() => onPick(t.id)}>
            <span>
              {capLabel(t.capability)}
              <small>
                {t.agent_id || "Unassigned"} · {t.node}
              </small>
            </span>
            <StatusBadge
              value={t.state}
              label={
                t.state === "cancelled" &&
                ["condition_not_met", "dependency_skipped"].includes(
                  t.error_code || "",
                )
                  ? "skipped"
                  : undefined
              }
            />
          </button>
        ))}
        {!current.chosen && <p>No work scheduled for this role.</p>}
      </div>
    </section>
  );
}
