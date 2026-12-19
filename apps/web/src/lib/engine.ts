import type { EngineRequest, EngineResult, ResultItem, TaskSummary } from "./types";

/** "e0.authlog" -> "e0" (the per-evidence branch prefix used by the investigation planner). */
export function nodePrefix(node: string | undefined): string | null {
  if (!node) return null;
  const m = /^(e\d+)\./.exec(node);
  return m ? m[1]! : null;
}

/** Maps each investigation branch prefix (e0, e1, ...) to the evidence it analysed, using the recorded result items' basis. */
export function prefixToEvidence(result: EngineResult | null | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!result) return out;
  const all: ResultItem[] = [...(result.observations || []), ...(result.findings || []), ...(result.hypotheses || []), ...(result.indicators || [])];
  for (const it of all) {
    const p = nodePrefix(it.source?.node);
    const ev = it.basis?.[0]?.evidence_id;
    if (p && ev && !out[p]) out[p] = ev;
  }
  return out;
}

/** Content classification of each evidence item, read from the classifier's recorded observation ("evidence signature: <type> (...)"). */
export function classifications(result: EngineResult | null | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  for (const o of result?.observations || []) {
    const m = /^evidence signature: ([a-z0-9_]+)/.exec(o.title || "");
    const ev = o.basis?.[0]?.evidence_id;
    if (m && ev) out[ev] = m[1]!;
  }
  return out;
}

export function scopeEvidence(req: EngineRequest | null | undefined): string[] {
  const scope = (req?.params as { scope?: { evidence_ids?: string[] } } | undefined)?.scope;
  return scope?.evidence_ids || [];
}

export interface Coverage {
  completed: TaskSummary[];
  skipped: TaskSummary[];
  failed: TaskSummary[];
  pending: TaskSummary[];
}

export function coverage(tasks: TaskSummary[]): Coverage {
  const c: Coverage = { completed: [], skipped: [], failed: [], pending: [] };
  for (const t of tasks) {
    if (t.state === "completed") c.completed.push(t);
    else if (t.state === "cancelled" && (t.error_code === "condition_not_met" || t.error_code === "dependency_skipped")) c.skipped.push(t);
    else if (t.state === "cancelled" || t.state === "failed" || t.state === "timed_out") c.failed.push(t);
    else c.pending.push(t);
  }
  return c;
}

/** Depth of each task in the dependency graph (0 = no dependencies). */
export function taskDepths(tasks: TaskSummary[]): Record<string, number> {
  const by = new Map(tasks.map((t) => [t.node, t]));
  const memo: Record<string, number> = {};
  const depth = (n: string, seen: Set<string>): number => {
    if (memo[n] !== undefined) return memo[n]!;
    const t = by.get(n);
    if (!t || seen.has(n)) return 0;
    seen.add(n);
    const d = t.depends_on.length ? 1 + Math.max(...t.depends_on.map((x) => depth(x, seen))) : 0;
    memo[n] = d;
    return d;
  };
  for (const t of tasks) depth(t.node, new Set());
  return memo;
}

export function isActive(status: string | undefined): boolean {
  return status === "queued" || status === "running";
}
