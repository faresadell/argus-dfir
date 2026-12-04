"use client";

import { SEVERITIES, sevColor } from "@/lib/format";

/** Horizontal bars, one per severity. Values are exact counts; no smoothing or estimation. */
export function SeverityBars({ counts }: { counts: Record<string, number> }) {
  const max = Math.max(1, ...SEVERITIES.map((s) => counts[s] || 0));
  return (
    <div className="stack-sm" style={{ gap: 10 }}>
      {SEVERITIES.map((s) => {
        const v = counts[s] || 0;
        return (
          <div key={s} style={{ display: "grid", gridTemplateColumns: "78px minmax(0,1fr) 36px", alignItems: "center", gap: 10 }}>
            <span className={`sev sev-${s}`}>{s}</span>
            <div className="progress" style={{ height: 8 }} role="img" aria-label={`${s}: ${v}`}>
              <span style={{ width: `${(v / max) * 100}%`, background: sevColor(s) }} />
            </div>
            <span className="small" style={{ textAlign: "end", fontVariantNumeric: "tabular-nums" }}>{v}</span>
          </div>
        );
      })}
    </div>
  );
}

export function StackBar({ parts }: { parts: { label: string; value: number; color: string }[] }) {
  const total = parts.reduce((a, p) => a + p.value, 0);
  return (
    <div className="stack-sm">
      <div className="stackbar" role="img" aria-label={parts.map((p) => `${p.label}: ${p.value}`).join(", ")}>
        {total > 0 && parts.map((p) => p.value > 0 && <span key={p.label} style={{ width: `${(p.value / total) * 100}%`, background: p.color }} title={`${p.label}: ${p.value}`} />)}
      </div>
      <div className="legend">
        {parts.map((p) => (
          <span key={p.label}>
            <i style={{ background: p.color }} />
            {p.label} <b style={{ color: "var(--text)" }}>{p.value}</b>
          </span>
        ))}
      </div>
    </div>
  );
}
