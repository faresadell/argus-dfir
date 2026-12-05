"use client";

import Link from "next/link";
import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import { AlertTriangle, Check, CheckCircle2, Copy, Info, Lock, RefreshCw, SearchX, ShieldAlert, WifiOff, X, XCircle } from "lucide-react";
import { ApiError } from "@/lib/api";
import { relative, utc } from "@/lib/format";
import { useI18n } from "@/lib/i18n";

// ---- layout ------------------------------------------------------------------------------------------------------------------------------
export function PageHeader({ eyebrow, title, sub, actions }: { eyebrow?: ReactNode; title: ReactNode; sub?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="page-head">
      <div style={{ minWidth: 0 }}>
        {eyebrow && <div className="eyebrow">{eyebrow}</div>}
        <h1>{title}</h1>
        {sub && <p className="sub">{sub}</p>}
      </div>
      {actions && <div className="page-actions">{actions}</div>}
    </div>
  );
}

export function Card({ title, hint, actions, children, flush, foot, id }: { title?: ReactNode; hint?: ReactNode; actions?: ReactNode; children: ReactNode; flush?: boolean; foot?: ReactNode; id?: string }) {
  return (
    <section className="card" id={id}>
      {(title || actions) && (
        <div className="card-head">
          <div style={{ minWidth: 0 }}>
            {title && <h2>{title}</h2>}
            {hint && <div className="hint">{hint}</div>}
          </div>
          {actions && <div className="row">{actions}</div>}
        </div>
      )}
      <div className={flush ? "card-body flush" : "card-body"}>{children}</div>
      {foot && <div className="card-foot">{foot}</div>}
    </section>
  );
}

export function Tabs({ items }: { items: { href: string; label: ReactNode; active: boolean; count?: number | string }[] }) {
  return (
    <nav className="tabs" aria-label="Sections">
      {items.map((i) => (
        <Link key={i.href} href={i.href} className="tab" aria-current={i.active ? "page" : undefined}>
          {i.label}
          {i.count !== undefined && <span className="count">{i.count}</span>}
        </Link>
      ))}
    </nav>
  );
}

export function KV({ items }: { items: [ReactNode, ReactNode][] }) {
  return (
    <dl className="kv">
      {items.map(([k, v], i) => (
        <div key={i} style={{ display: "contents" }}>
          <dt>{k}</dt>
          <dd>{v}</dd>
        </div>
      ))}
    </dl>
  );
}

// ---- states ------------------------------------------------------------------------------------------------------------------------------
export function Empty({ icon, title, children, action }: { icon?: ReactNode; title: ReactNode; children?: ReactNode; action?: ReactNode }) {
  return (
    <div className="empty">
      <div className="icon">{icon ?? <Info size={20} />}</div>
      <h3>{title}</h3>
      {children && <p>{children}</p>}
      {action}
    </div>
  );
}

export function ErrorState({ error, onRetry }: { error: ApiError | Error; onRetry?: () => void }) {
  const { t } = useI18n();
  const e = error instanceof ApiError ? error : new ApiError(0, "error", error.message);
  let icon = <XCircle size={20} />;
  let title = t("error.title");
  let body = e.message;
  if (e.status === 403) {
    icon = <Lock size={20} />;
    title = t("error.denied");
    body = "Your role or case membership does not allow this. Ask a case member or an administrator for access.";
  } else if (e.status === 404) {
    icon = <SearchX size={20} />;
    title = t("error.notFound");
    body = "";
  } else if (e.status === 502 || e.status === 0) {
    icon = <WifiOff size={20} />;
    title = t("error.unreachable");
    body = "Check that the ARGUS API service is running and reachable from the web console.";
  }
  return (
    <Empty
      icon={icon}
      title={title}
      action={
        onRetry && (
          <button className="btn btn-sm" onClick={onRetry}>
            <RefreshCw size={14} /> {t("action.retry")}
          </button>
        )
      }
    >
      {body}
      {e.requestId && <span className="faint small"> (request {e.requestId.slice(0, 12)})</span>}
    </Empty>
  );
}

export function Loading({ rows = 3, height = 18 }: { rows?: number; height?: number }) {
  return (
    <div className="stack-sm" aria-busy="true" aria-label="Loading">
      {Array.from({ length: rows }, (_, i) => (
        <div key={i} className="skeleton" style={{ height, width: `${92 - i * 11}%` }} />
      ))}
    </div>
  );
}

/** Renders loading / error / content for a query. */
export function Async<T>({ q, children, skeleton }: { q: { data: T | undefined; error: ApiError | undefined; loading: boolean; reload: () => void }; children: (d: T) => ReactNode; skeleton?: ReactNode }) {
  if (q.error && q.data === undefined) return <ErrorState error={q.error} onRetry={q.reload} />;
  if (q.data === undefined) return <>{skeleton ?? <Loading />}</>;
  return <>{children(q.data)}</>;
}

export function Notice({ tone = "info", children, title }: { tone?: "info" | "warn" | "danger" | "ok"; children: ReactNode; title?: ReactNode }) {
  const icon = { info: <Info size={16} />, warn: <AlertTriangle size={16} />, danger: <ShieldAlert size={16} />, ok: <CheckCircle2 size={16} /> }[tone];
  return (
    <div className={`notice notice-${tone}`} role={tone === "danger" ? "alert" : undefined}>
      {icon}
      <div>
        {title && <div style={{ fontWeight: 600, marginBottom: 2 }}>{title}</div>}
        {children}
      </div>
    </div>
  );
}

// ---- data atoms --------------------------------------------------------------------------------------------------------------------------
export function Hash({ value, full, label }: { value: string | null | undefined; full?: boolean; label?: string }) {
  const [ok, setOk] = useState(false);
  if (!value) return <span className="faint">—</span>;
  return (
    <span className="hash" title={value}>
      <span className={full ? "break" : undefined}>{full ? value : `${value.slice(0, 16)}…${value.slice(-8)}`}</span>
      <button
        type="button"
        className="copy-btn"
        aria-label={`Copy ${label ?? "value"}`}
        onClick={() => {
          void navigator.clipboard?.writeText(value).then(() => {
            setOk(true);
            setTimeout(() => setOk(false), 1200);
          });
        }}
      >
        {ok ? <Check size={13} /> : <Copy size={13} />}
      </button>
    </span>
  );
}

export function Time({ iso, rel }: { iso: string | null | undefined; rel?: boolean }) {
  if (!iso) return <span className="faint">—</span>;
  return (
    <time dateTime={iso} title={utc(iso, { ms: true })} className="nowrap">
      {rel ? relative(iso) : utc(iso)}
    </time>
  );
}

const TONE: Record<string, string> = {
  open: "accent", in_progress: "warn", on_hold: "", closed: "ok",
  queued: "", running: "accent", completed: "ok", failed: "danger", cancelled: "", timed_out: "danger", validated: "accent", assigned: "accent",
  available: "ok", quarantined: "danger", unavailable: "danger", worker_unavailable: "warn", unknown: "", planned: "",
  match: "ok", mismatch: "danger", missing: "danger", error: "danger",
  confirmed: "ok", false_positive: "", needs_more_analysis: "warn", unreviewed: "",
  tested: "accent", partial: "warn", supported: "ok", unverified: "", unsupported: "",
};

export function StatusBadge({ value, label, pulse }: { value: string; label?: ReactNode; pulse?: boolean }) {
  const tone = TONE[value] ?? "";
  const live = pulse ?? (value === "running" || value === "queued" || value === "assigned" || value === "validated");
  return (
    <span className={`badge ${tone ? `badge-${tone}` : ""}`}>
      <span className={`dot ${live ? "pulse" : ""}`} />
      {label ?? value.replace(/_/g, " ")}
    </span>
  );
}

export function Sev({ s }: { s?: string }) {
  const v = s || "info";
  return <span className={`sev sev-${v}`}>{v}</span>;
}

export function Confidence({ v }: { v?: number }) {
  if (v === undefined || v === null) return <span className="faint">—</span>;
  const pct = Math.round(v * 100);
  return (
    <span className="row nowrap" title="Confidence assigned by the deterministic rule that produced this item" style={{ gap: 6 }}>
      <span className="progress" style={{ width: 46 }}>
        <span style={{ width: `${pct}%`, background: pct >= 80 ? "var(--ok)" : pct >= 50 ? "var(--warn)" : "var(--text-faint)" }} />
      </span>
      <span className="small muted">{pct}%</span>
    </span>
  );
}

// ---- modal -------------------------------------------------------------------------------------------------------------------------------
export function Modal({ open, onClose, title, children, footer }: { open: boolean; onClose: () => void; title: ReactNode; children: ReactNode; footer?: ReactNode }) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const d = ref.current;
    if (!d) return;
    if (open && !d.open) d.showModal();
    if (!open && d.open) d.close();
  }, [open]);
  return (
    <dialog ref={ref} className="modal" onClose={onClose} onCancel={onClose} aria-labelledby="modal-title">
      <div className="modal-head">
        <h2 id="modal-title">{title}</h2>
        <button className="btn btn-ghost btn-sm btn-icon" onClick={onClose} aria-label="Close">
          <X size={16} />
        </button>
      </div>
      <div className="modal-body">{children}</div>
      {footer && <div className="modal-foot">{footer}</div>}
    </dialog>
  );
}

// ---- toasts ------------------------------------------------------------------------------------------------------------------------------
interface ToastItem {
  id: number;
  kind: "ok" | "error";
  text: string;
}
const ToastCtx = createContext<(kind: "ok" | "error", text: string) => void>(() => undefined);

export function ToastProvider({ children }: { children: ReactNode }) {
  const [items, setItems] = useState<ToastItem[]>([]);
  const push = useCallback((kind: "ok" | "error", text: string) => {
    const id = Date.now() + Math.random();
    setItems((x) => [...x, { id, kind, text }]);
    setTimeout(() => setItems((x) => x.filter((i) => i.id !== id)), kind === "error" ? 7000 : 3500);
  }, []);
  return (
    <ToastCtx.Provider value={push}>
      {children}
      <div className="toasts" role="status" aria-live="polite">
        {items.map((i) => (
          <div key={i.id} className={`toast toast-${i.kind}`}>
            {i.kind === "ok" ? <CheckCircle2 size={16} color="var(--ok)" /> : <XCircle size={16} color="var(--danger)" />}
            <span>{i.text}</span>
          </div>
        ))}
      </div>
    </ToastCtx.Provider>
  );
}

export function useToast() {
  return useContext(ToastCtx);
}

export function errText(e: unknown): string {
  if (e instanceof ApiError) {
    if (e.status === 403) return "Access denied: your role or case membership does not allow this action.";
    if (e.status === 429) return "Rate limited: wait a moment and retry.";
    return e.message;
  }
  return e instanceof Error ? e.message : String(e);
}
