"use client";

import { useState } from "react";
import { BadgeCheck, FileKey2, Upload } from "lucide-react";
import { Async, Card, Notice, PageHeader, Time, errText, useToast } from "@/components/ui";
import { api, useApi } from "@/lib/api";
import { isAdmin, useMe } from "@/lib/session";

interface LicenseStatus {
  state: string;
  writable: boolean;
  features: string[];
  reason: string;
  checked_at: string;
  days_left?: number | null;
  installed_at?: string | null;
  installed_by?: string | null;
  document_sha256?: string | null;
  license?: {
    license_id: string; customer: string; plan: string; deployment: string; seats?: number | null; max_cases?: number | null;
    features: string[]; issued_at: string; not_before: string; not_after: string; key_id: string;
  } | null;
  usage: { seats_used: number; seats_licensed?: number | null; cases: number; max_cases?: number | null };
}

const TONE: Record<string, string> = {
  active: "ok", development: "warn", expired: "danger", unlicensed: "danger", invalid: "danger", clock_rollback: "danger",
};

function Install({ onDone }: { onDone: () => void }) {
  const toast = useToast();
  const [doc, setDoc] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string>();
  return (
    <form
      className="stack"
      onSubmit={async (e) => {
        e.preventDefault();
        setBusy(true);
        setErr(undefined);
        try {
          await api.post("/license", { document: doc.trim() });
          toast("ok", "Licence verified and installed");
          setDoc("");
          onDone();
        } catch (x) {
          setErr(errText(x));
        } finally {
          setBusy(false);
        }
      }}
    >
      {err && <Notice tone="danger">{err}</Notice>}
      <div className="field">
        <label htmlFor="lic-doc">Signed licence document</label>
        <textarea id="lic-doc" className="input" rows={8} spellCheck={false} value={doc} onChange={(e) => setDoc(e.target.value)}
          placeholder='{"format": "argus-license/1", ...}' style={{ fontFamily: "var(--font-mono, monospace)" }} />
        <small className="help">The server checks the vendor signature offline before recording anything. Nothing is sent to the internet.</small>
      </div>
      <div className="row" style={{ justifyContent: "flex-end" }}>
        <button className="btn btn-primary" disabled={busy || doc.trim().length < 2}><Upload size={14} /> Verify and install</button>
      </div>
    </form>
  );
}

export default function LicensePage() {
  const me = useMe();
  const q = useApi<LicenseStatus>("/license");
  return (
    <>
      <PageHeader title="Licence and subscription" sub="Plan, entitlements and usage, verified on this server" />
      <Async q={q}>
        {(s) => (
          <div className="stack">
            {!s.writable && (
              <Notice tone="danger" title="Read-only">
                {s.reason} Evidence, custody, findings, reports and the audit chain remain readable and verifiable.
              </Notice>
            )}
            {s.state === "development" && <Notice tone="warn" title="Development mode">{s.reason}</Notice>}
            <Card title={<><BadgeCheck size={16} /> Status</>}>
              <dl className="kv">
                <dt>State</dt><dd><span className={`badge badge-${TONE[s.state] ?? "outline"}`}>{s.state}</span></dd>
                {s.license && (<>
                  <dt>Customer</dt><dd>{s.license.customer}</dd>
                  <dt>Plan</dt><dd>{s.license.plan}{s.state === "active" && s.days_left != null ? ` — ${Math.floor(s.days_left)} day(s) left` : ""}</dd>
                  <dt>Deployment</dt><dd>{s.license.deployment}</dd>
                  <dt>Valid</dt><dd><Time iso={s.license.not_before} /> → <Time iso={s.license.not_after} /></dd>
                  <dt>Licence id</dt><dd><code>{s.license.license_id}</code> (key {s.license.key_id})</dd>
                </>)}
                <dt>Seats</dt><dd>{s.usage.seats_used} used{s.usage.seats_licensed != null ? ` of ${s.usage.seats_licensed}` : ""}</dd>
                <dt>Cases</dt><dd>{s.usage.cases}{s.usage.max_cases != null ? ` of ${s.usage.max_cases}` : ""}</dd>
                {s.installed_at && (<><dt>Installed</dt><dd><Time iso={s.installed_at} /> by {s.installed_by}</dd></>)}
                {s.document_sha256 && (<><dt>Document SHA-256</dt><dd><code className="small">{s.document_sha256}</code></dd></>)}
              </dl>
            </Card>
            <Card title="Entitlements">
              {s.features.length ? (
                <div className="row" style={{ flexWrap: "wrap", gap: 6 }}>
                  {s.features.map((f) => <span key={f} className="badge badge-ok">{f.replace(/_/g, " ")}</span>)}
                </div>
              ) : <p className="muted small">No module is enabled for writing in the current state.</p>}
            </Card>
            {isAdmin(me) ? (
              <Card title={<><FileKey2 size={16} /> Install or renew</>}><Install onDone={q.reload} /></Card>
            ) : (
              <p className="muted small">Administrators install and renew licences.</p>
            )}
          </div>
        )}
      </Async>
    </>
  );
}
