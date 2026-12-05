"use client";

import { Fragment, useEffect, useState } from "react";
import { ChevronDown, ChevronRight, ShieldCheck } from "lucide-react";
import { Card, Empty, ErrorState, Hash, Loading, Notice, PageHeader, StatusBadge, Time, errText } from "@/components/ui";
import { ApiError, api } from "@/lib/api";
import { isAdmin, useMe } from "@/lib/session";
import type { AuditEvent, ChainReport, User } from "@/lib/types";

const PAGE = 100;

export default function AuditPage() {
  const me = useMe();
  const admin = isAdmin(me);
  const [action, setAction] = useState("");
  const [objectType, setObjectType] = useState("");
  const [actor, setActor] = useState("");
  const [rows, setRows] = useState<AuditEvent[]>([]);
  const [more, setMore] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<ApiError>();
  const [open, setOpen] = useState<number | null>(null);
  const [users, setUsers] = useState<Record<string, string>>({});
  const [report, setReport] = useState<ChainReport>();
  const [verifying, setVerifying] = useState(false);
  const [verifyErr, setVerifyErr] = useState<string>();

  const load = async (before?: number) => {
    setLoading(true);
    try {
      const page = await api.get<AuditEvent[]>("/audit/events", { limit: PAGE, before_seq: before, action: action.trim(), object_type: objectType.trim(), actor: actor.trim() });
      setRows((r) => (before ? [...r, ...page] : page));
      setMore(page.length === PAGE);
      setError(undefined);
    } catch (e) {
      setError(e instanceof ApiError ? e : new ApiError(0, "network_error", String(e)));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (!admin) return;
    void load();
    api
      .get<User[]>("/users")
      .then((us) => setUsers(Object.fromEntries(us.map((u) => [`user:${u.subject_id}`, u.username]))))
      .catch(() => undefined);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [admin]);

  if (!admin) {
    return (
      <>
        <PageHeader title="Audit log" />
        <Notice tone="warn" title="Administrators only">The global audit chain is visible to administrators. Case members can see their case&apos;s activity on the case page.</Notice>
      </>
    );
  }

  const verify = async () => {
    setVerifying(true);
    setVerifyErr(undefined);
    try {
      setReport(await api.get<ChainReport>("/audit/verification"));
    } catch (e) {
      setVerifyErr(errText(e));
    } finally {
      setVerifying(false);
    }
  };

  return (
    <>
      <PageHeader
        eyebrow="Administration"
        title="Audit log"
        sub="The append-only, hash-chained record of every security-relevant action. Entries cannot be edited or deleted; verification recomputes every hash."
        actions={
          <button className="btn btn-primary" onClick={verify} disabled={verifying}>
            <ShieldCheck size={14} /> {verifying ? "Verifying…" : "Verify chain integrity"}
          </button>
        }
      />
      <div className="stack">
        {verifyErr && <Notice tone="danger">{verifyErr}</Notice>}
        {report && (
          <Notice tone={report.ok ? "ok" : "danger"} title={report.ok ? "Audit chain verified" : "Audit chain verification FAILED"}>
            {report.checked} entries checked, {report.anchored_entries} anchored.
            {!report.ok && <> Broken at entry #{report.broken_at_seq ?? "?"}: {report.reason}</>}
            {report.notes.length > 0 && <div className="small">{report.notes.join(" ")}</div>}
          </Notice>
        )}
        <Card flush>
          <form
            className="row"
            style={{ padding: "12px 16px", borderBottom: "1px solid var(--border)" }}
            onSubmit={(e) => {
              e.preventDefault();
              setOpen(null);
              void load();
            }}
          >
            <input className="input input-sm" style={{ maxWidth: 200 }} placeholder="Action (e.g. login)" value={action} onChange={(e) => setAction(e.target.value)} aria-label="Action" />
            <input className="input input-sm" style={{ maxWidth: 200 }} placeholder="Object type (e.g. case)" value={objectType} onChange={(e) => setObjectType(e.target.value)} aria-label="Object type" />
            <select className="select input-sm" style={{ maxWidth: 220 }} value={actor} onChange={(e) => setActor(e.target.value)} aria-label="Actor">
              <option value="">Any actor</option>
              {Object.entries(users).map(([id, name]) => (
                <option key={id} value={id}>{name}</option>
              ))}
            </select>
            <button className="btn btn-sm">Apply filters</button>
            {(action || objectType || actor) && (
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                onClick={() => {
                  setAction("");
                  setObjectType("");
                  setActor("");
                }}
              >
                Clear
              </button>
            )}
          </form>
          {error ? (
            <div style={{ padding: 16 }}><ErrorState error={error} onRetry={() => load()} /></div>
          ) : rows.length === 0 && loading ? (
            <div style={{ padding: 16 }}><Loading rows={6} /></div>
          ) : rows.length === 0 ? (
            <Empty title="No matching entries">No audit entries match these filters.</Empty>
          ) : (
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th style={{ width: 28 }} />
                    <th>#</th>
                    <th>Time (UTC)</th>
                    <th>Actor</th>
                    <th>Action</th>
                    <th>Object</th>
                    <th>Entry hash</th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((r) => (
                    <Fragment key={r.seq}>
                      <tr onClick={() => setOpen(open === r.seq ? null : r.seq)} style={{ cursor: "pointer" }}>
                        <td>
                          <button className="btn btn-ghost btn-sm btn-icon" aria-expanded={open === r.seq} aria-label={`Details of entry ${r.seq}`}>
                            {open === r.seq ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
                          </button>
                        </td>
                        <td className="mono small">{r.seq}</td>
                        <td className="small nowrap"><Time iso={r.at} /></td>
                        <td className="small">{users[r.actor] || r.actor}</td>
                        <td><StatusBadge value={r.action.includes("fail") || r.action.includes("denied") ? "failed" : "info"} label={r.action} pulse={false} /></td>
                        <td className="small">
                          {r.object_type}
                          <div className="faint mono">{r.object_id}</div>
                        </td>
                        <td><Hash value={r.entry_hash} /></td>
                      </tr>
                      {open === r.seq && (
                        <tr>
                          <td />
                          <td colSpan={6}>
                            <div className="stack-sm">
                              <div className="small muted">Previous hash: <Hash value={r.prev_hash} full /></div>
                              <pre className="code-block">{JSON.stringify(r.details, null, 2)}</pre>
                            </div>
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {more && (
            <div className="card-foot">
              <button className="btn btn-sm" disabled={loading} onClick={() => load(rows[rows.length - 1]?.seq)}>
                {loading ? "Loading…" : "Load older entries"}
              </button>
            </div>
          )}
        </Card>
      </div>
    </>
  );
}
