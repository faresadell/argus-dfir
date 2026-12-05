"use client";

import Link from "next/link";
import { useMemo, useState, type FormEvent } from "react";
import { ArrowRight, FileArchive, History, Pencil, UserMinus, UserPlus } from "lucide-react";
import { useCase } from "@/components/case-context";
import { Async, Card, Empty, KV, StatusBadge, Time, errText, useToast } from "@/components/ui";
import { api, useApi } from "@/lib/api";
import { actor, bytes } from "@/lib/format";
import { useI18n } from "@/lib/i18n";
import { useMe } from "@/lib/session";
import type { CaseDetail, CaseStatus, Members } from "@/lib/types";

const STATUSES: CaseStatus[] = ["open", "in_progress", "on_hold", "closed"];

function StatusCard() {
  const { kase, caseId } = useCase();
  const { t } = useI18n();
  const toast = useToast();
  const c = kase.data!;
  const [next, setNext] = useState<CaseStatus>(c.status);
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);

  async function save(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      await api.post<CaseDetail>(`/cases/${caseId}/update`, { status: next, note });
      setNote("");
      toast("ok", `Status changed to ${t(`status.${next}` as never)}`);
      kase.reload();
    } catch (err) {
      toast("error", errText(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card title="Case status" hint="Every change is appended to the case history and the audit chain">
      <form onSubmit={save} className="stack">
        <div className="seg" role="group" aria-label="New status" style={{ alignSelf: "flex-start", flexWrap: "wrap" }}>
          {STATUSES.map((s) => (
            <button type="button" key={s} aria-pressed={next === s} onClick={() => setNext(s)}>
              {t(`status.${s}` as never)}
            </button>
          ))}
        </div>
        <div className="field">
          <label htmlFor="status-note">Reason / note</label>
          <input id="status-note" className="input" value={note} maxLength={2000} onChange={(e) => setNote(e.target.value)} placeholder={next === "closed" ? "e.g. Report delivered to legal on 2025-12-01" : "Optional"} />
        </div>
        <div>
          <button className="btn btn-primary btn-sm" disabled={busy || next === c.status}>
            {busy && <span className="spinner" />} Update status
          </button>
        </div>
      </form>
    </Card>
  );
}

function DetailsCard() {
  const { kase, caseId } = useCase();
  const me = useMe();
  const toast = useToast();
  const c = kase.data!;
  const [editing, setEditing] = useState(false);
  const [name, setName] = useState(c.name);
  const [description, setDescription] = useState(c.description);
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);

  async function save(e: FormEvent) {
    e.preventDefault();
    const body: Record<string, string> = { note };
    if (name.trim() !== c.name) body.name = name.trim();
    if (description !== c.description) body.description = description;
    if (!body.name && body.description === undefined) {
      setEditing(false);
      return;
    }
    setBusy(true);
    try {
      await api.post(`/cases/${caseId}/update`, body);
      toast("ok", "Case details updated");
      setEditing(false);
      setNote("");
      kase.reload();
    } catch (err) {
      toast("error", errText(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card
      title="Case details"
      actions={
        !editing && (
          <button className="btn btn-ghost btn-sm" onClick={() => { setName(c.name); setDescription(c.description); setEditing(true); }}>
            <Pencil size={13} /> Edit
          </button>
        )
      }
    >
      {editing ? (
        <form onSubmit={save} className="stack">
          <div className="field">
            <label htmlFor="cd-name">Name</label>
            <input id="cd-name" className="input" value={name} maxLength={200} onChange={(e) => setName(e.target.value)} required />
          </div>
          <div className="field">
            <label htmlFor="cd-desc">Description</label>
            <textarea id="cd-desc" className="textarea" value={description} maxLength={5000} onChange={(e) => setDescription(e.target.value)} />
          </div>
          <div className="field">
            <label htmlFor="cd-note">Reason for the change</label>
            <input id="cd-note" className="input" value={note} maxLength={2000} onChange={(e) => setNote(e.target.value)} />
            <span className="help">The previous values stay visible in the history; nothing is overwritten.</span>
          </div>
          <div className="row">
            <button className="btn btn-primary btn-sm" disabled={busy || !name.trim()}>
              {busy && <span className="spinner" />} Save changes
            </button>
            <button type="button" className="btn btn-sm" onClick={() => setEditing(false)}>
              Cancel
            </button>
          </div>
        </form>
      ) : (
        <div className="stack">
          <p style={{ whiteSpace: "pre-wrap" }} className={c.description ? undefined : "faint"}>
            {c.description || "No description recorded."}
          </p>
          <KV
            items={[
              ["Case ID", <code key="id">{c.id}</code>],
              ["Created by", actor(c.created_by, me)],
              ["Created", <Time key="c" iso={c.created_at} />],
              ["Last change", <span key="u"><Time iso={c.updated_at} /> · {actor(c.updated_by, me)}</span>],
            ]}
          />
        </div>
      )}
    </Card>
  );
}

function HistoryCard() {
  const { kase } = useCase();
  const me = useMe();
  const { t } = useI18n();
  const h = [...(kase.data?.history || [])].reverse();
  return (
    <Card title={<span className="row"><History size={15} /> Case history</span>} hint="Append-only; the original record is never modified" flush>
      {h.length === 0 ? (
        <p className="muted small" style={{ padding: 16 }}>No changes since the case was opened.</p>
      ) : (
        <table className="table">
          <tbody>
            {h.map((e) => (
              <tr key={e.id}>
                <td className="nowrap muted small"><Time iso={e.at} /></td>
                <td>
                  <div className="row" style={{ gap: 6 }}>
                    {e.status && <StatusBadge value={e.status} label={`→ ${t(`status.${e.status}` as never)}`} pulse={false} />}
                    {e.name && <span className="badge badge-outline">renamed</span>}
                    {e.description !== null && e.description !== undefined && <span className="badge badge-outline">description edited</span>}
                  </div>
                  {e.note && <div className="small muted" style={{ marginTop: 4 }}>“{e.note}”</div>}
                </td>
                <td className="small faint nowrap">{actor(e.actor, me)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Card>
  );
}

function MembersCard() {
  const { caseId } = useCase();
  const me = useMe();
  const toast = useToast();
  const m = useApi<Members>(`/cases/${caseId}/members`);
  const [subject, setSubject] = useState("");
  const [busy, setBusy] = useState(false);

  async function add(e: FormEvent) {
    e.preventDefault();
    const id = subject.trim().replace(/^user:/, "");
    if (!/^[A-Za-z0-9._:-]{1,128}$/.test(id)) {
      toast("error", "Enter a valid subject ID.");
      return;
    }
    setBusy(true);
    try {
      await api.post(`/cases/${caseId}/members`, { subject_id: id });
      setSubject("");
      toast("ok", "Access granted");
      m.reload();
    } catch (err) {
      toast("error", errText(err));
    } finally {
      setBusy(false);
    }
  }

  async function remove(s: string) {
    if (!window.confirm("Revoke this member's access to the case? The change is recorded in the audit chain.")) return;
    try {
      await api.del(`/cases/${caseId}/members/${encodeURIComponent(s.replace(/^user:/, ""))}`);
      toast("ok", "Access revoked");
      m.reload();
    } catch (err) {
      toast("error", errText(err));
    }
  }

  return (
    <Card title="Members" hint="Only members can see this case">
      <Async q={m}>
        {(d) => (
          <div className="stack">
            <div className="stack-sm">
              {d.members.map((s) => (
                <div key={s} className="row-between">
                  <span className="small">{actor(s, me)}</span>
                  {s !== `user:${me.subject_id}` && (
                    <button className="btn btn-ghost btn-sm btn-icon" onClick={() => remove(s)} aria-label="Revoke access" title="Revoke access">
                      <UserMinus size={14} />
                    </button>
                  )}
                </div>
              ))}
            </div>
            <form onSubmit={add} className="stack-sm">
              <label className="label" htmlFor="member-id">Grant access</label>
              <div className="row" style={{ flexWrap: "nowrap" }}>
                <input id="member-id" className="input input-sm" placeholder="Colleague's subject ID" value={subject} onChange={(e) => setSubject(e.target.value)} />
                <button className="btn btn-sm" disabled={busy || !subject.trim()}>
                  <UserPlus size={14} /> Add
                </button>
              </div>
              <span className="help faint small">Your administrator can give you a colleague&apos;s subject ID (shown on their account page).</span>
            </form>
          </div>
        )}
      </Async>
    </Card>
  );
}

function SummaryCard() {
  const { caseId, evidence, requests } = useCase();
  const totals = useMemo(() => {
    const ev = evidence.data || [];
    return { count: ev.length, size: ev.reduce((a, e) => a + e.size_bytes, 0), quarantined: ev.filter((e) => e.state === "quarantined").length };
  }, [evidence.data]);
  const latest = requests.data?.[0];
  return (
    <Card title="At a glance">
      <div className="stack">
        <KV
          items={[
            ["Evidence", evidence.data ? `${totals.count} item(s) · ${bytes(totals.size)}` : "…"],
            ["Quarantined", evidence.data ? (totals.quarantined ? <span key="q" style={{ color: "var(--danger)" }}>{totals.quarantined}</span> : "0") : "…"],
            ["Investigations", requests.data ? requests.data.length : "…"],
            ["Latest", latest ? <span key="l" className="row"><StatusBadge value={latest.status} /> <Time iso={latest.requested_at} rel /></span> : "None yet"],
          ]}
        />
        <div className="row">
          <Link className="btn btn-sm" href={`/cases/${caseId}/evidence`}>
            Evidence <ArrowRight size={13} />
          </Link>
          <Link className="btn btn-sm" href={`/cases/${caseId}/investigations`}>
            Investigations <ArrowRight size={13} />
          </Link>
        </div>
      </div>
    </Card>
  );
}

/** Signed export of the case's records (members). The ZIP is produced and signed server-side with the deployment's own key;
 *  the fingerprint is shown so it can be given to the recipient through another channel. No evidence bytes are included. */
function ExportCard() {
  const { caseId } = useCase();
  const st = useApi<{ configured: boolean; fingerprint_sha256: string | null }>("/export/status");
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState<{ manifest: string; name: string }>();
  const [err, setErr] = useState<string>();
  const run = async () => {
    setBusy(true);
    setErr(undefined);
    try {
      const r = await fetch(api.url(`/cases/${caseId}/export`), { method: "POST", credentials: "same-origin" });
      if (!r.ok) {
        const body = await r.json().catch(() => ({}));
        throw new Error(body?.error?.message || `HTTP ${r.status}`);
      }
      const name = /filename="([^"]+)"/.exec(r.headers.get("content-disposition") || "")?.[1] || "argus-case-export.zip";
      const url = URL.createObjectURL(await r.blob());
      const a = document.createElement("a");
      a.href = url;
      a.download = name;
      a.click();
      setTimeout(() => URL.revokeObjectURL(url), 10000);
      setDone({ manifest: r.headers.get("x-manifest-sha256") || "", name });
    } catch (e) {
      setErr(e instanceof Error ? e.message : "export failed");
    } finally {
      setBusy(false);
    }
  };
  return (
    <Card title={<span className="row"><FileArchive size={15} /> Signed export</span>} hint="Case records, custody and audit entries; no evidence bytes">
      <Async q={st}>
        {(s) =>
          s.configured ? (
            <div className="stack-sm">
              <KV items={[["Signing key", <code key="f" className="small" aria-label="Signing key fingerprint">{s.fingerprint_sha256}</code>]]} />
              <p className="small muted">Give this fingerprint to the recipient through another channel; they verify the bundle against it.</p>
              <button className="btn btn-sm" onClick={() => void run()} disabled={busy}>{busy ? "Signing…" : "Export and sign"}</button>
              {done && <p className="small" aria-label="Export result">Downloaded {done.name} · manifest SHA-256 <code>{done.manifest}</code></p>}
              {err && <p className="small" role="alert">{err}</p>}
            </div>
          ) : (
            <p className="small muted">Export is not configured on this server (an administrator sets ARGUS_EXPORT_SIGNING_KEY_FILE).</p>
          )
        }
      </Async>
    </Card>
  );
}

export default function CaseOverview() {
  const { kase } = useCase();
  if (!kase.data) return <Empty title="Loading" />;
  return (
    <div className="grid grid-main">
      <div className="stack">
        <DetailsCard />
        <StatusCard />
        <HistoryCard />
      </div>
      <div className="stack">
        <SummaryCard />
        <MembersCard />
        <ExportCard />
      </div>
    </div>
  );
}
