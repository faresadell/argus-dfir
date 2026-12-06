"use client";

import Link from "next/link";
import { useState } from "react";
import { Ban, Download, KeyRound, Laptop, Plus, ShieldCheck, X } from "lucide-react";
import { Async, Card, Empty, Hash, Modal, Notice, PageHeader, Time, errText, useToast } from "@/components/ui";
import { api, useApi } from "@/lib/api";
import { actor, bytes } from "@/lib/format";
import { isAdmin, isExaminer, useMe } from "@/lib/session";
import type { CaseState, Collection, CollectionProfile, CollectionState, Endpoint, EnrollmentToken } from "@/lib/types";

const STATE_TONE: Record<CollectionState, string> = {
  pending_approval: "warn", ready: "outline", delivered: "accent", completed: "ok", failed: "danger", rejected: "outline", cancelled: "outline",
  expired: "outline",
};
const STATE_LABEL: Record<CollectionState, string> = {
  pending_approval: "awaiting approval", ready: "ready (not yet picked up)", delivered: "collecting", completed: "completed", failed: "failed",
  rejected: "rejected", cancelled: "cancelled", expired: "expired",
};
const EP_TONE = { online: "ok", offline: "outline", revoked: "danger" } as const;

function NewToken({ onDone }: { onDone: () => void }) {
  const [label, setLabel] = useState("");
  const [ttl, setTtl] = useState("24");
  const [made, setMade] = useState<EnrollmentToken>();
  const [err, setErr] = useState<string>();
  if (made) {
    return (
      <div className="stack">
        <Notice tone="warn" title="Shown once">Copy the token now. ARGUS stores only its hash and cannot show it again. It enrolls one endpoint and expires <Time iso={made.expires_at} rel />.</Notice>
        <div className="field"><label htmlFor="tk-token">Enrollment token</label><input id="tk-token" className="input mono" readOnly value={made.token ?? ""} onFocus={(e) => e.currentTarget.select()} /></div>
        <div className="field"><label htmlFor="tk-key">Job public key (pin it on the agent)</label><input id="tk-key" className="input mono" readOnly value={made.job_public_key ?? ""} onFocus={(e) => e.currentTarget.select()} /></div>
        <div className="field"><label>On the endpoint</label>
          <pre className="mono small" style={{ whiteSpace: "pre-wrap" }}>{`python3 argus_endpoint.py enroll --server https://<this server> \\\n  --token <token> --job-key ${made.job_public_key}\npython3 argus_endpoint.py run`}</pre></div>
        <div className="row" style={{ justifyContent: "flex-end" }}><button className="btn btn-primary" onClick={onDone}>Done</button></div>
      </div>
    );
  }
  return (
    <form className="stack" onSubmit={async (e) => {
      e.preventDefault();
      setErr(undefined);
      try { setMade(await api.post<EnrollmentToken>("/endpoint-enrollment-tokens", { label, ttl_hours: Number(ttl) })); } catch (x) { setErr(errText(x)); }
    }}>
      {err && <Notice tone="danger">{err}</Notice>}
      <div className="field"><label htmlFor="tk-label">Label</label>
        <input id="tk-label" className="input" required maxLength={200} placeholder="e.g. web tier, ticket 4711" value={label} onChange={(e) => setLabel(e.target.value)} /></div>
      <div className="field"><label htmlFor="tk-ttl">Valid for (hours)</label>
        <input id="tk-ttl" className="input" type="number" min={1} max={168} value={ttl} onChange={(e) => setTtl(e.target.value)} /></div>
      <div className="row" style={{ justifyContent: "flex-end" }}><button className="btn btn-primary" disabled={!label.trim()}><KeyRound size={14} /> Create token</button></div>
    </form>
  );
}

function RequestCollection({ endpoints, profiles, onDone }: { endpoints: Endpoint[]; profiles: CollectionProfile[]; onDone: () => void }) {
  const toast = useToast();
  const cases = useApi<CaseState[]>("/cases");
  const live = endpoints.filter((e) => e.status !== "revoked");
  const [f, setF] = useState({ case_id: "", endpoint_id: live[0]?.id ?? "", profile_id: "", reason: "" });
  const [err, setErr] = useState<string>();
  const ep = live.find((e) => e.id === f.endpoint_id);
  const usable = profiles.filter((p) => p.platform === ep?.os);
  const prof = usable.find((p) => p.id === f.profile_id);
  const set = (k: string, v: string) => setF({ ...f, [k]: v, ...(k === "endpoint_id" ? { profile_id: "" } : {}) });
  return (
    <form className="stack" onSubmit={async (e) => {
      e.preventDefault();
      setErr(undefined);
      try {
        const c = await api.post<Collection>(`/cases/${f.case_id}/collections`, { endpoint_id: f.endpoint_id, profile_id: f.profile_id, reason: f.reason });
        toast("ok", c.state === "pending_approval" ? "Collection requested; a second examiner must approve it" : "Collection requested");
        onDone();
      } catch (x) { setErr(errText(x)); }
    }}>
      {err && <Notice tone="danger">{err}</Notice>}
      <div className="field"><label htmlFor="rc-case">Case</label>
        <select id="rc-case" className="select" required value={f.case_id} onChange={(e) => set("case_id", e.target.value)}>
          <option value="">Select a case…</option>
          {(cases.data ?? []).map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
        </select><small className="help">Collected files become evidence of this case, with custody naming the endpoint, profile and source path.</small></div>
      <div className="field"><label htmlFor="rc-ep">Endpoint</label>
        <select id="rc-ep" className="select" required value={f.endpoint_id} onChange={(e) => set("endpoint_id", e.target.value)}>
          {live.map((e) => <option key={e.id} value={e.id}>{e.hostname} ({e.os}, {e.status})</option>)}
        </select></div>
      <div className="field"><label htmlFor="rc-prof">Collection profile</label>
        <select id="rc-prof" className="select" required value={f.profile_id} onChange={(e) => set("profile_id", e.target.value)}>
          <option value="">Select a profile…</option>
          {usable.map((p) => <option key={p.id} value={p.id}>{p.title}{p.requires_approval ? " (needs approval)" : ""}</option>)}
        </select>
        {prof && <small className="help">{prof.description}{prof.items.length > 0 && <> Files: {prof.items.map((i) => i.glob).join(", ")}.</>}{(prof.snapshots ?? []).length > 0 && <> Read-only snapshot built by the agent: {(prof.snapshots ?? []).join(", ")} (no command is run).</>}</small>}
        {prof?.privacy_note && <Notice tone="warn">{prof.privacy_note}</Notice>}
      </div>
      <div className="field"><label htmlFor="rc-reason">Reason</label>
        <textarea id="rc-reason" className="input" rows={2} required maxLength={2000} value={f.reason} onChange={(e) => set("reason", e.target.value)} /></div>
      <div className="row" style={{ justifyContent: "flex-end" }}>
        <button className="btn btn-primary" disabled={!f.case_id || !f.profile_id || !f.reason.trim()}><Download size={14} /> Request collection</button>
      </div>
    </form>
  );
}

function CollectionRow({ c, me, onChange }: { c: Collection; me: ReturnType<typeof useMe>; onChange: () => void }) {
  const toast = useToast();
  const [open, setOpen] = useState(false);
  async function act(path: string, body: unknown, ok: string) {
    try { await api.post(`/collections/${c.id}/${path}`, body); toast("ok", ok); onChange(); } catch (x) { toast("error", errText(x)); }
  }
  const mine = c.requested_by === `user:${me.subject_id}`;
  return (
    <>
      <tr>
        <td><button className="btn btn-ghost btn-sm" onClick={() => setOpen(!open)} aria-expanded={open}>{c.profile_id}</button></td>
        <td>{c.endpoint_hostname ?? c.endpoint_id}</td>
        <td><Link href={`/cases/${c.case_id}/evidence`}>case</Link></td>
        <td><span className={`badge badge-${STATE_TONE[c.state]}`}>{STATE_LABEL[c.state]}</span>{c.failure && <div className="small">{c.failure}</div>}</td>
        <td>{c.artifacts.length}</td>
        <td className="small">{actor(c.requested_by, me)}</td>
        <td><Time iso={c.requested_at} rel /></td>
        <td className="row" style={{ gap: 6 }}>
          {c.state === "pending_approval" && !mine && <>
            <button className="btn btn-sm" onClick={() => act("decision", { decision: "approve", note: "" }, "Approved")}><ShieldCheck size={13} /> Approve</button>
            <button className="btn btn-sm" onClick={() => { const n = window.prompt("Reason for rejecting"); if (n) act("decision", { decision: "reject", note: n }, "Rejected"); }}><X size={13} /> Reject</button>
          </>}
          {["pending_approval", "ready", "delivered"].includes(c.state) &&
            <button className="btn btn-sm btn-ghost" onClick={() => { const n = window.prompt("Reason for cancelling"); if (n) act("cancel", { note: n }, "Cancelled"); }}>Cancel</button>}
        </td>
      </tr>
      {open && (
        <tr><td colSpan={8}>
          <div className="small stack" style={{ gap: 6 }}>
            <div><b>Reason:</b> {c.reason}{c.decision_note && <> · <b>Decision note:</b> {c.decision_note}</>}</div>
            <div><b>Profile SHA-256:</b> <Hash value={c.profile_sha256} /> · <b>Expires:</b> <Time iso={c.expires_at} /></div>
            {c.artifacts.length > 0 && <table className="table"><thead><tr><th>Source path</th><th>SHA-256</th><th>Size</th></tr></thead>
              <tbody>{c.artifacts.map((a) => <tr key={a.evidence_id}><td className="mono">{a.path}</td><td><Hash value={a.sha256} /></td><td>{bytes(a.size_bytes)}</td></tr>)}</tbody></table>}
            {(c.manifest?.skipped?.length ?? 0) > 0 && <div><b>Skipped (reported by the agent):</b> {c.manifest!.skipped!.map((s) => `${s.path ?? s.glob}: ${s.reason}`).join("; ")}</div>}
            {(c.manifest?.errors?.length ?? 0) > 0 && <div><b>Errors:</b> {c.manifest!.errors!.map((s) => `${s.path}: ${s.reason}`).join("; ")}</div>}
          </div>
        </td></tr>
      )}
    </>
  );
}

export default function EndpointsPage() {
  const me = useMe();
  const admin = isAdmin(me), examiner = isExaminer(me);
  const eps = useApi<Endpoint[]>("/endpoints");
  const profiles = useApi<CollectionProfile[]>("/collection-profiles");
  const tokens = useApi<EnrollmentToken[]>(admin ? "/endpoint-enrollment-tokens" : null);
  const cols = useApi<Collection[]>(examiner ? "/collections" : null);
  const toast = useToast();
  const [tokOpen, setTokOpen] = useState(false);
  const [reqOpen, setReqOpen] = useState(false);
  return (
    <>
      <PageHeader eyebrow="Endpoints" title="Endpoints and collection" sub="Enrolled agents and governed, signed file collection into cases"
        actions={<>
          {admin && <button className="btn" onClick={() => setTokOpen(true)}><KeyRound size={14} /> Enrollment token</button>}
          {examiner && <button className="btn btn-primary" disabled={!eps.data?.some((e) => e.status !== "revoked") || !profiles.data} onClick={() => setReqOpen(true)}>
            <Plus size={14} /> Request collection</button>}
        </>} />
      <Notice tone="info">
        An agent can only read files that match one of the reviewed profiles below, and only after a signed job asks for it. It runs no commands, follows no
        symbolic links and opens no listening port. Live response, memory acquisition and containment actions are not part of this release.
      </Notice>
      <Async q={eps}>
        {(list) => list.length === 0 ? (
          <Empty icon={<Laptop size={20} />} title="No endpoints enrolled">{admin ? "Create an enrollment token and run the reference agent on the endpoint." : "An administrator enrolls endpoints."}</Empty>
        ) : (
          <Card flush title="Endpoints">
            <div className="table-wrap"><table className="table">
              <thead><tr><th>Host</th><th>OS</th><th>Agent</th><th>Status</th><th>Last seen</th><th>Enrolled</th>{admin && <th />}</tr></thead>
              <tbody>{list.map((e) => (
                <tr key={e.id}>
                  <td><b>{e.hostname}</b><div className="small faint mono">{e.id.slice(0, 8)}</div></td>
                  <td>{e.os} / {e.arch}</td>
                  <td className="small">{e.reported_agent_version ?? e.agent_version}</td>
                  <td><span className={`badge badge-${EP_TONE[e.status]}`}>{e.status}</span>{e.revocation_reason && <div className="small">{e.revocation_reason}</div>}</td>
                  <td><Time iso={e.last_seen} rel /></td>
                  <td><Time iso={e.enrolled_at} rel /></td>
                  {admin && <td>{e.status !== "revoked" && <button className="btn btn-sm btn-ghost" onClick={async () => {
                    const r = window.prompt(`Revoke ${e.hostname}? Its credential stops working at once. Reason:`);
                    if (!r) return;
                    try { await api.post(`/endpoints/${e.id}/revoke`, { reason: r }); toast("ok", "Endpoint revoked"); eps.reload(); } catch (x) { toast("error", errText(x)); }
                  }}><Ban size={13} /> Revoke</button>}</td>}
                </tr>))}</tbody>
            </table></div>
          </Card>
        )}
      </Async>
      {examiner && (
        <Async q={cols}>
          {(list) => (
            <Card flush title="Collections" hint="Collections in your cases. Files arrive as evidence through the normal ingest path; the agent's manifest is checked against what arrived">
              {list.length === 0 ? <div className="card-body muted small">No collections yet.</div> : (
                <div className="table-wrap"><table className="table">
                  <thead><tr><th>Profile</th><th>Endpoint</th><th>Case</th><th>State</th><th>Files</th><th>Requested by</th><th>When</th><th /></tr></thead>
                  <tbody>{list.map((c) => <CollectionRow key={c.id} c={c} me={me} onChange={cols.reload} />)}</tbody>
                </table></div>)}
            </Card>
          )}
        </Async>
      )}
      {admin && (
        <Async q={tokens}>
          {(list) => (
            <Card flush title="Enrollment tokens" hint="Single use; only the hash is stored">
              {list.length === 0 ? <div className="card-body muted small">No tokens.</div> : (
                <div className="table-wrap"><table className="table">
                  <thead><tr><th>Label</th><th>State</th><th>Expires</th><th>Created</th><th /></tr></thead>
                  <tbody>{list.map((t) => (
                    <tr key={t.id}><td>{t.label}</td><td><span className="badge badge-outline">{t.state}</span></td><td><Time iso={t.expires_at} rel /></td>
                      <td><Time iso={t.created_at} rel /></td>
                      <td>{t.state === "active" && <button className="btn btn-sm btn-ghost" onClick={async () => {
                        try { await api.post(`/endpoint-enrollment-tokens/${t.id}/revoke`); toast("ok", "Token revoked"); tokens.reload(); } catch (x) { toast("error", errText(x)); }
                      }}>Revoke</button>}</td></tr>))}</tbody>
                </table></div>)}
            </Card>
          )}
        </Async>
      )}
      <Card title="Collection profiles" hint="Shipped with this build and reviewed; the agent refuses a job whose profile differs from its own copy">
        <Async q={profiles}>
          {(l) => (
            <div className="table-wrap"><table className="table">
              <thead><tr><th>Profile</th><th>Platform</th><th>Files</th><th>Limits</th><th>Approval</th></tr></thead>
              <tbody>{l.map((p) => (
                <tr key={p.id}>
                  <td><b>{p.title}</b><div className="small muted">{p.description}</div>{p.limitations && <div className="small faint">Limitation: {p.limitations}</div>}</td>
                  <td>{p.platform}</td>
                  <td className="small mono">{p.items.map((i) => <div key={i.glob}>{i.glob}</div>)}{(p.snapshots ?? []).map((n) => <div key={n}>snapshot: {n}</div>)}</td>
                  <td className="small">{p.max_files} files, {bytes(p.max_file_bytes)} each, {bytes(p.max_total_bytes)} total</td>
                  <td>{p.requires_approval ? <span className="badge badge-warn">second examiner</span> : <span className="faint">—</span>}</td>
                </tr>))}</tbody>
            </table></div>
          )}
        </Async>
      </Card>
      <Modal open={tokOpen} onClose={() => { setTokOpen(false); tokens.reload(); }} title="New enrollment token">
        {tokOpen && <NewToken onDone={() => { setTokOpen(false); tokens.reload(); }} />}
      </Modal>
      <Modal open={reqOpen} onClose={() => setReqOpen(false)} title="Request collection">
        {reqOpen && eps.data && profiles.data && <RequestCollection endpoints={eps.data} profiles={profiles.data} onDone={() => { setReqOpen(false); cols.reload(); }} />}
      </Modal>
    </>
  );
}
