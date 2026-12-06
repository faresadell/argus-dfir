"use client";

import { useState } from "react";
import { Ban, CheckCircle2, KeyRound, Link2, LogOut, Plus, ShieldAlert, ShieldOff, UserCog } from "lucide-react";
import { Async, Card, Modal, Notice, PageHeader, StatusBadge, Time, errText, useToast } from "@/components/ui";
import { api, useApi } from "@/lib/api";
import { isAdmin, useMe } from "@/lib/session";
import type { ExternalIdentity, Role, User } from "@/lib/types";

type Action = { kind: "create" } | { kind: "reset"; user: User } | { kind: "sso"; user: User }
  | { kind: "confirm"; user: User; op: "disable" | "enable" | "revoke-sessions" | "role" | "mfa/reset"; role?: Role };

const OP_TEXT: Record<string, { title: string; body: string; button: string }> = {
  disable: { title: "Disable account", body: "The account can no longer sign in and all of its sessions are revoked immediately. Its recorded actions stay in the audit chain.", button: "Disable" },
  enable: { title: "Re-enable account", body: "The account can sign in again with its existing password.", button: "Enable" },
  "revoke-sessions": { title: "Revoke sessions", body: "Every active session of this account is ended. The user has to sign in again.", button: "Revoke all sessions" },
  "mfa/reset": { title: "Reset two-factor authentication", body: "For a lost or replaced device: the account's authenticator and recovery codes are removed and all of its sessions end. The user signs in with the password and can set up a new authenticator. Confirm the person's identity out of band first.", button: "Reset two-factor" },
  role: { title: "Change role", body: "Administrators manage accounts and the audit chain but cannot read case content. Examiners work cases. The change applies to new requests immediately.", button: "Change role" },
};

function CreateForm({ onDone }: { onDone: () => void }) {
  const toast = useToast();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState<Role>("examiner");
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
          await api.post("/users", { username: username.trim(), password, role });
          toast("ok", `Account ${username.trim()} created`);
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
        <label htmlFor="nu-name">Username</label>
        <input id="nu-name" className="input" required maxLength={64} autoComplete="off" value={username} onChange={(e) => setUsername(e.target.value)} />
      </div>
      <div className="field">
        <label htmlFor="nu-pw">Initial password</label>
        <input id="nu-pw" className="input" type="password" required autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} />
        <small className="help">The server enforces the password policy (length, no username, not a common password). Share it out of band; ask the user to change it.</small>
      </div>
      <div className="field">
        <label htmlFor="nu-role">Role</label>
        <select id="nu-role" className="select" value={role} onChange={(e) => setRole(e.target.value as Role)}>
          <option value="examiner">Examiner — works cases</option>
          <option value="admin">Administrator — accounts and audit only</option>
        </select>
      </div>
      <div className="row" style={{ justifyContent: "flex-end" }}>
        <button className="btn btn-primary" disabled={busy || !username.trim() || !password}>
          <Plus size={14} /> Create account
        </button>
      </div>
    </form>
  );
}

function ResetForm({ user, onDone }: { user: User; onDone: () => void }) {
  const toast = useToast();
  const [pw, setPw] = useState("");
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
          await api.post(`/users/${user.subject_id}/reset-password`, { new_password: pw });
          toast("ok", `Password of ${user.username} reset; their sessions were revoked`);
          onDone();
        } catch (x) {
          setErr(errText(x));
        } finally {
          setBusy(false);
        }
      }}
    >
      {err && <Notice tone="danger">{err}</Notice>}
      <p className="small muted">Sets a new password for <b>{user.username}</b>. All of the account&apos;s sessions are revoked.</p>
      <div className="field">
        <label htmlFor="rp-pw">New password</label>
        <input id="rp-pw" className="input" type="password" required autoComplete="new-password" value={pw} onChange={(e) => setPw(e.target.value)} />
      </div>
      <div className="row" style={{ justifyContent: "flex-end" }}>
        <button className="btn btn-primary" disabled={busy || !pw}>
          <KeyRound size={14} /> Reset password
        </button>
      </div>
    </form>
  );
}

function SsoForm({ user }: { user: User }) {
  const toast = useToast();
  const q = useApi<ExternalIdentity[]>(`/users/${user.subject_id}/identities`);
  const [sub, setSub] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string>();
  const run = async (fn: () => Promise<unknown>, ok: string) => {
    setBusy(true);
    setErr(undefined);
    try {
      await fn();
      toast("ok", ok);
      setSub("");
      q.reload();
    } catch (x) {
      setErr(errText(x));
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="stack">
      <p className="small muted">
        Single sign-on signs in <b>{user.username}</b> when the identity provider reports this subject (its <code>sub</code> claim). The role
        stays the one set here; claims from the provider never grant roles.
      </p>
      {err && <Notice tone="danger">{err}</Notice>}
      <Async q={q}>
        {(ids) => ids.length === 0 ? <p className="small faint">No identity linked.</p> : (
          <table className="table">
            <thead><tr><th>Subject</th><th>Provider</th><th>State</th><th /></tr></thead>
            <tbody>
              {ids.map((i) => (
                <tr key={i.id}>
                  <td className="mono small">{i.external_subject}</td>
                  <td className="small">{i.issuer}</td>
                  <td>{i.revoked_at ? <span className="badge badge-outline">unlinked</span> : <span className="badge badge-accent">linked</span>}</td>
                  <td style={{ textAlign: "end" }}>
                    {!i.revoked_at && (
                      <button className="btn btn-ghost btn-sm" disabled={busy} onClick={() => run(() => api.post(`/identities/${i.id}/unlink`, {}), "Identity unlinked")}>
                        Unlink
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Async>
      <form className="row" onSubmit={(e) => { e.preventDefault(); run(() => api.post(`/users/${user.subject_id}/identities`, { external_subject: sub.trim() }), "Identity linked"); }}>
        <input className="input" aria-label="Provider subject" placeholder="Provider subject (sub)" maxLength={255} value={sub} onChange={(e) => setSub(e.target.value)} style={{ flex: 1 }} />
        <button className="btn btn-primary" disabled={busy || !sub.trim()}><Link2 size={14} /> Link</button>
      </form>
    </div>
  );
}

export default function UsersPage() {
  const me = useMe();
  const toast = useToast();
  const q = useApi<User[]>(isAdmin(me) ? "/users" : null);
  const [action, setAction] = useState<Action | null>(null);
  const [busy, setBusy] = useState(false);
  const close = () => setAction(null);
  const done = () => {
    close();
    q.reload();
  };

  if (!isAdmin(me)) {
    return (
      <>
        <PageHeader title="Accounts" />
        <Notice tone="warn" title="Administrators only">Account management is restricted to administrators.</Notice>
      </>
    );
  }

  const runConfirm = async () => {
    if (action?.kind !== "confirm") return;
    setBusy(true);
    try {
      if (action.op === "role") await api.post(`/users/${action.user.subject_id}/role`, { role: action.role });
      else await api.post(`/users/${action.user.subject_id}/${action.op}`, {});
      toast("ok", `${OP_TEXT[action.op]!.title}: ${action.user.username}`);
      done();
    } catch (x) {
      toast("error", errText(x));
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <PageHeader
        eyebrow="Administration"
        title="Accounts"
        sub="Create and manage sign-in accounts. Every change is recorded in the audit chain with you as the actor."
        actions={
          <button className="btn btn-primary" onClick={() => setAction({ kind: "create" })}>
            <Plus size={14} /> New account
          </button>
        }
      />
      <Async q={q}>
        {(users) => (
          <Card flush>
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th>Account</th>
                    <th>Role</th>
                    <th>State</th>
                    <th>Two-factor</th>
                    <th>Created</th>
                    <th style={{ textAlign: "end" }}>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {users.map((u) => {
                    const self = u.subject_id === me.subject_id;
                    const role = (u.roles[0] || "examiner") as Role;
                    return (
                      <tr key={u.subject_id}>
                        <td>
                          <b>{u.username}</b> {self && <span className="badge badge-outline">you</span>}
                          <div className="small faint mono">{u.subject_id}</div>
                        </td>
                        <td>
                          <span className={`badge ${role === "admin" ? "badge-warn" : role === "service" ? "badge-outline" : "badge-accent"}`}>{role === "admin" ? "Administrator" : role === "service" ? "Service (analysis runner)" : "Examiner"}</span>
                        </td>
                        <td>{u.disabled ? <StatusBadge value="failed" label="disabled" pulse={false} /> : <StatusBadge value="completed" label="active" pulse={false} />}</td>
                        <td>
                          {u.mfa === "active" ? <span className="badge badge-accent">on</span> : u.mfa === "pending" ? <span className="badge badge-outline">set-up started</span> : <span className="badge badge-outline">off</span>}
                        </td>
                        <td className="small"><Time iso={u.created_at} /></td>
                        <td>
                          <div className="row nowrap" style={{ justifyContent: "flex-end", gap: 4 }}>
                            {role !== "service" && (
                              <button className="btn btn-ghost btn-sm" disabled={self} title={self ? "You cannot change your own role" : undefined} onClick={() => setAction({ kind: "confirm", user: u, op: "role", role: role === "admin" ? "examiner" : "admin" })}>
                                <UserCog size={14} /> Make {role === "admin" ? "examiner" : "admin"}
                              </button>
                            )}
                            <button className="btn btn-ghost btn-sm" onClick={() => setAction({ kind: "reset", user: u })}>
                              <KeyRound size={14} /> Reset
                            </button>
                            {u.mfa && u.mfa !== "none" && !self && (
                              <button className="btn btn-ghost btn-sm" onClick={() => setAction({ kind: "confirm", user: u, op: "mfa/reset" })}>
                                <ShieldOff size={14} /> 2FA
                              </button>
                            )}
                            <button className="btn btn-ghost btn-sm" onClick={() => setAction({ kind: "sso", user: u })}>
                              <Link2 size={14} /> SSO
                            </button>
                            <button className="btn btn-ghost btn-sm" onClick={() => setAction({ kind: "confirm", user: u, op: "revoke-sessions" })}>
                              <LogOut size={14} /> Sessions
                            </button>
                            {u.disabled ? (
                              <button className="btn btn-ghost btn-sm" onClick={() => setAction({ kind: "confirm", user: u, op: "enable" })}>
                                <CheckCircle2 size={14} /> Enable
                              </button>
                            ) : (
                              <button className="btn btn-sm btn-danger" disabled={self} title={self ? "You cannot disable yourself" : undefined} onClick={() => setAction({ kind: "confirm", user: u, op: "disable" })}>
                                <Ban size={14} /> Disable
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </Card>
        )}
      </Async>
      <p className="small faint row" style={{ marginTop: 12 }}>
        <ShieldAlert size={13} /> Separation of duties: administrators cannot read evidence, findings or reports; examiners cannot manage accounts.
      </p>

      <Modal open={action?.kind === "create"} onClose={close} title="New account">
        {action?.kind === "create" && <CreateForm onDone={done} />}
      </Modal>
      <Modal open={action?.kind === "sso"} onClose={close} title="Single sign-on identities">
        {action?.kind === "sso" && <SsoForm user={action.user} />}
      </Modal>
      <Modal open={action?.kind === "reset"} onClose={close} title="Reset password">
        {action?.kind === "reset" && <ResetForm user={action.user} onDone={done} />}
      </Modal>
      <Modal
        open={action?.kind === "confirm"}
        onClose={close}
        title={action?.kind === "confirm" ? OP_TEXT[action.op]!.title : ""}
        footer={
          action?.kind === "confirm" && (
            <>
              <button className="btn" onClick={close}>Cancel</button>
              <button className={`btn ${action.op === "disable" ? "btn-danger" : "btn-primary"}`} disabled={busy} onClick={runConfirm}>
                {OP_TEXT[action.op]!.button}
              </button>
            </>
          )
        }
      >
        {action?.kind === "confirm" && (
          <div className="stack-sm">
            <p>
              <b>{action.user.username}</b>
              {action.op === "role" && <> → {action.role === "admin" ? "Administrator" : "Examiner"}</>}
            </p>
            <p className="small muted">{OP_TEXT[action.op]!.body}</p>
          </div>
        )}
      </Modal>
    </>
  );
}
