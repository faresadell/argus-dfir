"use client";

import { useState } from "react";
import { KeyRound } from "lucide-react";
import { Card, KV, Notice, PageHeader, errText } from "@/components/ui";
import { api } from "@/lib/api";
import { useMe } from "@/lib/session";
import { MfaCard } from "@/components/mfa-card";

export default function AccountPage() {
  const me = useMe();
  const [oldPw, setOldPw] = useState("");
  const [pw, setPw] = useState("");
  const [pw2, setPw2] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string>();

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (pw !== pw2) {
      setErr("The two new passwords do not match.");
      return;
    }
    setBusy(true);
    setErr(undefined);
    try {
      await api.post("/auth/password", { old_password: oldPw, new_password: pw });
      // The API revokes every session of this account, including this one: end the local session and sign in again.
      await fetch("/api/auth/logout", { method: "POST" }).catch(() => undefined);
      window.location.href = "/login?changed=1";
    } catch (x) {
      setErr(errText(x));
      setBusy(false);
    }
  };

  return (
    <>
      <PageHeader eyebrow="Account" title="Your account" />
      <div className="grid grid-2">
        <Card title="Identity" hint="Resolved by the server from your session">
          <KV
            items={[
              ["Username", me.username],
              ["Role", me.roles.join(", ")],
              ["Subject ID", <code key="s">{me.subject_id}</code>],
            ]}
          />
        </Card>
        <Card title="Change password" hint="All of your sessions are signed out afterwards, on every device">
          <form className="stack" onSubmit={submit}>
            {err && <Notice tone="danger">{err}</Notice>}
            <div className="field">
              <label htmlFor="pw-old">Current password</label>
              <input id="pw-old" className="input" type="password" autoComplete="current-password" required value={oldPw} onChange={(e) => setOldPw(e.target.value)} />
            </div>
            <div className="field">
              <label htmlFor="pw-new">New password</label>
              <input id="pw-new" className="input" type="password" autoComplete="new-password" required value={pw} onChange={(e) => setPw(e.target.value)} />
              <span className="help">The server enforces the password policy and tells you if the new password is rejected.</span>
            </div>
            <div className="field">
              <label htmlFor="pw-new2">Repeat new password</label>
              <input id="pw-new2" className="input" type="password" autoComplete="new-password" required value={pw2} onChange={(e) => setPw2(e.target.value)} />
            </div>
            <div className="row" style={{ justifyContent: "flex-end" }}>
              <button className="btn btn-primary" disabled={busy || !oldPw || !pw || !pw2}>
                <KeyRound size={14} /> Change password
              </button>
            </div>
          </form>
        </Card>
        <MfaCard />
      </div>
    </>
  );
}
