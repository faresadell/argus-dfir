"use client";

import { QRCodeSVG } from "qrcode.react";
import { useState } from "react";
import { ShieldCheck, ShieldOff, Smartphone } from "lucide-react";
import { Card, Notice, StatusBadge, errText } from "@/components/ui";
import { api, useApi } from "@/lib/api";
import type { MfaStatus } from "@/lib/types";

const group = (s: string) => s.replace(/(.{4})/g, "$1 ").trim();

/** Own second factor: enrol (password) -> scan/enter the secret -> confirm with a code -> keep the recovery codes -> sign in again. */
export function MfaCard() {
  const q = useApi<MfaStatus>("/auth/mfa");
  const [pw, setPw] = useState("");
  const [code, setCode] = useState("");
  const [enrol, setEnrol] = useState<{ secret: string; otpauth_uri: string }>();
  const [codes, setCodes] = useState<string[]>();
  const [err, setErr] = useState<string>();
  const [busy, setBusy] = useState(false);
  const st = q.data;

  const run = async (fn: () => Promise<void>) => {
    setBusy(true);
    setErr(undefined);
    try {
      await fn();
    } catch (x) {
      setErr(errText(x));
    } finally {
      setBusy(false);
    }
  };

  const start = () => run(async () => {
    setEnrol(await api.post<{ secret: string; otpauth_uri: string }>("/auth/mfa/enroll", { password: pw }));
    setPw("");
  });
  const activate = () => run(async () => {
    const r = await api.post<{ recovery_codes: string[] }>("/auth/mfa/activate", { code: code.trim() });
    setCodes(r.recovery_codes);
    setEnrol(undefined);
    setCode("");
  });
  const disable = () => run(async () => {
    await api.post("/auth/mfa/disable", { password: pw, code: code.trim() });
    await fetch("/api/auth/logout", { method: "POST" }).catch(() => undefined);
    window.location.href = "/login";
  });
  const finish = async () => {
    await fetch("/api/auth/logout", { method: "POST" }).catch(() => undefined);
    window.location.href = "/login";
  };

  return (
    <Card title="Two-factor authentication" hint="A time-based code from an authenticator app, in addition to your password">
      <div className="stack">
        {err && <Notice tone="danger">{err}</Notice>}
        {q.error && <Notice tone="danger">{errText(q.error)}</Notice>}
        {st && !codes && (
          <div className="row" style={{ gap: 8 }}>
            <span className="muted">Status</span>
            <StatusBadge value={st.status === "active" ? "ok" : st.status === "pending" ? "pending" : "none"}
              label={st.status === "active" ? "On" : st.status === "pending" ? "Enrolment started" : "Off"} />
            {st.status === "active" && <span className="muted small">{st.recovery_codes_left} recovery code(s) left</span>}
          </div>
        )}
        {st && !st.configured && st.status !== "active" && (
          <Notice tone="warn">Two-factor authentication is not configured on this server. An administrator must set ARGUS_MFA_KEY_FILE.</Notice>
        )}

        {codes && (
          <>
            <Notice tone="ok" title="Two-factor authentication is on">
              Save these recovery codes somewhere safe, away from your phone. Each one works once, if you lose the authenticator. They are not
              shown again. All your sessions were signed out: sign in again with your password and a code.
            </Notice>
            <pre className="code-block" aria-label="Recovery codes">{codes.join("\n")}</pre>
            <div className="row" style={{ justifyContent: "flex-end" }}>
              <button className="btn btn-primary" onClick={finish}>I saved them — sign in again</button>
            </div>
          </>
        )}

        {st && st.configured && st.status !== "active" && !enrol && !codes && (
          <form className="stack" onSubmit={(e) => { e.preventDefault(); start(); }}>
            <div className="field">
              <label htmlFor="mfa-pw">Current password</label>
              <input id="mfa-pw" className="input" type="password" autoComplete="current-password" value={pw} onChange={(e) => setPw(e.target.value)} />
            </div>
            <div className="row" style={{ justifyContent: "flex-end" }}>
              <button className="btn btn-primary" disabled={busy || !pw}><Smartphone size={14} /> Set up an authenticator app</button>
            </div>
          </form>
        )}

        {enrol && (
          <form className="stack" onSubmit={(e) => { e.preventDefault(); activate(); }}>
            <p className="muted">
              Scan this code with your authenticator or enter the key manually (time-based, 6 digits, 30 seconds).
              The code is generated on this device. Keep both the code and key private.
            </p>
            <QRCodeSVG role="img" aria-label="Authenticator setup QR code" value={enrol.otpauth_uri}
              size={256} marginSize={4} level="M" style={{maxWidth:"100%",height:"auto"}} />
            <code className="code-block" aria-label="Authenticator key" style={{ fontSize: 15, letterSpacing: 1 }}>{group(enrol.secret)}</code>
            <a className="small" href={enrol.otpauth_uri}>Open in authenticator app</a>
            <div className="field">
              <label htmlFor="mfa-code">Code from the app</label>
              <input id="mfa-code" className="input" inputMode="numeric" autoComplete="one-time-code" maxLength={8} value={code} onChange={(e) => setCode(e.target.value)} />
            </div>
            <div className="row" style={{ justifyContent: "flex-end" }}>
              <button className="btn btn-primary" disabled={busy || code.trim().length < 6}><ShieldCheck size={14} /> Turn on</button>
            </div>
          </form>
        )}

        {st && st.status === "active" && !codes && (
          <form className="stack" onSubmit={(e) => { e.preventDefault(); disable(); }}>
            <span className="muted small">To turn it off, confirm with your password and a current code (or a recovery code).</span>
            <div className="field">
              <label htmlFor="mfa-off-pw">Current password</label>
              <input id="mfa-off-pw" className="input" type="password" autoComplete="current-password" value={pw} onChange={(e) => setPw(e.target.value)} />
            </div>
            <div className="field">
              <label htmlFor="mfa-off-code">Code</label>
              <input id="mfa-off-code" className="input" autoComplete="one-time-code" maxLength={32} value={code} onChange={(e) => setCode(e.target.value)} />
            </div>
            <div className="row" style={{ justifyContent: "flex-end" }}>
              <button className="btn btn-danger" disabled={busy || !pw || !code}><ShieldOff size={14} /> Turn off</button>
            </div>
          </form>
        )}
      </div>
    </Card>
  );
}
