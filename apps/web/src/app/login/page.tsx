"use client";

import { useRouter, useSearchParams } from "next/navigation";
import { Suspense, useEffect, useState, type FormEvent } from "react";
import { Fingerprint, GitBranch, KeyRound, Lock, LogIn, ShieldCheck, FileText } from "lucide-react";
import { useI18n } from "@/lib/i18n";

function LoginForm() {
  const { t } = useI18n();
  const router = useRouter();
  const params = useSearchParams();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [otp, setOtp] = useState("");
  const [needOtp, setNeedOtp] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [sso, setSso] = useState<{ enabled: boolean; name?: string } | null>(null);

  useEffect(() => {
    fetch("/api/v1/auth/oidc/config", { credentials: "same-origin" })
      .then((r) => (r.ok ? r.json() : null))
      .then((d) => setSso(d))
      .catch(() => setSso(null));
  }, []);

  const ssoError = params.get("sso_error");

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const r = await fetch("/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "same-origin",
        body: JSON.stringify(needOtp ? { username: username.trim(), password, otp: otp.trim() } : { username: username.trim(), password }),
      });
      if (!r.ok) {
        const code = ((await r.json().catch(() => ({}))) as { error?: { code?: string } }).error?.code;
        if (code === "mfa_required") {
          setNeedOtp(true);
          return;
        }
        if (r.status === 429) setError(t("login.rate"));
        else if (r.status === 502) setError(t("error.unreachable"));
        else setError(needOtp ? t("login.otp.failed") : t("login.failed"));
        setOtp("");
        return;
      }
      setPassword("");
      setOtp("");
      const next = params.get("next");
      router.replace(next && next.startsWith("/") && !next.startsWith("//") ? next : "/");
      router.refresh();
    } catch {
      setError(t("error.unreachable"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={submit} className="stack" noValidate>
      <div className="field">
        <label htmlFor="username">{t("login.username")}</label>
        <input id="username" className="input" autoComplete="username" value={username} onChange={(e) => setUsername(e.target.value)} required autoFocus />
      </div>
      <div className="field">
        <label htmlFor="password">{t("login.password")}</label>
        <input id="password" className="input" type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required />
      </div>
      {needOtp && (
        <div className="field">
          <label htmlFor="otp">{t("login.otp")}</label>
          <input id="otp" className="input" inputMode="numeric" autoComplete="one-time-code" value={otp} onChange={(e) => setOtp(e.target.value)} autoFocus maxLength={32} />
          <span className="help">{t("login.otp.help")}</span>
        </div>
      )}
      {!error && ssoError && (
        <div className="form-error" role="alert">
          {t("login.sso.failed")} {params.get("sso_message") || ""}
        </div>
      )}
      {!error && params.get("changed") === "1" && (
        <div className="notice notice-ok" role="status">Password changed. All sessions were signed out; sign in with the new password.</div>
      )}
      {error && (
        <div className="form-error" role="alert">
          {error}
        </div>
      )}
      <button className="btn btn-primary" type="submit" disabled={busy || !username || !password || (needOtp && !otp.trim())} style={{ height: 38 }}>
        {busy ? <span className="spinner" /> : needOtp ? <KeyRound size={15} /> : <Lock size={15} />} {t("action.signin")}
      </button>
      {sso?.enabled && (
        <>
          <div className="faint small" style={{ textAlign: "center" }}>{t("login.or")}</div>
          <a className="btn" href="/api/auth/oidc/start" style={{ height: 38, justifyContent: "center" }}>
            <LogIn size={15} /> {t("login.sso")} {sso.name}
          </a>
        </>
      )}
    </form>
  );
}

export default function LoginPage() {
  const { t } = useI18n();
  const points = [
    [<Fingerprint key="a" size={17} />, t("login.pitch.1")],
    [<ShieldCheck key="b" size={17} />, t("login.pitch.2")],
    [<GitBranch key="c" size={17} />, t("login.pitch.3")],
    [<FileText key="d" size={17} />, t("login.pitch.4")],
  ] as const;
  return (
    <div className="login-wrap">
      <div className="login-art">
        <div className="brand" style={{ padding: 0 }}>
          <span className="brand-mark" style={{ width: 36, height: 36 }}>
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" aria-hidden="true">
              <path d="M12 2.5 3.5 6v5.6c0 5 3.6 8.9 8.5 9.9 4.9-1 8.5-4.9 8.5-9.9V6L12 2.5Z" stroke="currentColor" strokeWidth="1.7" strokeLinejoin="round" />
              <circle cx="12" cy="11.5" r="3.2" stroke="currentColor" strokeWidth="1.7" />
            </svg>
          </span>
          <span>
            <div className="brand-name" style={{ fontSize: 16 }}>ARGUS</div>
            <div className="brand-sub">{t("app.tagline")}</div>
          </span>
        </div>
        <div style={{ maxWidth: 520 }}>
          <h1 style={{ fontSize: 30, lineHeight: 1.2, marginBottom: 14 }}>{t("login.pitch.title")}</h1>
          <p className="muted" style={{ fontSize: 15, marginBottom: 28 }}>{t("login.pitch.body")}</p>
          <div className="stack-sm" style={{ gap: 14 }}>
            {points.map(([icon, text]) => (
              <div key={text} className="row" style={{ gap: 12, flexWrap: "nowrap" }}>
                <span className="kpi-icon">{icon}</span>
                <span>{text}</span>
              </div>
            ))}
          </div>
        </div>
        <div className="faint small">Self-hosted · single-tenant · every action recorded in a hash-chained audit log</div>
      </div>
      <div className="login-panel">
        <div className="login-card">
          <h2 style={{ fontSize: 20, marginBottom: 6 }}>{t("login.title")}</h2>
          <p className="muted" style={{ marginBottom: 22 }}>{t("login.sub")}</p>
          <Suspense>
            <LoginForm />
          </Suspense>
        </div>
      </div>
    </div>
  );
}
