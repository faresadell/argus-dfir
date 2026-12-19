"use client";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useEffect, useState, type ReactNode } from "react";
import {
  Activity, Briefcase, ChevronRight, Cpu, Gauge, KeyRound, LogOut, Menu, Moon, ScrollText, ShieldCheck, Sun, Users, Wrench, FileKey2, Siren, Archive, Crosshair, Laptop,
} from "lucide-react";
import { useI18n } from "@/lib/i18n";
import { isAdmin, isExaminer, useMe } from "@/lib/session";
import { Guide, GuideButton, useGuide } from "@/components/guide";
import { LangPicker } from "@/components/lang-picker";

export function Logo() {
  return (
    <svg width="18" height="18" viewBox="0 0 32 32" aria-hidden="true">
      <defs>
        <linearGradient id="ravnir-flare" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0" stopColor="#FFB13B" />
          <stop offset="0.5" stopColor="#FF6B35" />
          <stop offset="1" stopColor="#E5265C" />
        </linearGradient>
      </defs>
      <path d="M2 5h7.4L18.6 27H11.2Z" fill="currentColor" />
      <path d="M22.6 5H30l-8.2 19.6-3.7-8.8Z" fill="url(#ravnir-flare)" />
    </svg>
  );
}

const SEGMENT_LABEL: Record<string, string> = {
  cases: "Cases", evidence: "Evidence", investigations: "Investigations", findings: "Findings", timeline: "Timeline",
  correlation: "Correlation", reports: "Reports", activity: "Activity", tools: "Tools & capabilities", system: "System health",
  admin: "Administration", users: "Users", audit: "Audit log", retention: "Retention", incidents: "Incidents", hunts: "Threat hunting", endpoints: "Endpoints", license: "Licence", account: "My account",
};

function Crumbs() {
  const path = usePathname();
  const parts = path.split("/").filter(Boolean);
  const crumbs: { href: string; label: string }[] = [{ href: "/", label: "Ravnir" }];
  let acc = "";
  for (const p of parts) {
    acc += `/${p}`;
    crumbs.push({ href: acc, label: SEGMENT_LABEL[p] ?? (p.length > 12 ? p.slice(0, 8) : p) });
  }
  if (parts.length === 0) crumbs.push({ href: "/", label: "Dashboard" });
  return (
    <nav className="crumbs" aria-label="Breadcrumb">
      {crumbs.map((c, i) => (
        <span key={c.href + i} className="row" style={{ gap: 6, flexWrap: "nowrap", minWidth: 0 }}>
          {i > 0 && <ChevronRight size={13} className="sep" />}
          {i === crumbs.length - 1 ? <span className="here">{c.label}</span> : <Link href={c.href}>{c.label}</Link>}
        </span>
      ))}
    </nav>
  );
}

export function Shell({ children }: { children: ReactNode }) {
  const me = useMe();
  const { t, theme, setTheme } = useI18n();
  const path = usePathname();
  const router = useRouter();
  const [open, setOpen] = useState(false);
  useEffect(() => setOpen(false), [path]);
  const guide = useGuide();

  const nav: { section: string; items: { href: string; label: string; icon: ReactNode; show: boolean }[] }[] = [
    {
      section: t("nav.investigation"),
      items: [
        { href: "/", label: t("nav.dashboard"), icon: <Gauge size={17} />, show: isExaminer(me) },
        { href: "/cases", label: t("nav.cases"), icon: <Briefcase size={17} />, show: isExaminer(me) },
        { href: "/incidents", label: t("nav.incidents"), icon: <Siren size={17} />, show: isExaminer(me) },
        { href: "/hunts", label: t("nav.hunts"), icon: <Crosshair size={17} />, show: isExaminer(me) },
        { href: "/endpoints", label: t("nav.endpoints"), icon: <Laptop size={17} />, show: true },
      ],
    },
    {
      section: t("nav.platform"),
      items: [
        { href: "/tools", label: t("nav.tools"), icon: <Wrench size={17} />, show: true },
        { href: "/system", label: t("nav.system"), icon: <Cpu size={17} />, show: true },
      ],
    },
    {
      section: t("nav.administration"),
      items: [
        { href: "/admin/users", label: t("nav.users"), icon: <Users size={17} />, show: isAdmin(me) },
        { href: "/admin/ai", label: "AI providers", icon: <Cpu size={17} />, show: isAdmin(me) },
        { href: "/admin/audit", label: t("nav.audit"), icon: <ScrollText size={17} />, show: isAdmin(me) },
        { href: "/admin/retention", label: t("nav.retention"), icon: <Archive size={17} />, show: isAdmin(me) },
        { href: "/license", label: t("nav.license"), icon: <FileKey2 size={17} />, show: true },
        { href: "/account", label: t("nav.account"), icon: <KeyRound size={17} />, show: true },
      ],
    },
  ];

  const active = (href: string) => (href === "/" ? path === "/" : path === href || path.startsWith(href + "/"));

  async function signOut() {
    await fetch("/api/auth/logout", { method: "POST", credentials: "same-origin" }).catch(() => undefined);
    router.replace("/login");
    router.refresh();
  }

  return (
    <div className="shell">
      {open && <div className="scrim" onClick={() => setOpen(false)} />}
      <aside className="sidebar" data-open={open} aria-label="Main navigation">
        <Link href="/" className="brand">
          <span className="brand-mark">
            <Logo />
          </span>
          <span>
            <div className="brand-name">Ravnir</div>
            <div className="brand-sub">{t("app.tagline")}</div>
          </span>
        </Link>
        {nav.map((s) => {
          const items = s.items.filter((i) => i.show);
          if (!items.length) return null;
          return (
            <div className="nav-section" key={s.section}>
              <div className="nav-label">{s.section}</div>
              {items.map((i) => (
                <Link key={i.href} href={i.href} className="nav-item" data-guide={i.href} aria-current={active(i.href) ? "page" : undefined} onClick={() => setOpen(false)}>
                  {i.icon}
                  {i.label}
                </Link>
              ))}
            </div>
          );
        })}
        <div className="sidebar-foot">
          <div className="row" style={{ gap: 6, marginBottom: 6 }}>
            <ShieldCheck size={13} /> Evidence-first · deterministic
          </div>
          <div className="row" style={{ gap: 6 }}>
            <Activity size={13} /> No LLM decides findings
          </div>
        </div>
      </aside>
      <div className="main">
        <header className="topbar">
          <button className="btn btn-ghost btn-icon menu-btn" onClick={() => setOpen(true)} aria-label="Open navigation">
            <Menu size={18} />
          </button>
          <Crumbs />
          <div className="spacer" />
          <GuideButton onClick={guide.start} />
          <span className="row" style={{ gap: 4 }} data-guide="prefs">
          <LangPicker />
          <button
            className="btn btn-ghost btn-sm btn-icon"
            onClick={() => setTheme(theme === "dark" ? "light" : "dark")}
            aria-label={theme === "dark" ? t("theme.light") : t("theme.dark")}
            title={theme === "dark" ? t("theme.light") : t("theme.dark")}
          >
            {theme === "dark" ? <Sun size={16} /> : <Moon size={16} />}
          </button>
          </span>
          <div className="row" style={{ gap: 10, paddingInlineStart: 8, borderInlineStart: "1px solid var(--border)" }}>
            <div className="hide-sm" style={{ textAlign: "end", lineHeight: 1.2 }}>
              <div style={{ fontWeight: 600, fontSize: 13 }}>{me.username}</div>
              <div className="faint" style={{ fontSize: 11.5, textTransform: "capitalize" }}>{me.roles.join(", ")}</div>
            </div>
            <button className="btn btn-ghost btn-sm btn-icon" onClick={signOut} aria-label={t("action.signout")} title={t("action.signout")}>
              <LogOut size={16} />
            </button>
          </div>
        </header>
        <main className="content">{children}</main>
        <Guide open={guide.open} onClose={guide.close} />
      </div>
    </div>
  );
}
