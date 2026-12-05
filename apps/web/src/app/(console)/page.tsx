"use client";

import Link from "next/link";
import { useMemo } from "react";
import { ArrowRight, Briefcase, FileSearch, HardDrive, ShieldAlert, Users, ScrollText, Wrench, CheckCircle2, XCircle } from "lucide-react";
import { SeverityBars, StackBar } from "@/components/charts";
import { Async, Card, Empty, Notice, PageHeader, StatusBadge, Time } from "@/components/ui";
import { useApi } from "@/lib/api";
import { bytes } from "@/lib/format";
import { useI18n } from "@/lib/i18n";
import { isAdmin, isExaminer, useMe } from "@/lib/session";
import type { AnalyzerTool, AuditEvent, CaseState, ChainReport, Dashboard, EngineTool, User } from "@/lib/types";

function Kpi({ icon, label, value, foot, href }: { icon: React.ReactNode; label: string; value: React.ReactNode; foot?: React.ReactNode; href?: string }) {
  const body = (
    <div className="card kpi" style={{ height: "100%" }}>
      <div className="kpi-label">
        <span className="kpi-icon">{icon}</span>
        {label}
      </div>
      <div className="kpi-value">{value}</div>
      {foot && <div className="kpi-foot">{foot}</div>}
    </div>
  );
  return href ? (
    <Link href={href} style={{ color: "inherit", textDecoration: "none" }}>
      {body}
    </Link>
  ) : (
    body
  );
}

function ExaminerDashboard() {
  const me = useMe();
  const { t } = useI18n();
  const dash = useApi<Dashboard>("/dashboard", undefined, {
    poll: (d) => !!d && ((d.investigations.by_status.running || 0) + (d.investigations.by_status.queued || 0) > 0),
    intervalMs: 4000,
  });
  const tools = useApi<EngineTool[]>("/engine/tools");
  const cases = useApi<CaseState[]>("/cases");

  const toolSummary = useMemo(() => {
    const ts = tools.data || [];
    const ok = ts.filter((x) => x.availability === "available");
    return { total: ts.length, ok: ok.length, missing: ts.filter((x) => x.availability !== "available") };
  }, [tools.data]);

  return (
    <>
      <PageHeader
        eyebrow={t("nav.dashboard")}
        title={`Welcome back, ${me.username}`}
        sub="Operational view of your cases. Every number below is computed from recorded data; nothing is estimated."
        actions={
          <Link className="btn btn-primary" href="/cases?new=1">
            <Briefcase size={15} /> {t("action.newCase")}
          </Link>
        }
      />
      <Async q={dash}>
        {(d) => {
          const active = (d.cases.by_status.open || 0) + (d.cases.by_status.in_progress || 0);
          const running = (d.investigations.by_status.running || 0) + (d.investigations.by_status.queued || 0);
          return (
            <div className="stack">
              <div className="grid grid-4">
                <Kpi icon={<Briefcase size={15} />} label="Active cases" value={active} foot={`${d.cases.total} total · ${d.cases.by_status.closed || 0} closed`} href="/cases" />
                <Kpi icon={<HardDrive size={15} />} label="Evidence items" value={d.evidence.total} foot={`${bytes(d.evidence.bytes)} stored${d.evidence.quarantined ? ` · ${d.evidence.quarantined} quarantined` : ""}`} />
                <Kpi icon={<FileSearch size={15} />} label="Investigations" value={d.investigations.total} foot={running ? `${running} running or queued` : "None running"} />
                <Kpi icon={<ShieldAlert size={15} />} label="Findings awaiting review" value={d.findings.unreviewed} foot={`${d.findings.total} findings in latest investigations`} />
              </div>
              {d.evidence.quarantined > 0 && (
                <Notice tone="danger" title="Quarantined evidence">
                  {d.evidence.quarantined} evidence item(s) failed integrity verification and are quarantined. They are never given to any tool.
                </Notice>
              )}
              <div className="grid grid-main">
                <Card
                  title="Recent investigations"
                  hint="Across all your cases, newest first"
                  flush
                >
                  {d.investigations.recent.length === 0 ? (
                    <Empty icon={<FileSearch size={20} />} title="No investigations yet">
                      Open a case, add evidence and start an investigation. ARGUS classifies each item by content and routes it to the right specialists.
                    </Empty>
                  ) : (
                    <div className="table-wrap">
                      <table className="table">
                        <thead>
                          <tr>
                            <th>Case</th>
                            <th>{t("common.status")}</th>
                            <th className="num">Findings</th>
                            <th>Started</th>
                            <th />
                          </tr>
                        </thead>
                        <tbody>
                          {d.investigations.recent.map((r) => (
                            <tr key={r.id}>
                              <td className="truncate" style={{ maxWidth: 280 }}>
                                <Link href={`/cases/${r.case_id}`}>{r.case_name}</Link>
                              </td>
                              <td>
                                <StatusBadge value={r.status} />
                              </td>
                              <td className="num">{r.status === "completed" ? r.findings : "—"}</td>
                              <td className="muted">
                                <Time iso={r.requested_at} rel />
                              </td>
                              <td style={{ textAlign: "end" }}>
                                <Link className="btn btn-ghost btn-sm" href={`/cases/${r.case_id}/investigations/${r.id}`}>
                                  Open <ArrowRight size={13} />
                                </Link>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </Card>
                <div className="stack">
                  <Card title="Findings by severity" hint={`Basis: ${d.findings.basis}`}>
                    {d.findings.total === 0 ? <p className="muted small">No findings recorded yet.</p> : <SeverityBars counts={d.findings.by_severity} />}
                  </Card>
                  <Card title="Case status">
                    <StackBar
                      parts={[
                        { label: t("status.open"), value: d.cases.by_status.open || 0, color: "var(--accent)" },
                        { label: t("status.in_progress"), value: d.cases.by_status.in_progress || 0, color: "var(--warn)" },
                        { label: t("status.on_hold"), value: d.cases.by_status.on_hold || 0, color: "var(--text-faint)" },
                        { label: t("status.closed"), value: d.cases.by_status.closed || 0, color: "var(--ok)" },
                      ]}
                    />
                  </Card>
                </div>
              </div>
              <div className="grid grid-2">
                <Card title="Specialist tool availability" hint="As reported now by the engine registry and workers" actions={<Link className="btn btn-ghost btn-sm" href="/tools">Details <ArrowRight size={13} /></Link>}>
                  <Async q={tools}>
                    {() => (
                      <div className="stack-sm">
                        <StackBar
                          parts={[
                            { label: "Available", value: toolSummary.ok, color: "var(--ok)" },
                            { label: "Not available", value: toolSummary.missing.length, color: "var(--danger)" },
                          ]}
                        />
                        {toolSummary.missing.length > 0 && (
                          <div className="small muted" style={{ marginTop: 6 }}>
                            Not available here: {toolSummary.missing.slice(0, 6).map((x) => x.name || x.id).join(", ")}
                            {toolSummary.missing.length > 6 ? ` and ${toolSummary.missing.length - 6} more` : ""}. Investigations record these as unavailable capabilities instead of guessing.
                          </div>
                        )}
                      </div>
                    )}
                  </Async>
                </Card>
                <Card title="Recently updated cases" flush actions={<Link className="btn btn-ghost btn-sm" href="/cases">All cases <ArrowRight size={13} /></Link>}>
                  <Async q={cases}>
                    {(cs) =>
                      cs.length === 0 ? (
                        <Empty icon={<Briefcase size={20} />} title="No cases yet" />
                      ) : (
                        <table className="table">
                          <tbody>
                            {[...cs]
                              .sort((a, b) => b.updated_at.localeCompare(a.updated_at))
                              .slice(0, 5)
                              .map((c) => (
                                <tr key={c.id}>
                                  <td className="truncate" style={{ maxWidth: 260 }}>
                                    <Link href={`/cases/${c.id}`}>{c.name}</Link>
                                  </td>
                                  <td>
                                    <StatusBadge value={c.status} label={t(`status.${c.status}` as never)} pulse={false} />
                                  </td>
                                  <td className="muted small" style={{ textAlign: "end" }}>
                                    <Time iso={c.updated_at} rel />
                                  </td>
                                </tr>
                              ))}
                          </tbody>
                        </table>
                      )
                    }
                  </Async>
                </Card>
              </div>
            </div>
          );
        }}
      </Async>
    </>
  );
}

function AdminDashboard() {
  const users = useApi<User[]>("/users");
  const chain = useApi<ChainReport>("/audit/verification");
  const audit = useApi<AuditEvent[]>("/audit/events", { limit: 8 });
  const tools = useApi<AnalyzerTool[]>("/tools");
  return (
    <>
      <PageHeader
        eyebrow="Administration"
        title="Platform oversight"
        sub="Administrators manage accounts, case access and integrity oversight. By separation of duties they cannot read case contents or run analyses."
      />
      <div className="stack">
        <div className="grid grid-4">
          <Kpi icon={<Users size={15} />} label="Accounts" value={users.data ? users.data.length : "—"} foot={users.data ? `${users.data.filter((u) => u.disabled).length} disabled` : undefined} href="/admin/users" />
          <Kpi
            icon={chain.data?.ok ? <CheckCircle2 size={15} /> : <XCircle size={15} />}
            label="Audit chain"
            value={chain.data ? (chain.data.ok ? "Intact" : "BROKEN") : "—"}
            foot={chain.data ? `${chain.data.checked} entries checked · ${chain.data.anchored_entries} anchored` : undefined}
            href="/admin/audit"
          />
          <Kpi icon={<Wrench size={15} />} label="Analyzer tools reported" value={tools.data ? tools.data.filter((x) => x.state === "available").length : "—"} foot={tools.data ? `of ${tools.data.length} integrated` : undefined} href="/tools" />
          <Kpi icon={<ScrollText size={15} />} label="Latest audit entry" value={audit.data?.[0] ? `#${audit.data[0].seq}` : "—"} foot={audit.data?.[0] ? <Time iso={audit.data[0].at} rel /> : undefined} href="/admin/audit" />
        </div>
        {chain.data && !chain.data.ok && (
          <Notice tone="danger" title="Audit chain verification failed">
            Broken at entry #{chain.data.broken_at_seq}: {chain.data.reason}. Treat the system as compromised and follow your incident procedure.
          </Notice>
        )}
        <Card title="Recent audit activity" flush actions={<Link className="btn btn-ghost btn-sm" href="/admin/audit">Open audit log <ArrowRight size={13} /></Link>}>
          <Async q={audit}>
            {(ev) => (
              <table className="table">
                <tbody>
                  {ev.map((e) => (
                    <tr key={e.seq}>
                      <td className="mono faint">#{e.seq}</td>
                      <td>
                        <code>{e.action}</code>
                      </td>
                      <td className="muted small">{e.object_type}</td>
                      <td className="muted small" style={{ textAlign: "end" }}>
                        <Time iso={e.at} rel />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </Async>
        </Card>
      </div>
    </>
  );
}

export default function DashboardPage() {
  const me = useMe();
  if (isExaminer(me)) return <ExaminerDashboard />;
  if (isAdmin(me)) return <AdminDashboard />;
  return <Empty title="No role assigned">Ask an administrator to assign a role to your account.</Empty>;
}

