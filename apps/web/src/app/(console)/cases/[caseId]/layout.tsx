"use client";

import { useParams, usePathname } from "next/navigation";
import type { ReactNode } from "react";
import { CaseProvider } from "@/components/case-context";
import { ErrorState, Loading, StatusBadge, Tabs, Time } from "@/components/ui";
import { useApi } from "@/lib/api";
import { useI18n } from "@/lib/i18n";
import type { CaseDetail, EngineRequestListItem, Evidence } from "@/lib/types";

export default function CaseLayout({ children }: { children: ReactNode }) {
  const { caseId } = useParams<{ caseId: string }>();
  const path = usePathname();
  const { t } = useI18n();
  const kase = useApi<CaseDetail>(`/cases/${caseId}`);
  const evidence = useApi<Evidence[]>(`/cases/${caseId}/evidence`);
  const requests = useApi<EngineRequestListItem[]>(`/cases/${caseId}/engine/requests`, { limit: 100 }, {
    poll: (d) => !!d?.some((r) => r.status === "queued" || r.status === "running"),
    intervalMs: 3000,
  });

  if (kase.error && !kase.data) return <ErrorState error={kase.error} onRetry={kase.reload} />;
  if (!kase.data) return <Loading rows={4} height={22} />;
  const c = kase.data;
  const base = `/cases/${caseId}`;
  const tab = (seg: string) => (seg === "" ? path === base : path === `${base}/${seg}` || path.startsWith(`${base}/${seg}/`));
  const running = (requests.data || []).filter((r) => r.status === "queued" || r.status === "running").length;

  return (
    <CaseProvider value={{ caseId, kase, evidence, requests }}>
      <div className="page-head" style={{ marginBottom: 14 }}>
        <div style={{ minWidth: 0 }}>
          <div className="eyebrow">Case · {caseId.slice(0, 8)}</div>
          <div className="row" style={{ gap: 12 }}>
            <h1 className="truncate" style={{ maxWidth: "100%" }}>{c.name}</h1>
            <StatusBadge value={c.status} label={t(`status.${c.status}` as never)} pulse={false} />
          </div>
          <p className="sub small">
            Opened <Time iso={c.created_at} /> · last change <Time iso={c.updated_at} rel />
          </p>
        </div>
      </div>
      <Tabs
        items={[
          { href: base, label: t("case.tabs.overview"), active: tab("") },
          { href: `${base}/evidence`, label: t("case.tabs.evidence"), active: tab("evidence"), count: evidence.data?.length },
          { href: `${base}/investigations`, label: t("case.tabs.investigations"), active: tab("investigations"), count: running ? `${running} running` : requests.data?.length },
          { href: `${base}/assistant`, label: "Assistant", active: tab("assistant") },
          { href: `${base}/findings`, label: t("case.tabs.findings"), active: tab("findings") },
          { href: `${base}/timeline`, label: t("case.tabs.timeline"), active: tab("timeline") },
          { href: `${base}/correlation`, label: t("case.tabs.correlation"), active: tab("correlation") },
          { href: `${base}/reports`, label: t("case.tabs.reports"), active: tab("reports") },
          { href: `${base}/activity`, label: t("case.tabs.activity"), active: tab("activity") },
        ]}
      />
      {children}
    </CaseProvider>
  );
}
