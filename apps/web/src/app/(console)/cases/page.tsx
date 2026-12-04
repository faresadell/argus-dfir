"use client";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { Suspense, useEffect, useMemo, useState } from "react";
import { Briefcase, Plus, Search } from "lucide-react";
import { NewCaseDialog } from "@/components/new-case";
import { Async, Empty, PageHeader, StatusBadge, Time } from "@/components/ui";
import { useApi } from "@/lib/api";
import { actor } from "@/lib/format";
import { useI18n } from "@/lib/i18n";
import { isExaminer, useMe } from "@/lib/session";
import type { CaseState, CaseStatus } from "@/lib/types";

const STATUSES: CaseStatus[] = ["open", "in_progress", "on_hold", "closed"];

function CasesInner() {
  const me = useMe();
  const { t } = useI18n();
  const params = useSearchParams();
  const router = useRouter();
  const q = useApi<CaseState[]>("/cases");
  const [query, setQuery] = useState("");
  const [status, setStatus] = useState<CaseStatus | "all" | "active">("active");
  const [creating, setCreating] = useState(false);

  useEffect(() => {
    if (params.get("new") === "1") {
      setCreating(true);
      router.replace("/cases");
    }
  }, [params, router]);

  const rows = useMemo(() => {
    const all = q.data || [];
    const s = query.trim().toLowerCase();
    return all
      .filter((c) => (status === "all" ? true : status === "active" ? c.status === "open" || c.status === "in_progress" : c.status === status))
      .filter((c) => !s || c.name.toLowerCase().includes(s) || c.description.toLowerCase().includes(s) || c.id.startsWith(s))
      .sort((a, b) => b.updated_at.localeCompare(a.updated_at));
  }, [q.data, query, status]);

  const canCreate = isExaminer(me);

  return (
    <>
      <PageHeader
        eyebrow={t("nav.investigation")}
        title={t("nav.cases")}
        sub="Cases you are a member of. Access is granted per case; administrators cannot read case contents."
        actions={
          canCreate && (
            <button className="btn btn-primary" onClick={() => setCreating(true)}>
              <Plus size={15} /> {t("action.newCase")}
            </button>
          )
        }
      />
      <div className="card">
        <div className="card-head" style={{ flexWrap: "wrap" }}>
          <div className="row" style={{ flex: 1, minWidth: 220 }}>
            <div style={{ position: "relative", flex: 1, maxWidth: 360 }}>
              <Search size={15} style={{ position: "absolute", insetInlineStart: 10, top: 10, color: "var(--text-faint)" }} />
              <input className="input input-sm" style={{ paddingInlineStart: 32, height: 34 }} placeholder="Search name, description or id" value={query} onChange={(e) => setQuery(e.target.value)} aria-label="Search cases" />
            </div>
          </div>
          <div className="seg" role="group" aria-label="Filter by status">
            {(["active", "all", ...STATUSES] as const).map((s) => (
              <button key={s} aria-pressed={status === s} onClick={() => setStatus(s)}>
                {s === "active" ? "Active" : s === "all" ? t("common.all") : t(`status.${s}` as never)}
              </button>
            ))}
          </div>
        </div>
        <Async q={q}>
          {(all) =>
            all.length === 0 ? (
              <Empty
                icon={<Briefcase size={20} />}
                title="No cases yet"
                action={
                  canCreate && (
                    <button className="btn btn-primary btn-sm" onClick={() => setCreating(true)}>
                      <Plus size={14} /> {t("action.newCase")}
                    </button>
                  )
                }
              >
                A case groups the evidence, investigations, findings and reports of one matter.
              </Empty>
            ) : rows.length === 0 ? (
              <Empty icon={<Search size={20} />} title="No matching cases">
                Change the search or the status filter.
              </Empty>
            ) : (
              <div className="table-wrap">
                <table className="table">
                  <thead>
                    <tr>
                      <th>{t("common.name")}</th>
                      <th>{t("common.status")}</th>
                      <th>Created by</th>
                      <th>{t("common.created")}</th>
                      <th>{t("common.updated")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {rows.map((c) => (
                      <tr key={c.id} className="clickable" onClick={() => router.push(`/cases/${c.id}`)}>
                        <td style={{ maxWidth: 420 }}>
                          <Link href={`/cases/${c.id}`} style={{ fontWeight: 600 }} onClick={(e) => e.stopPropagation()}>
                            {c.name}
                          </Link>
                          {c.description && <div className="small faint truncate">{c.description}</div>}
                        </td>
                        <td>
                          <StatusBadge value={c.status} label={t(`status.${c.status}` as never)} pulse={false} />
                        </td>
                        <td className="muted small">{actor(c.created_by, me)}</td>
                        <td className="muted small">
                          <Time iso={c.created_at} />
                        </td>
                        <td className="muted small">
                          <Time iso={c.updated_at} rel />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )
          }
        </Async>
      </div>
      <NewCaseDialog open={creating} onClose={() => setCreating(false)} />
    </>
  );
}

export default function CasesPage() {
  return (
    <Suspense>
      <CasesInner />
    </Suspense>
  );
}
