"use client";

import Link from "next/link";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { Suspense, type ReactNode } from "react";
import { FileSearch } from "lucide-react";
import { useCase } from "@/components/case-context";
import { Async, Empty, Loading } from "@/components/ui";
import { useApi } from "@/lib/api";
import { utc } from "@/lib/format";
import type { EngineRequest } from "@/lib/types";

/** Picks an investigation of the case (?run=<id>); default = the newest finished one. Renders children with the full request. */
function Inner({ children }: { children: (req: EngineRequest) => ReactNode }) {
  const { caseId, requests } = useCase();
  const params = useSearchParams();
  const router = useRouter();
  const path = usePathname();
  const finished = (requests.data || []).filter((r) => r.status === "completed" || r.status === "failed" || r.status === "cancelled");
  const wanted = params.get("run");
  const run = finished.find((r) => r.id === wanted) || finished[0];
  const q = useApi<EngineRequest>(run ? `/engine/requests/${run.id}` : null);
  if (!requests.data) return <Loading />;
  if (!run) {
    return (
      <Empty icon={<FileSearch size={20} />} title="No finished investigation yet" action={<Link className="btn btn-primary btn-sm" href={`/cases/${caseId}/investigations`}>Start an investigation</Link>}>
        Findings, timelines, correlations and reports come from recorded investigation results.
      </Empty>
    );
  }
  return (
    <div className="stack">
      <div className="row" style={{ justifyContent: "flex-end" }}>
        <label className="small muted row" style={{ gap: 8 }}>
          Investigation
          <select className="select input-sm" style={{ width: 300 }} value={run.id} onChange={(e) => router.replace(`${path}?run=${e.target.value}`)}>
            {finished.map((r, i) => (
              <option key={r.id} value={r.id}>
                {r.id.slice(0, 8)} · {utc(r.requested_at, { seconds: false })} · {r.status}{i === 0 ? " (latest)" : ""}
              </option>
            ))}
          </select>
        </label>
      </div>
      <Async q={q}>{(req) => <>{children(req)}</>}</Async>
    </div>
  );
}

export function RunPicker({ children }: { children: (req: EngineRequest) => ReactNode }) {
  return (
    <Suspense fallback={<Loading />}>
      <Inner>{children}</Inner>
    </Suspense>
  );
}
