"use client";

import { createContext, useContext, type ReactNode } from "react";
import type { Query } from "@/lib/api";
import type { CaseDetail, EngineRequestListItem, Evidence } from "@/lib/types";

export interface CaseCtx {
  caseId: string;
  kase: Query<CaseDetail>;
  evidence: Query<Evidence[]>;
  requests: Query<EngineRequestListItem[]>;
}

const Ctx = createContext<CaseCtx | null>(null);

export function CaseProvider({ value, children }: { value: CaseCtx; children: ReactNode }) {
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useCase(): CaseCtx {
  const c = useContext(Ctx);
  if (!c) throw new Error("useCase outside CaseProvider");
  return c;
}
