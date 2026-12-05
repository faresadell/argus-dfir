"use client";

import { useCase } from "@/components/case-context";
import { FindingsView } from "@/components/findings";
import { RunPicker } from "@/components/run-picker";

export default function CaseFindings() {
  const { caseId, evidence } = useCase();
  return <RunPicker>{(req) => <FindingsView req={req} evidence={evidence.data} caseId={caseId} />}</RunPicker>;
}
