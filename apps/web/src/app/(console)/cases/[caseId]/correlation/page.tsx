"use client";

import { useCase } from "@/components/case-context";
import { CorrelationView } from "@/components/correlation";
import { RunPicker } from "@/components/run-picker";
import { Empty } from "@/components/ui";

export default function CaseCorrelation() {
  const { caseId, evidence } = useCase();
  return <RunPicker>{(req) => (req.result ? <CorrelationView result={req.result} evidence={evidence.data} caseId={caseId} /> : <Empty title="This investigation recorded no result" />)}</RunPicker>;
}
