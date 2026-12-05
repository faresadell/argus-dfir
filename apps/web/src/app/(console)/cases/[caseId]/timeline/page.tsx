"use client";

import { useCase } from "@/components/case-context";
import { RunPicker } from "@/components/run-picker";
import { TimelineView } from "@/components/timeline";
import { Empty } from "@/components/ui";

export default function CaseTimeline() {
  const { caseId, evidence } = useCase();
  return (
    <RunPicker>
      {(req) => (req.result ? <TimelineView result={req.result} evidence={evidence.data} caseId={caseId} findingsHref={`/cases/${caseId}/findings?run=${req.id}`} /> : <Empty title="This investigation recorded no result" />)}
    </RunPicker>
  );
}
