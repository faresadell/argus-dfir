"use client";

import { ReportView } from "@/components/report";
import { RunPicker } from "@/components/run-picker";

export default function CaseReports() {
  return <RunPicker>{(req) => <ReportView requestId={req.id} finished={!!req.result} />}</RunPicker>;
}
