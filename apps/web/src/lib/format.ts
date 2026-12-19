import type { Severity, TaskState } from "./types";

export function bytes(n: number | null | undefined): string {
  if (n === null || n === undefined || Number.isNaN(n)) return "—";
  if (n < 1024) return `${n} B`;
  const u = ["KiB", "MiB", "GiB", "TiB"];
  let v = n / 1024;
  let i = 0;
  while (v >= 1024 && i < u.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v.toFixed(v < 10 ? 2 : 1)} ${u[i]}`;
}

/** Forensic display: always UTC, explicit, second precision (sub-second kept when the source has it). */
export function utc(iso: string | null | undefined, opts: { seconds?: boolean; ms?: boolean } = {}): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const s = d.toISOString();
  const base = s.slice(0, 10) + " " + s.slice(11, opts.seconds === false ? 16 : 19);
  return (opts.ms ? base + s.slice(19, 23) : base) + "Z";
}

export function relative(iso: string | null | undefined, now = Date.now()): string {
  if (!iso) return "—";
  const t = new Date(iso).getTime();
  if (Number.isNaN(t)) return iso;
  const s = Math.round((now - t) / 1000);
  const abs = Math.abs(s);
  const fmt = (v: number, unit: string) => `${v} ${unit}${v === 1 ? "" : "s"} ${s >= 0 ? "ago" : "from now"}`;
  if (abs < 45) return "just now";
  if (abs < 3600) return fmt(Math.round(abs / 60), "minute");
  if (abs < 86400) return fmt(Math.round(abs / 3600), "hour");
  if (abs < 86400 * 30) return fmt(Math.round(abs / 86400), "day");
  return utc(iso, { seconds: false });
}

export function duration(a: string | null | undefined, b: string | null | undefined): string {
  if (!a || !b) return "—";
  const ms = new Date(b).getTime() - new Date(a).getTime();
  if (!(ms >= 0)) return "—";
  if (ms < 1000) return `${ms} ms`;
  const s = ms / 1000;
  if (s < 60) return `${s.toFixed(1)} s`;
  const m = Math.floor(s / 60);
  return `${m} min ${Math.round(s % 60)} s`;
}

export function shortId(id: string | null | undefined, n = 8): string {
  if (!id) return "—";
  return id.length > n ? id.slice(0, n) : id;
}

/** "user:<uuid>" -> a short, stable label. The API does not expose other users' names to examiners. */
export function actor(a: string | null | undefined, me?: { subject_id: string; username: string } | null): string {
  if (!a) return "—";
  if (me && a === `user:${me.subject_id}`) return `${me.username} (you)`;
  if (a.startsWith("user:")) return `user ${a.slice(5, 13)}`;
  return a;
}

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

export function sevRank(s: string | undefined): number {
  const i = SEVERITIES.indexOf((s || "info") as Severity);
  return i < 0 ? SEVERITIES.length : i;
}

export function sevColor(s: string): string {
  return `var(--sev-${SEVERITIES.includes(s as Severity) ? s : "info"})`;
}

export const TASK_STATE_LABEL: Record<TaskState, string> = {
  queued: "Queued",
  validated: "Validated",
  assigned: "Assigned",
  running: "Running",
  completed: "Completed",
  failed: "Failed",
  cancelled: "Skipped / cancelled",
  timed_out: "Timed out",
};

/** Error codes recorded by the engine, explained for an analyst. */
export const ERROR_EXPLANATION: Record<string, string> = {
  condition_not_met: "Not applicable: the evidence type does not match this specialist, so the engine skipped it.",
  dependency_failed: "A task this one depends on did not complete, so it could not run.",
  dependency_skipped: "A task this one depends on was skipped, so it was skipped too.",
  timed_out: "The task exceeded its time limit and was stopped.",
  cancelled: "The task was cancelled.",
  cancelled_by_request: "The investigation was cancelled by an analyst.",
  tool_unavailable: "The tool this task needs is not installed, or no analysis worker reported it.",
  tool_error: "The tool ran but reported an error.",
  tool_exception: "The tool failed unexpectedly; no result was recorded.",
  unsupported_input: "The specialist does not support this input.",
  invalid_input: "The task input failed validation.",
  input_too_large: "The input exceeds the configured size limit for this specialist.",
  output_invalid: "The tool output failed validation and was discarded.",
  requester_not_authorized: "The requesting user is not authorized for this tool or evidence.",
  disabled_by_policy: "This tool is disabled by policy.",
  evidence_integrity: "The evidence failed integrity verification; analysis was refused.",
  evidence_not_found: "The evidence item was not found.",
  queue_full: "The analysis queue is full; retry later.",
  executor_saturated: "All execution slots were busy.",
  worker_job_failed: "The analysis worker reported a failure.",
  worker_job_incomplete: "The analysis worker did not finish the job.",
  graph_failed: "Evidence-graph computation failed.",
  validation_failed: "The task failed validation before execution.",
  unschedulable: "The scheduler could not place this task.",
};

export function explainError(code: string | null | undefined, message?: string | null): string {
  if (!code) return message || "";
  return ERROR_EXPLANATION[code] || message || code;
}

export const CAPABILITY_LABEL: Record<string, string> = {
  "review.dispatch": "Assign specialists",
  "review.brief": "Consolidate proposals",
  "review.intel": "Check indicator eligibility",
  "review.hunting": "Review hunt candidates",
  "review.incident": "Select response playbooks",
  "review.endpoint": "Review collection profiles",
  "evidence.verify_integrity": "Integrity verification",
  "evidence.describe": "Evidence description",
  "evidence.classify": "Content classification",
  "network.pcap.summarize": "Network capture analysis",
  "network.pcap.dissect": "TShark dissection",
  "browser.history.analyze": "Browser history",
  "filesystem.ext.inspect": "ext2/3/4 filesystem",
  "malware.static.analyze": "Malware static analysis",
  "windows.artifacts.analyze": "Windows artifacts",
  "linux.artifacts.analyze": "Linux artifacts",
  "document.metadata.analyze": "Document & media metadata",
  "memory.analyze": "Memory (Volatility 3)",
  "pdf.triage": "PDF structure triage",
  "disk.partitions.list": "Partition discovery",
  "filesystem.entries.list": "Filesystem listing",
  "filesystem.deleted.recover": "Deleted-file recovery",
  "graph.compute": "Evidence graph",
  "timeline.build": "Timeline",
};

export function capLabel(c: string): string {
  return CAPABILITY_LABEL[c] || c;
}

export const EVIDENCE_TYPE_LABEL: Record<string, string> = {
  pcap: "Network capture (PCAP/PCAPNG)",
  linux_auth_log: "Linux authentication log",
  filesystem_image: "Filesystem image",
  disk_image: "Partitioned disk image",
  executable: "Executable (PE/ELF)",
  pdf: "PDF document",
  office_document: "Office document",
  image: "Image",
  evtx: "Windows event log (EVTX)",
  registry_hive: "Windows registry hive",
  windows_prefetch: "Windows Prefetch",
  ntfs_mft: "NTFS $MFT",
  ntfs_usnjrnl: "NTFS change journal ($UsnJrnl)",
  windows_recycle_bin: "Recycle Bin record ($I)",
  windows_scheduled_task: "Scheduled task (XML)",
  ole_compound_file: "Compound file (OLE2: Jump List, legacy Office, MSI)",
  windows_custom_destinations: "Jump List (custom destinations)",
  windows_powershell_history: "PowerShell history (PSReadLine)",
  ese_database: "ESE database (SRUM, WebCache, ...)",
  linux_utmp: "Linux login records (utmp/wtmp/btmp)",
  linux_journal: "systemd journal",
  linux_audit_log: "Linux audit log (auditd)",
  macos_plist: "macOS property list (launchd job)",
  ssh_authorized_keys: "SSH authorized_keys",
  systemd_unit: "systemd unit file",
  web_access_log: "web server access log",
  windows_setupapi_log: "Windows SetupAPI device-install log",
  antivirus_log: "antivirus product log",
  windows_pca_log: "Windows 11 Program Compatibility Assistant log",
  windows_powershell_transcript: "PowerShell transcript",
  teamviewer_log: "TeamViewer log",
  windows_sccm_log: "Configuration Manager log",
  linux_package_log: "Linux package log (dpkg/apt)",
  macos_santa_log: "macOS Santa log",
  esxi_log: "VMware ESXi log",
  vim_viminfo: "Vim viminfo file",
  ftp_server_log: "FTP server log (vsftpd)",
  postgresql_log: "PostgreSQL server log",
  apache_error_log: "Apache error log",
  macos_wifi_log: "macOS Wi-Fi log",
  macos_appfirewall_log: "macOS application firewall log",
  container_cri_log: "Kubernetes container log (CRI)",
  bitbucket_audit_log: "Bitbucket audit log",
  gdrive_sync_log: "Google Drive client log",
  windows_lnk: "Windows shortcut (LNK)",
  memory_image: "Memory image",
  sqlite_db: "SQLite database",
  archive: "Archive",
  unknown: "Unrecognised content",
};

export function evidenceTypeLabel(t: string | null | undefined): string {
  if (!t) return "Not classified yet";
  return EVIDENCE_TYPE_LABEL[t] || t.replace(/_/g, " ");
}

/** Badge tone per incident severity. */
export const SEV_TONE: Record<string, string> = { critical: "danger", high: "danger", medium: "warn", low: "" };
