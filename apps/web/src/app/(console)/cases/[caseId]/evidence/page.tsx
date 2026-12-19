"use client";

import { useRouter } from "next/navigation";
import Link from "next/link";
import {inspectExport} from "@/lib/autopsy";
import { useEffect, useRef, useState, type DragEvent, type FormEvent } from "react";
import { FileUp, HardDrive, ShieldCheck, Upload, X } from "lucide-react";
import { useCase } from "@/components/case-context";
import { Async, Card, Empty, Hash, Notice, StatusBadge, Time, errText, useToast } from "@/components/ui";
import { uploadEvidence, useApi } from "@/lib/api";
import { classifications } from "@/lib/engine";
import { actor, bytes, evidenceTypeLabel } from "@/lib/format";
import { useMe } from "@/lib/session";
import type { EngineRequest, Evidence } from "@/lib/types";

function UploadPanel({ onDone, onSaved }: { onDone: () => void; onSaved: () => void }) {
  const { caseId, requests, evidence } = useCase();
  const router = useRouter();
  const [auto, setAuto] = useState(false);
  const toast = useToast();
  const input = useRef<HTMLInputElement>(null);
  const [file, setFile] = useState<File | null>(null);
  const [source, setSource] = useState("");
  const [exportType, setExportType] = useState("");
  const [check, setCheck] = useState("");
  useEffect(() => {
    let current = true;
    setCheck("");
    if (file && exportType) void inspectExport(file, exportType).then(summary => {
      if (current) setCheck(summary);
    });
    return () => { current = false; };
  }, [file, exportType]);
  const [declared, setDeclared] = useState("");
  const [progress, setProgress] = useState<number | null>(null);
  const [over, setOver] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const abortRef = useRef<(() => void) | null>(null);

  const note = exportType ? `Autopsy ${exportType} export | ${source.trim()}` : source.trim();
  const invalidSource = note.length > 1000 || (!!exportType && !source.trim());
  const sha = declared.trim().toLowerCase();
  const shaInvalid = sha !== "" && !/^[0-9a-f]{64}$/.test(sha);

  function pick(f: File | undefined | null) {
    if (f) {
      setFile(f);
      setError(null);
    }
  }

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (!file || shaInvalid || invalidSource) return;
    setError(null);
    setProgress(0);
    const up = uploadEvidence(caseId, file, { triage: auto ? "full" : undefined, source_description: note || undefined, declared_sha256: sha || undefined }, setProgress);
    abortRef.current = up.abort;
    try {
      const ev = (await up.promise) as Evidence & {triage_request_id?: string; triage_status?: string};
      toast("ok", `${ev.original_filename} ingested · SHA-256 ${ev.sha256.slice(0, 12)}…`);
      setFile(null);
      setSource("");
      setDeclared("");
      setExportType("");
      if (input.current) input.current.value = "";
      if (auto) {
        if (ev.triage_status === "submitted" && ev.triage_request_id) {
          evidence.reload();
          requests.reload();
          router.push(`/cases/${caseId}/investigations/${ev.triage_request_id}`);
        } else {
          onSaved();
          setError("Evidence saved. Triage was not confirmed. Check Investigations before retrying analysis.");
        }
      } else onDone();
    } catch (err) {
      setError((auto ? "Check Evidence and Investigations before retrying. " : "") + errText(err));
    } finally {
      setProgress(null);
      abortRef.current = null;
    }
  }

  return (
    <Card title="Add evidence" hint="Streamed to the server, hashed (SHA-256/SHA-1/MD5) while it is written, then stored read-only">
      <form onSubmit={submit} className="stack">
        <div
          className="drop"
          data-over={over}
          role="button"
          tabIndex={0}
          onClick={() => input.current?.click()}
          onKeyDown={(e) => (e.key === "Enter" || e.key === " ") && input.current?.click()}
          onDragOver={(e: DragEvent) => {
            e.preventDefault();
            setOver(true);
          }}
          onDragLeave={() => setOver(false)}
          onDrop={(e: DragEvent) => {
            e.preventDefault();
            setOver(false);
            pick(e.dataTransfer.files?.[0]);
          }}
        >
          <input ref={input} type="file" hidden onChange={(e) => pick(e.target.files?.[0])} aria-label="Evidence file" />
          {file ? (
            <div className="row" style={{ justifyContent: "center" }}>
              <FileUp size={18} />
              <b>{file.name}</b>
              <span className="muted">{bytes(file.size)}</span>
              <button type="button" className="btn btn-ghost btn-sm btn-icon" onClick={(e) => { e.stopPropagation(); setFile(null); }} aria-label="Remove file">
                <X size={14} />
              </button>
            </div>
          ) : (
            <div className="stack-sm" style={{ alignItems: "center" }}>
              <Upload size={22} />
              <div>
                <b>Drop a file here</b> or click to choose
              </div>
              <div className="small faint">Disk/filesystem images, memory images, PCAP, logs, EVTX, registry hives, executables, documents…</div>
            </div>
          )}
        </div>
        <div className="grid grid-2">
          <div className="field">
            <label htmlFor="ev-origin">Evidence origin</label>
            <select id="ev-origin" className="input" disabled={progress !== null} value={exportType} onChange={e => setExportType(e.target.value)}>
              <option value="">Standard upload</option>
              <option value="CSV">Autopsy CSV export</option>
              <option value="body file">Autopsy body file export</option>
            </select>
            {exportType && <p className="help">Stored as a new hashed evidence item. Enter the source case and export details. Rows are not imported as findings.</p>}
            {file && exportType && <p role="status" className="help">{check || "Checking structure…"} Advisory only. Original bytes are preserved.</p>}
            <label htmlFor="ev-source">Source / acquisition note{exportType && " (required)"}</label>
            <input id="ev-source" required={!!exportType} className="input" value={source} maxLength={1000} onChange={(e) => setSource(e.target.value)} placeholder="e.g. srv01 /var/log/auth.log, imaged by J. Doe" />
          </div>
          <div className="field">
            <label htmlFor="ev-sha">Declared SHA-256 (optional)</label>
            <input id="ev-sha" className="input mono" value={declared} onChange={(e) => setDeclared(e.target.value)} placeholder="Hash from your acquisition record" aria-invalid={shaInvalid} />
            <span className="help">If given, Ravnir refuses the upload unless the computed hash matches.</span>
          </div>
        </div>
        <label className="checkbox"><input type="checkbox" checked={auto} disabled={progress !== null} onChange={e=>setAuto(e.target.checked)} />Start full triage after upload with executive review (fixed rules)</label>
        {progress !== null && (
          <div className="stack-sm">
            <div className="row-between small">
              <span>{progress < 1 ? "Uploading…" : auto ? "Verifying evidence and submitting triage…" : "Hashing and storing on the server…"}</span>
              <span className="muted">{Math.round(progress * 100)}%</span>
            </div>
            <div className="progress">
              <span style={{ width: `${progress * 100}%` }} />
            </div>
          </div>
        )}
        {note.length > 1000 && <Notice tone="warn">Shorten the acquisition note by {note.length - 1000} characters.</Notice>}
        {error && <Notice tone="danger">{error}</Notice>}
        <div className="row">
          <button className="btn btn-primary" disabled={!file || shaInvalid || invalidSource || progress !== null}>
            <ShieldCheck size={15} /> Ingest evidence
          </button>
          {progress !== null && progress < 1 && (
            <button type="button" className="btn" onClick={() => abortRef.current?.()}>
              Cancel upload
            </button>
          )}
        </div>
      </form>
    </Card>
  );
}

export default function EvidencePage() {
  const { caseId, evidence, requests } = useCase();
  const me = useMe();
  const latestDone = requests.data?.find((r) => r.status === "completed");
  const latest = useApi<EngineRequest>(latestDone ? `/engine/requests/${latestDone.id}` : null);
  const types = classifications(latest.data?.result);
  const [showUpload, setShowUpload] = useState(false);

  return (
    <div className="stack">
      <div className="row-between">
        <p className="muted">Evidence is immutable once ingested. Integrity is re-verified before every analysis; a mismatch quarantines the item.</p>
        <button className="btn btn-primary" onClick={() => setShowUpload((v) => !v)}>
          <Upload size={15} /> {showUpload ? "Hide upload" : "Add evidence"}
        </button>
      </div>
      {(showUpload || evidence.data?.length === 0) && <UploadPanel onSaved={() => { setShowUpload(true); evidence.reload(); }} onDone={() => { evidence.reload(); setShowUpload(false); }} />}
      <Card title="Evidence inventory" flush hint={latestDone ? "Content type from the latest completed investigation (classified by signature, never by file extension)" : "Run an investigation to classify items by content"}>
        <Async q={evidence}>
          {(items) =>
            items.length === 0 ? (
              <Empty icon={<HardDrive size={20} />} title="No evidence yet">
                Add the first item above. Keep your own acquisition hash handy: Ravnir can check it on upload.
              </Empty>
            ) : (
              <div className="table-wrap">
                <table className="table">
                  <thead>
                    <tr>
                      <th>File</th>
                      <th>Content type</th>
                      <th className="num">Size</th>
                      <th>SHA-256</th>
                      <th>Integrity state</th>
                      <th>Ingested</th>
                    </tr>
                  </thead>
                  <tbody>
                    {items.map((e) => (
                      <tr key={e.id}>
                        <td style={{ maxWidth: 280 }}>
                          <Link href={`/cases/${caseId}/evidence/${e.id}`} style={{ fontWeight: 600 }} className="truncate" title={e.original_filename}>
                            {e.original_filename}
                          </Link>
                          {e.source_description && <div className="small faint truncate">{e.source_description}</div>}
                        </td>
                        <td className="small">{types[e.id] ? evidenceTypeLabel(types[e.id]) : <span className="faint">Not classified yet</span>}</td>
                        <td className="num small">{bytes(e.size_bytes)}</td>
                        <td>
                          <Hash value={e.sha256} label="SHA-256" />
                        </td>
                        <td>
                          <StatusBadge value={e.state} label={e.state === "available" ? "Verified at ingest" : "Quarantined"} pulse={false} />
                        </td>
                        <td className="small muted">
                          <Time iso={e.uploaded_at} />
                          <div className="faint">{actor(e.uploaded_by, me)}</div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )
          }
        </Async>
      </Card>
    </div>
  );
}
