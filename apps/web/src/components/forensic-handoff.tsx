"use client";

import { useState } from "react";
import { slicePcap, captureLimit, digest } from "@/lib/pcap";
import { useCase } from "@/components/case-context";
import { Card } from "@/components/ui";
import { classifications, scopeEvidence } from "@/lib/engine";
import type { EngineRequest } from "@/lib/types";

function save(name: string, document: unknown) {
  download(
    name,
    new Blob([JSON.stringify(document, null, 2)], { type: "application/json" }),
  );
}
function download(name: string, blob: Blob) {
  const url = URL.createObjectURL(blob);
  const link = window.document.createElement("a");
  link.download = name;
  link.href = url;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function ForensicHandoff({ req }: { req: EngineRequest }) {
  const { caseId, evidence } = useCase();
  const types = classifications(req.result);
  const scope = new Set(scopeEvidence(req));
  const sources = (evidence.data || [])
    .filter(
      (ev) =>
        ev.case_id === caseId && scope.has(ev.id) && ev.state === "available",
    )
    .map((ev) => ({
      evidence_id: ev.id,
      filename: ev.original_filename,
      sha256: ev.sha256,
      size_bytes: ev.size_bytes,
      type: types[ev.id],
    }));
  const disks = sources.filter(
    (ev) => ev.type === "disk_image" || ev.type === "filesystem_image",
  );
  const captures = sources.filter((ev) => ev.type === "pcap");
  if (req.case_id !== caseId || (!disks.length && !captures.length))
    return null;
  const header = { case_id: caseId, request_id: req.id, format_version: 1 };
  return (
    <Card
      title="Forensic handoff"
      hint="Verify each local working copy against its SHA-256 before opening it in an operator-installed tool."
    >
      <div className="stack-sm">
        {!!disks.length && (
          <button
            className="btn"
            onClick={() =>
              save("autopsy-sources.json", { ...header, sources: disks })
            }
          >
            Autopsy · Download disk source list ({disks.length})
          </button>
        )}
        {captures.map((ev) => {
          const frames = new Set<number>();
          for (const obs of req.result?.observations || []) {
            if (
              obs.source?.agent !== "network.tshark.agent" ||
              !obs.basis?.some(
                (b) =>
                  b.evidence_id === ev.evidence_id && b.sha256 === ev.sha256,
              )
            )
              continue;
            const n = obs.data?.first_frame;
            if (
              typeof n === "number" &&
              Number.isInteger(n) &&
              n > 0 &&
              n <= 200000
            )
              frames.add(n);
          }
          const filter = Array.from(frames)
            .sort((a, b) => a - b)
            .map((n) => "frame.number == " + n)
            .join(" || ");
          return (
            <div key={ev.evidence_id} className="stack-sm">
              <strong className="break">{ev.filename}</strong>
              {filter ? (
                <code className="break">{filter}</code>
              ) : (
                <p>No cited frames. Specify original frame numbers manually.</p>
              )}
              <button
                className="btn"
                onClick={() =>
                  save("wireshark-reference.json", {
                    ...header,
                    source: ev,
                    display_filter: filter || null,
                  })
                }
              >
                Wireshark · Download capture reference
              </button>
              <PacketSlice
                key={req.id + ev.sha256}
                sha256={ev.sha256}
                frames={[...frames].sort((a, b) => a - b)}
                source={ev}
                header={header}
              />
            </div>
          );
        })}
      </div>
    </Card>
  );
}
function PacketSlice({
  sha256,
  frames,
  source,
  header,
}: {
  sha256: string;
  frames: number[];
  source: unknown;
  header: unknown;
}) {
  const [selection, setSelection] = useState(
    frames.length <= 256 ? frames.join(", ") : "",
  );
  const [file, setFile] = useState<File>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [ready, setReady] = useState<{
    blob: Blob;
    sha256: string;
    frames: number[];
  } | null>(null);
  function reset() {
    setError("");
    setReady(null);
  }
  async function prepare() {
    if (!file || busy) return;
    reset();
    setBusy(true);
    try {
      if (file.size > captureLimit)
        throw Error("Local capture exceeds 64 MiB.");
      const bytes = await file.arrayBuffer();
      if ((await digest(bytes)) !== sha256)
        throw Error(
          "SHA-256 mismatch. Choose a verified copy of this evidence.",
        );
      const slice = slicePcap(bytes, selection);
      setReady({
        ...slice,
        sha256: await digest(await slice.blob.arrayBuffer()),
      });
    } catch (e) {
      setError(
        e instanceof Error ? e.message : "Unable to read local capture.",
      );
    } finally {
      setBusy(false);
    }
  }
  return (
    <details>
      <summary>Prepare a local Wireshark slice</summary>
      <div className="stack-sm">
        <p>
          Classic PCAP 2.4 · up to 64 MiB and 200,000 frames. The copy stays in
          this browser. Selected packets include their original payloads. Keep
          exports in approved storage and record custody separately.
        </p>
        <label>
          Local capture copy
          <input
            className="input"
            type="file"
            disabled={busy}
            onChange={(e) => {
              reset();
              setFile(e.target.files?.[0]);
            }}
          />
        </label>
        <label>
          Original frame numbers
          <input
            className="input"
            value={selection}
            disabled={busy}
            maxLength={2048}
            placeholder="2, 7, 19"
            onChange={(e) => {
              reset();
              setSelection(e.target.value);
            }}
          />
        </label>
        <button
          type="button"
          className="btn"
          disabled={!file || !selection || busy}
          onClick={prepare}
        >
          Verify and prepare slice
        </button>
        {error && <p role="alert">{error}</p>}
        {ready && (
          <>
            <p className="break">
              Verified source · {ready.frames.length} packet(s) · slice SHA-256{" "}
              <code>{ready.sha256}</code>
            </p>
            <p>
              Frames are renumbered from 1 in the slice. Use this display filter
              on the original capture only.
            </p>
            <code className="break">
              {ready.frames.map((n) => "frame.number == " + n).join(" || ")}
            </code>
            <button
              className="btn"
              onClick={() =>
                download(
                  "slice-" + ready.sha256.slice(0, 12) + ".pcap",
                  ready.blob,
                )
              }
            >
              Download PCAP slice
            </button>
            <button
              className="btn"
              onClick={() =>
                save("slice-" + ready.sha256.slice(0, 12) + ".json", {
                  context: header,
                  source,
                  slice_sha256: ready.sha256,
                  original_display_filter: ready.frames
                    .map((n) => "frame.number == " + n)
                    .join(" || "),
                  frames: ready.frames.map((original, i) => ({
                    original,
                    slice: i + 1,
                  })),
                })
              }
            >
              Download slice manifest
            </button>
          </>
        )}
      </div>
    </details>
  );
}
