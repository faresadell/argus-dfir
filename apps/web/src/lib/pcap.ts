// Classic pcap 2.4 only. Preserve the original global header and entire packet records.
// Never interpret packet payloads, rewrite timestamps or silently omit malformed frames.
export const captureLimit = 64 * 1024 * 1024;

export function frameList(text: string): number[] {
  const fields = text.split(",");
  if (
    fields.length > 256 ||
    fields.some((v) => !/^[1-9]\d{0,5}$/.test(v.trim()) || Number(v) > 200000)
  )
    throw Error(
      "Choose up to 256 comma-separated frame numbers from 1 to 200000.",
    );
  return [...new Set(fields.map(Number))].sort((a, b) => a - b);
}

export function slicePcap(bytes: ArrayBuffer, text: string) {
  const frames = frameList(text);
  if (bytes.byteLength < 24 || bytes.byteLength > captureLimit)
    throw Error("Unsupported capture size.");
  const data = new DataView(bytes);
  const magic = data.getUint32(0);
  const little = magic === 0xd4c3b2a1 || magic === 0x4d3cb2a1;
  if (
    (!little && magic !== 0xa1b2c3d4 && magic !== 0xa1b23c4d) ||
    data.getUint16(4, little) !== 2 ||
    data.getUint16(6, little) !== 4
  )
    throw Error("A classic PCAP 2.4 file is required. PCAPNG is unsupported.");
  const snaplen = data.getUint32(16, little);
  const parts: ArrayBuffer[] = [bytes.slice(0, 24)];
  let frame = 0;
  for (let pos = 24; pos < bytes.byteLength;) {
    if (++frame > 200000) throw Error("Capture exceeds 200000 frames.");
    if (pos + 16 > bytes.byteLength) throw Error("Truncated packet header.");
    const length = data.getUint32(pos + 8, little);
    const end = pos + 16 + length;
    if (
      !snaplen ||
      length > snaplen ||
      length > data.getUint32(pos + 12, little) ||
      end > bytes.byteLength
    )
      throw Error("Invalid packet length.");
    if (frame === frames[parts.length - 1]) parts.push(bytes.slice(pos, end));
    pos = end;
  }
  if (parts.length !== frames.length + 1)
    throw Error("Requested frame is absent from the capture.");
  return {
    frames,
    blob: new Blob(parts, { type: "application/vnd.tcpdump.pcap" }),
  };
}

export async function digest(bytes: ArrayBuffer) {
  if (!globalThis.crypto?.subtle)
    throw Error("Use HTTPS or localhost for local integrity checks.");
  return Array.from(
    new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)),
    (b) => b.toString(16).padStart(2, "0"),
  ).join("");
}
