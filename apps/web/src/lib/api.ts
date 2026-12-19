"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import type { ApiErrorBody } from "./types";

/** Error raised for any non-2xx answer. `code` is the API's machine code (e.g. access_denied, validation_error). */
export class ApiError extends Error {
  constructor(public status: number, public code: string, message: string, public requestId?: string) {
    super(message);
  }
}

const BASE = "/api/v1";

async function parse<T>(r: Response): Promise<T> {
  if (r.status === 204) return undefined as T;
  const ct = r.headers.get("content-type") || "";
  if (!r.ok) {
    let body: Partial<ApiErrorBody> = {};
    if (ct.includes("json")) body = await r.json().catch(() => ({}));
    const e = body.error;
    if (r.status === 401 && typeof window !== "undefined" && !window.location.pathname.startsWith("/login")) {
      window.location.assign(`/login?next=${encodeURIComponent(window.location.pathname)}`);
    }
    throw new ApiError(r.status, e?.code || `http_${r.status}`, e?.message || r.statusText || "request failed", e?.request_id);
  }
  if (ct.includes("json")) return (await r.json()) as T;
  return (await r.text()) as unknown as T;
}

function qs(params?: Record<string, string | number | boolean | undefined | null>): string {
  if (!params) return "";
  const u = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== null && v !== "") u.set(k, String(v));
  const s = u.toString();
  return s ? `?${s}` : "";
}

export const api = {
  url(path: string, params?: Record<string, string | number | boolean | undefined | null>) {
    return `${BASE}${path}${qs(params)}`;
  },
  async get<T>(path: string, params?: Record<string, string | number | boolean | undefined | null>): Promise<T> {
    return parse<T>(await fetch(api.url(path, params), { credentials: "same-origin", cache: "no-store" }));
  },
  async post<T>(path: string, body?: unknown): Promise<T> {
    return parse<T>(
      await fetch(`${BASE}${path}`, {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body ?? {}),
      }),
    );
  },
  async del<T>(path: string): Promise<T> {
    return parse<T>(await fetch(`${BASE}${path}`, { method: "DELETE", credentials: "same-origin" }));
  },
  async text(path: string, params?: Record<string, string>): Promise<string> {
    const r = await fetch(api.url(path, params), { credentials: "same-origin", cache: "no-store" });
    if (!r.ok) await parse(r);
    return r.text();
  },
};

/**
 * Evidence upload with progress. The body is sent as application/octet-stream exactly as the API expects; the server hashes it
 * while streaming. XHR is used because fetch() has no upload progress events.
 */
export function uploadEvidence(
  caseId: string,
  file: File,
  meta: { source_description?: string; declared_sha256?: string; triage?: "full" },
  onProgress: (fraction: number) => void,
): { promise: Promise<unknown>; abort: () => void } {
  const xhr = new XMLHttpRequest();
  const promise = new Promise<unknown>((resolve, reject) => {
    xhr.open("POST", api.url(`/cases/${caseId}/evidence`, { filename: file.name, ...meta }));
    xhr.setRequestHeader("Content-Type", "application/octet-stream");
    xhr.upload.onprogress = (e) => e.lengthComputable && onProgress(e.loaded / e.total);
    xhr.onload = () => {
      let body: unknown = null;
      try {
        body = JSON.parse(xhr.responseText);
      } catch {
        /* empty */
      }
      if (xhr.status >= 200 && xhr.status < 300) resolve(body);
      else {
        const e = (body as ApiErrorBody | null)?.error;
        reject(new ApiError(xhr.status, e?.code || `http_${xhr.status}`, e?.message || "upload failed", e?.request_id));
      }
    };
    xhr.onerror = () => reject(new ApiError(0, "network_error", "network error during upload"));
    xhr.onabort = () => reject(new ApiError(0, "aborted", "upload cancelled"));
    xhr.send(file);
  });
  return { promise, abort: () => xhr.abort() };
}

export interface Query<T> {
  data: T | undefined;
  error: ApiError | undefined;
  loading: boolean;
  reload: () => void;
}

/** Fetches `path` (null = skip). Optional polling while `poll(data)` returns true. */
export function useApi<T>(
  path: string | null,
  params?: Record<string, string | number | boolean | undefined | null>,
  opts?: { poll?: (d: T | undefined) => boolean; intervalMs?: number },
): Query<T> {
  const [data, setData] = useState<T>();
  const [error, setError] = useState<ApiError>();
  const [loading, setLoading] = useState<boolean>(!!path);
  const [tick, setTick] = useState(0);
  const key = path ? api.url(path, params) : null;
  const pollRef = useRef(opts?.poll);
  pollRef.current = opts?.poll;

  useEffect(() => {
    if (!key) {
      setLoading(false);
      return;
    }
    let alive = true;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const run = async (first: boolean) => {
      if (first) setLoading(true);
      try {
        const r = await fetch(key, { credentials: "same-origin", cache: "no-store" });
        const d = await parse<T>(r);
        if (!alive) return;
        setData(d);
        setError(undefined);
        if (pollRef.current?.(d)) timer = setTimeout(() => run(false), opts?.intervalMs ?? 2000);
      } catch (e) {
        if (!alive) return;
        setError(e instanceof ApiError ? e : new ApiError(0, "network_error", String(e)));
      } finally {
        if (alive && first) setLoading(false);
      }
    };
    void run(true);
    return () => {
      alive = false;
      if (timer) clearTimeout(timer);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key, tick]);

  const reload = useCallback(() => setTick((t) => t + 1), []);
  return { data, error, loading, reload };
}
