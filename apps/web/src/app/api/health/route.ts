import { NextResponse } from "next/server";
import { apiBase } from "@/lib/server/config";

export const dynamic = "force-dynamic";

/** Liveness of the web console itself plus the API's liveness and readiness, checked server-side. No authentication, no data. */
export async function GET() {
  const probe = async (path: string) => {
    const t0 = Date.now();
    try {
      const r = await fetch(`${apiBase()}${path}`, { cache: "no-store", signal: AbortSignal.timeout(4000) });
      return { ok: r.ok, status: r.status, ms: Date.now() - t0 };
    } catch {
      return { ok: false, status: 0, ms: Date.now() - t0 };
    }
  };
  const [live, ready] = await Promise.all([probe("/healthz"), probe("/readyz")]);
  return NextResponse.json(
    { web: { ok: true, version: process.env.npm_package_version || "0.1.0", node: process.version }, api: { live, ready } },
    { status: live.ok && ready.ok ? 200 : 503, headers: { "Cache-Control": "no-store" } },
  );
}
