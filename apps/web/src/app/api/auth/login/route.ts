import { NextResponse, type NextRequest } from "next/server";
import { apiBase, cookieSecure, forwardedFor, SESSION_COOKIE } from "@/lib/server/config";
import { originAllowed } from "@/lib/server/origin";

export const dynamic = "force-dynamic";

/** Exchanges credentials for an API session. The bearer token is stored ONLY in an httpOnly, SameSite=Strict cookie. */
export async function POST(req: NextRequest) {
  if (!originAllowed(req)) {
    return NextResponse.json({ error: { code: "bad_origin", message: "request origin not allowed" } }, { status: 403 });
  }
  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: { code: "bad_request", message: "invalid JSON" } }, { status: 400 });
  }
  const b = body as { username?: unknown; password?: unknown };
  if (typeof b.username !== "string" || typeof b.password !== "string" || !b.username || !b.password) {
    return NextResponse.json({ error: { code: "validation_error", message: "username and password are required" } }, { status: 400 });
  }
  let r: Response;
  try {
    r = await fetch(`${apiBase()}/v1/auth/login`, {
      method: "POST",
      headers: forwardHeaders(req, { "Content-Type": "application/json" }),
      body: JSON.stringify({ username: b.username, password: b.password }),
      cache: "no-store",
    });
  } catch {
    return NextResponse.json({ error: { code: "api_unreachable", message: "the ARGUS API is not reachable" } }, { status: 502 });
  }
  const data = (await r.json().catch(() => ({}))) as { token?: string; expires_at?: string; user?: unknown; error?: unknown };
  if (!r.ok || !data.token) {
    const res = NextResponse.json(data.error ? { error: data.error } : { error: { code: "login_failed", message: "login failed" } }, { status: r.status || 401 });
    const retry = r.headers.get("retry-after");
    if (retry) res.headers.set("Retry-After", retry);
    return res;
  }
  const res = NextResponse.json({ user: data.user, expires_at: data.expires_at });
  res.cookies.set(SESSION_COOKIE, data.token, {
    httpOnly: true,
    secure: cookieSecure(),
    sameSite: "strict",
    path: "/",
    expires: data.expires_at ? new Date(data.expires_at) : undefined,
  });
  return res;
}

function forwardHeaders(req: NextRequest, extra: Record<string, string>): Record<string, string> {
  const h: Record<string, string> = { ...extra };
  const xff = forwardedFor(req.headers);
  if (xff) h["X-Forwarded-For"] = xff;
  return h;
}
