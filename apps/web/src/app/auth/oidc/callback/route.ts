import { NextResponse, type NextRequest } from "next/server";
import { apiBase, cookieSecure, forwardedFor } from "@/lib/server/config";
import { setSessionCookie } from "@/lib/server/session";

export const dynamic = "force-dynamic";

const STATE_COOKIE = "argus_oidc_state";

function fail(req: NextRequest, reason: string, message?: string) {
  const u = new URL("/login", req.url);
  u.searchParams.set("sso_error", reason);
  if (message) u.searchParams.set("sso_message", message.slice(0, 200));
  const res = NextResponse.redirect(u);
  res.cookies.set(STATE_COOKIE, "", { httpOnly: true, secure: cookieSecure(), sameSite: "lax", path: "/auth/oidc", maxAge: 0 });
  return res;
}

/** The provider redirects here (ARGUS_OIDC_REDIRECT_URI). The API verifies everything; this route only moves the token into the cookie. */
export async function GET(req: NextRequest) {
  const q = req.nextUrl.searchParams;
  if (q.get("error")) return fail(req, "provider", (q.get("error_description") || q.get("error") || "").replace(/[^\x20-\x7e]/g, ""));
  const code = q.get("code");
  const state = q.get("state");
  const expected = req.cookies.get(STATE_COOKIE)?.value;
  if (!code || !state || code.length > 2048 || state.length > 256) return fail(req, "invalid");
  if (!expected || expected !== state) return fail(req, "state");          // a sign-in this browser did not start
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  const xff = forwardedFor(req.headers);
  if (xff) headers["X-Forwarded-For"] = xff;
  let r: Response;
  try {
    r = await fetch(`${apiBase()}/v1/auth/oidc/callback`, { method: "POST", headers, body: JSON.stringify({ code, state }), cache: "no-store" });
  } catch {
    return fail(req, "unreachable");
  }
  const data = (await r.json().catch(() => ({}))) as { token?: string; expires_at?: string; error?: { message?: string } };
  if (!r.ok || !data.token) return fail(req, "refused", data.error?.message);
  // A same-origin page navigates on: after a cross-site redirect chain the browser would not send the new SameSite=Strict cookie.
  const html = '<!doctype html><meta charset="utf-8"><meta http-equiv="refresh" content="0;url=/"><title>Signed in</title>' +
    '<p>Signed in. <a href="/">Continue to ARGUS</a></p>';
  const res = new NextResponse(html, { status: 200, headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" } });
  setSessionCookie(res, data.token, data.expires_at);
  res.cookies.set(STATE_COOKIE, "", { httpOnly: true, secure: cookieSecure(), sameSite: "lax", path: "/auth/oidc", maxAge: 0 });
  return res;
}
