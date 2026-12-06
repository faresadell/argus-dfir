import { NextResponse, type NextRequest } from "next/server";
import { apiBase, cookieSecure, forwardedFor } from "@/lib/server/config";

export const dynamic = "force-dynamic";

const OIDC_STATE_COOKIE = "argus_oidc_state";

/**
 * Starts single sign-on: the API stores state, nonce and PKCE verifier and returns the provider URL. The state is also kept in a short-lived
 * httpOnly cookie, and the callback refuses a state that this browser did not start (login CSRF). SameSite=Lax is required here: the
 * provider's redirect back is a cross-site top-level navigation, and a Strict cookie would not be sent with it.
 */
export async function GET(req: NextRequest) {
  const headers: Record<string, string> = {};
  const xff = forwardedFor(req.headers);
  if (xff) headers["X-Forwarded-For"] = xff;
  let r: Response;
  try {
    r = await fetch(`${apiBase()}/v1/auth/oidc/start`, { method: "POST", headers, cache: "no-store" });
  } catch {
    return NextResponse.redirect(new URL("/login?sso_error=unreachable", req.url));
  }
  const data = (await r.json().catch(() => ({}))) as { authorization_url?: string };
  let state: string | null = null;
  try {
    state = data.authorization_url ? new URL(data.authorization_url).searchParams.get("state") : null;
  } catch {
    state = null;
  }
  if (!r.ok || !data.authorization_url || !state) {
    return NextResponse.redirect(new URL(`/login?sso_error=${r.status === 429 ? "rate" : "unavailable"}`, req.url));
  }
  const res = NextResponse.redirect(data.authorization_url);
  res.cookies.set(OIDC_STATE_COOKIE, state, { httpOnly: true, secure: cookieSecure(), sameSite: "lax", path: "/auth/oidc", maxAge: 600 });
  res.headers.set("Cache-Control", "no-store");
  return res;
}
