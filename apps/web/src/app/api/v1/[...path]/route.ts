import { NextResponse, type NextRequest } from "next/server";
import { apiBase, cookieSecure, forwardedFor, SESSION_COOKIE } from "@/lib/server/config";
import { originAllowed } from "@/lib/server/origin";

export const dynamic = "force-dynamic";

/**
 * Same-origin proxy to the ARGUS API (`/api/v1/...` -> `<ARGUS_API_URL>/v1/...`).
 *  - Adds the bearer token from the httpOnly session cookie; browser code never sees it.
 *  - Refuses state-changing requests from a foreign Origin (CSRF defence in depth on top of SameSite=Strict).
 *  - Forwards only an allowlist of request/response headers; evidence uploads are streamed, never buffered.
 *  - Authorization is decided by the API (roles, case membership); this layer adds no privileges.
 */
const SEGMENT = /^[A-Za-z0-9._:\-]{1,200}$/;
const REQ_HEADERS = ["content-type", "content-length", "accept"];
const RES_HEADERS = ["content-type", "content-disposition", "retry-after", "x-report-sha256", "x-content-sha256-of-record", "www-authenticate"];

/** API operations whose response carries a session token. They go through dedicated routes that put the token into the httpOnly
 *  cookie (/api/auth/login, /auth/oidc/callback); through this proxy the token would reach browser JavaScript. */
const TOKEN_ISSUING = new Set(["auth/login", "auth/oidc/callback"]);

async function handle(req: NextRequest, ctx: { params: Promise<{ path: string[] }> }): Promise<Response> {
  const { path } = await ctx.params;
  if (!path.length || path.some((p) => !SEGMENT.test(p) || p === "." || p === "..")) {
    return err(400, "bad_path", "invalid API path");
  }
  if (TOKEN_ISSUING.has(path.join("/").toLowerCase())) {
    return err(404, "not_found", "use the console's sign-in routes");
  }
  if (req.method !== "GET" && !originAllowed(req)) {
    return err(403, "bad_origin", "request origin not allowed");
  }
  const token = req.cookies.get(SESSION_COOKIE)?.value;
  const url = `${apiBase()}/v1/${path.map(encodeURIComponent).join("/")}${req.nextUrl.search}`;
  const headers = new Headers();
  for (const h of REQ_HEADERS) {
    const v = req.headers.get(h);
    if (v) headers.set(h, v);
  }
  if (token) headers.set("Authorization", `Bearer ${token}`);
  const xff = forwardedFor(req.headers);
  if (xff) headers.set("X-Forwarded-For", xff);

  const init: RequestInit & { duplex?: "half" } = { method: req.method, headers, cache: "no-store", redirect: "manual" };
  if (req.method !== "GET" && req.method !== "HEAD" && req.body) {
    init.body = req.body;
    init.duplex = "half"; // stream uploads (evidence can be large)
  }
  let upstream: Response;
  try {
    upstream = await fetch(url, init);
  } catch {
    return err(502, "api_unreachable", "the ARGUS API is not reachable");
  }
  const out = new Headers({ "Cache-Control": "no-store" });
  for (const h of RES_HEADERS) {
    const v = upstream.headers.get(h);
    if (v) out.set(h, v);
  }
  const res = new NextResponse(upstream.body, { status: upstream.status, headers: out });
  if (upstream.status === 401 && token) {
    // The API no longer accepts this session (expired, revoked, password changed): drop the stale cookie.
    res.cookies.set(SESSION_COOKIE, "", { httpOnly: true, secure: cookieSecure(), sameSite: "strict", path: "/", maxAge: 0 });
  }
  return res;
}

function err(status: number, code: string, message: string) {
  return NextResponse.json({ error: { code, message } }, { status, headers: { "Cache-Control": "no-store" } });
}

export { handle as GET, handle as POST, handle as DELETE };
