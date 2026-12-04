import { NextResponse, type NextRequest } from "next/server";
import { apiBase, cookieSecure, SESSION_COOKIE } from "@/lib/server/config";
import { originAllowed } from "@/lib/server/origin";

export const dynamic = "force-dynamic";

/** Revokes the API session server-side, then clears the cookie (even if the API is unreachable). */
export async function POST(req: NextRequest) {
  if (!originAllowed(req)) {
    return NextResponse.json({ error: { code: "bad_origin", message: "request origin not allowed" } }, { status: 403 });
  }
  const token = req.cookies.get(SESSION_COOKIE)?.value;
  if (token) {
    await fetch(`${apiBase()}/v1/auth/logout`, { method: "POST", headers: { Authorization: `Bearer ${token}` }, cache: "no-store" }).catch(() => undefined);
  }
  const res = new NextResponse(null, { status: 204 });
  res.cookies.set(SESSION_COOKIE, "", { httpOnly: true, secure: cookieSecure(), sameSite: "strict", path: "/", maxAge: 0 });
  return res;
}
