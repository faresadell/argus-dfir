import "server-only";
import { cookies } from "next/headers";
import type { NextResponse } from "next/server";
import { apiBase, cookieSecure, SESSION_COOKIE } from "./config";
import type { User } from "@/lib/types";

/** The bearer token of the current browser session (httpOnly cookie), or null. Never exposed to client code. */
export async function sessionToken(): Promise<string | null> {
  const jar = await cookies();
  const v = jar.get(SESSION_COOKIE)?.value;
  return v && /^[A-Za-z0-9_\-.~+/=]{16,512}$/.test(v) ? v : null;
}

/** Resolves the signed-in user server-side (the API decides; the cookie alone proves nothing). */
export async function currentUser(): Promise<User | null> {
  const token = await sessionToken();
  if (!token) return null;
  try {
    const r = await fetch(`${apiBase()}/v1/auth/session`, {
      headers: { Authorization: `Bearer ${token}` },
      cache: "no-store",
    });
    if (!r.ok) return null;
    return (await r.json()) as User;
  } catch {
    return null;
  }
}

/** Puts an API session token into the httpOnly, SameSite=Strict cookie. The only place a token is handed to the browser. */
export function setSessionCookie(res: NextResponse, token: string, expiresAt?: string): void {
  res.cookies.set(SESSION_COOKIE, token, {
    httpOnly: true,
    secure: cookieSecure(),
    sameSite: "strict",
    path: "/",
    expires: expiresAt ? new Date(expiresAt) : undefined,
  });
}
