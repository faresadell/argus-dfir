import "server-only";
import type { NextRequest } from "next/server";
import { allowedOrigins } from "./config";

/**
 * CSRF defence in depth (the cookie is already SameSite=Strict): a state-changing request must carry an Origin header equal to the
 * console's own origin (or one listed in ARGUS_PUBLIC_ORIGIN). Requests without an Origin are refused.
 */
export function originAllowed(req: NextRequest): boolean {
  const origin = req.headers.get("origin");
  if (!origin) return false;
  const allowed = allowedOrigins();
  if (allowed.length) return allowed.includes(origin);
  const host = req.headers.get("x-forwarded-host") || req.headers.get("host");
  if (!host) return false;
  try {
    return new URL(origin).host === host;
  } catch {
    return false;
  }
}
