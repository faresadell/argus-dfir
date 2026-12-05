import "server-only";

/**
 * Server-side configuration of the web console. Read from the environment at request time.
 *
 *   ARGUS_API_URL         base URL of the ARGUS API (default http://127.0.0.1:8000). Use https:// for any non-loopback API.
 *   ARGUS_COOKIE_SECURE   "0" only for local http development; the session cookie is Secure otherwise.
 *   ARGUS_PUBLIC_ORIGIN   optional comma list of origins the console is served from (e.g. https://argus.example.org);
 *                         state-changing requests from any other Origin are refused. Default: the request's own origin.
 *   ARGUS_TRUST_FORWARDED_FOR  "1" only when the console is reachable EXCLUSIVELY through a reverse proxy that appends the client
 *                         address to X-Forwarded-For. Otherwise any incoming X-Forwarded-For is dropped (a browser could forge it),
 *                         and the API sees the console's own address for every user.
 */
export const SESSION_COOKIE = "argus_session";

export function apiBase(): string {
  const raw = process.env.ARGUS_API_URL || "http://127.0.0.1:8000";
  const u = new URL(raw);
  if (u.protocol !== "https:" && !["127.0.0.1", "localhost", "::1", "[::1]"].includes(u.hostname) && process.env.ARGUS_ALLOW_PLAINTEXT_API !== "1") {
    throw new Error("ARGUS_API_URL must use https:// unless the API is on loopback (or ARGUS_ALLOW_PLAINTEXT_API=1 inside a private network)");
  }
  return raw.replace(/\/+$/, "");
}

export function cookieSecure(): boolean {
  return process.env.ARGUS_COOKIE_SECURE !== "0";
}

export function allowedOrigins(): string[] {
  return (process.env.ARGUS_PUBLIC_ORIGIN || "").split(",").map((s) => s.trim()).filter(Boolean);
}

/** The X-Forwarded-For value to pass to the API, or null. Client-supplied values are never trusted unless configured. */
export function forwardedFor(h: Headers): string | null {
  if (process.env.ARGUS_TRUST_FORWARDED_FOR !== "1") return null;
  return h.get("x-forwarded-for");
}
