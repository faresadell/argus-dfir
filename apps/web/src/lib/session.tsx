"use client";

import { createContext, useContext, type ReactNode } from "react";
import type { User } from "./types";

const SessionCtx = createContext<User | null>(null);

export function SessionProvider({ user, children }: { user: User; children: ReactNode }) {
  return <SessionCtx.Provider value={user}>{children}</SessionCtx.Provider>;
}

/** The signed-in user (resolved server-side by the API on every page load). */
export function useMe(): User {
  const u = useContext(SessionCtx);
  if (!u) throw new Error("useMe outside SessionProvider");
  return u;
}

export function isAdmin(u: User): boolean {
  return u.roles.includes("admin");
}

export function isExaminer(u: User): boolean {
  return u.roles.includes("examiner");
}
