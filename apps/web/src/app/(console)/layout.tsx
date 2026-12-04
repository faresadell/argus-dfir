import { redirect } from "next/navigation";
import type { ReactNode } from "react";
import { Shell } from "@/components/shell";
import { currentUser } from "@/lib/server/session";
import { SessionProvider } from "@/lib/session";

export const dynamic = "force-dynamic";

/** Every console page requires a session that the API currently accepts (checked server-side on each navigation). */
export default async function ConsoleLayout({ children }: { children: ReactNode }) {
  const user = await currentUser();
  if (!user) redirect("/login");
  return (
    <SessionProvider user={user}>
      <Shell>{children}</Shell>
    </SessionProvider>
  );
}
