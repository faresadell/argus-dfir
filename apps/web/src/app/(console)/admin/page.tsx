import { redirect } from "next/navigation";

/** /admin has no screen of its own (it appears in breadcrumbs): send administrators to account management. */
export default function AdminIndex() {
  redirect("/admin/users");
}
