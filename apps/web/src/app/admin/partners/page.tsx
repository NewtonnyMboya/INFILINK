import { redirect } from "next/navigation";
import { auth } from "@/auth";
import PartnerDashboard from "@/components/partner-dashboard";

export const dynamic = "force-dynamic";

export default async function PartnerManagementPage() {
  const session = await auth();
  if (!session?.user) redirect("/login");
  const roles = (session.user as typeof session.user & { roles?: string[] }).roles ?? [];
  if (!roles.includes("infilink-admin")) redirect("/");
  return <PartnerDashboard />;
}
