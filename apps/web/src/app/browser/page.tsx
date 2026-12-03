import { auth } from "@/auth";
import { redirect } from "next/navigation";
import { BrowserWorkspace } from "@/components/browser/browser-workspace";

export const metadata = { title: "INFILINK Browser | Workspace" };

export default async function BrowserPage() {
  const session = await auth();
  if (!session?.user) redirect("/login");
  return <BrowserWorkspace />;
}
