import { auth } from "@/auth";
import { redirect } from "next/navigation";
import { BrowserWorkspace } from "@/components/browser/browser-workspace";

export const metadata = { title: "INFILINK Browser | Workspace" };

export default async function BrowserPage() {
  const authConfigured = Boolean(
    process.env.AUTH_SECRET &&
    process.env.AUTH_KEYCLOAK_ID &&
      process.env.AUTH_KEYCLOAK_ISSUER
  );
  const session = authConfigured ? await auth() : null;
  if (!session?.user) redirect("/login");
  return <BrowserWorkspace />;
}
