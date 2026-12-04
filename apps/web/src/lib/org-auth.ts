import "server-only";
import { auth } from "@/auth";
import { query } from "@/lib/db";
export type OrgRole = "owner" | "admin" | "operator" | "member" | "viewer";
export async function currentSubject(): Promise<string | null> {
  const session = await auth();
  return session?.user?.id?.trim() || null;
}
export async function organizationAccess(id: string, allowed?: OrgRole[]) {
  const subject = await currentSubject();
  if (!subject) return null;
  const result = await query<{subject:string;role:OrgRole}>(
    "SELECT subject, role FROM org.organization_memberships WHERE organization_id=$1 AND subject=$2 AND status='active' LIMIT 1",
    [id, subject]
  );
  const row = result.rows[0];
  if (!row || (allowed && !allowed.includes(row.role))) return null;
  return { subject, role: row.role };
}
export function isUuid(value: string) {
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(value);
}
