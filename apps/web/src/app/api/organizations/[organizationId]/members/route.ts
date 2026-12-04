import { NextResponse } from "next/server";
import { query } from "@/lib/db";
import { currentSubject, isUuid, organizationAccess } from "@/lib/org-auth";
export const runtime = "nodejs";
export async function GET(_request: Request, context: { params: Promise<{ organizationId: string }> }) {
  const { organizationId } = await context.params;
  if (!isUuid(organizationId)) return NextResponse.json({ error: "Invalid organization ID" }, { status: 400 });
  if (!await currentSubject()) return NextResponse.json({ error: "Authentication required" }, { status: 401 });
  const access = await organizationAccess(organizationId);
  if (!access) return NextResponse.json({ error: "Organization access denied" }, { status: 403 });
  const result = await query(`SELECT id, display_name, role, status, created_at FROM org.organization_memberships
    WHERE organization_id = $1 AND status <> 'invited'
    ORDER BY CASE role WHEN 'owner' THEN 0 WHEN 'admin' THEN 1 WHEN 'operator' THEN 2 WHEN 'member' THEN 3 ELSE 4 END, created_at`, [organizationId]);
  return NextResponse.json({ members: result.rows, viewerRole: access.role });
}
