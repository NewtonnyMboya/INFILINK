import { NextResponse } from "next/server";
import { withTransaction } from "@/lib/db";
import { currentSubject, isUuid, organizationAccess, type OrgRole } from "@/lib/org-auth";
export const runtime = "nodejs";
const roles = ["admin", "operator", "member", "viewer"] as const;
export async function PATCH(request: Request, context: { params: Promise<{ organizationId: string; membershipId: string }> }) {
  const { organizationId, membershipId } = await context.params;
  if (!isUuid(organizationId) || !isUuid(membershipId)) return NextResponse.json({ error: "Invalid resource ID" }, { status: 400 });
  if (!await currentSubject()) return NextResponse.json({ error: "Authentication required" }, { status: 401 });
  const access = await organizationAccess(organizationId, ["owner", "admin"]);
  if (!access) return NextResponse.json({ error: "Owner or administrator access required" }, { status: 403 });
  let body: unknown; try { body = await request.json(); } catch { return NextResponse.json({ error: "Invalid JSON body" }, { status: 400 }); }
  const input = body as { role?: unknown; status?: unknown };
  if (input.role !== undefined && !(roles as readonly unknown[]).includes(input.role)) return NextResponse.json({ error: "Invalid role" }, { status: 400 });
  if (input.status !== undefined && !["active", "suspended"].includes(String(input.status))) return NextResponse.json({ error: "Invalid status" }, { status: 400 });
  if (input.role === undefined && input.status === undefined) return NextResponse.json({ error: "No changes supplied" }, { status: 400 });
  if (access.role === "admin" && input.role === "admin") return NextResponse.json({ error: "Administrators cannot grant admin access" }, { status: 403 });
  try {
    const result = await withTransaction(async client => {
      const found = await client.query("SELECT subject, role, status FROM org.organization_memberships WHERE id = $1 AND organization_id = $2 FOR UPDATE", [membershipId, organizationId]);
      const target = found.rows[0] as { subject: string; role: OrgRole; status: string } | undefined;
      if (!target) return { kind: "missing" as const };
      if (target.role === "owner") return { kind: "owner" as const };
      if (access.role === "admin" && target.role === "admin") return { kind: "forbidden" as const };
      const role = (input.role ?? target.role) as OrgRole; const status = (input.status ?? target.status) as string;
      const changed = await client.query("UPDATE org.organization_memberships SET role = $1, status = $2, updated_at = now() WHERE id = $3 AND organization_id = $4 RETURNING id, display_name, role, status", [role, status, membershipId, organizationId]);
      await client.query("INSERT INTO org.organization_audit_events(organization_id, actor_subject, action, target_subject, details) VALUES($1, $2, 'membership.updated', $3, jsonb_build_object('role', $4, 'status', $5))", [organizationId, access.subject, target.subject, role, status]);
      return { kind: "updated" as const, member: changed.rows[0] };
    });
    if (result.kind === "missing") return NextResponse.json({ error: "Membership not found" }, { status: 404 });
    if (result.kind === "owner") return NextResponse.json({ error: "Owner membership is protected" }, { status: 409 });
    if (result.kind === "forbidden") return NextResponse.json({ error: "Administrators cannot modify another administrator" }, { status: 403 });
    return NextResponse.json({ member: result.member });
  } catch (error) {
    console.error("Membership update failed", (error as { code?: string }).code ?? "database_error");
    return NextResponse.json({ error: "Unable to update membership" }, { status: 500 });
  }
}
