import { createHash, randomBytes } from "node:crypto";
import { NextResponse } from "next/server";
import { withTransaction } from "@/lib/db";
import { currentSubject, isUuid, organizationAccess } from "@/lib/org-auth";
export const runtime = "nodejs";
const roles = ["admin", "operator", "member", "viewer"] as const;
export async function POST(request: Request, context: { params: Promise<{ organizationId: string }> }) {
  const { organizationId } = await context.params;
  if (!isUuid(organizationId)) return NextResponse.json({ error: "Invalid organization ID" }, { status: 400 });
  if (!await currentSubject()) return NextResponse.json({ error: "Authentication required" }, { status: 401 });
  const access = await organizationAccess(organizationId, ["owner", "admin"]);
  if (!access) return NextResponse.json({ error: "Owner or administrator access required" }, { status: 403 });
  let body: unknown; try { body = await request.json(); } catch { return NextResponse.json({ error: "Invalid JSON body" }, { status: 400 }); }
  const input = body as { email?: unknown; role?: unknown };
  const email = typeof input.email === "string" ? input.email.trim().toLowerCase() : "";
  if (email.length > 320 || !/^[^@ ]+@[^@ ]+[.][^@ .]+$/.test(email)) return NextResponse.json({ error: "Valid email required" }, { status: 400 });
  if (!(roles as readonly unknown[]).includes(input.role)) return NextResponse.json({ error: "Invalid invitation role" }, { status: 400 });
  if (access.role === "admin" && input.role === "admin") return NextResponse.json({ error: "Administrators cannot invite administrators" }, { status: 403 });
  const token = randomBytes(32).toString("base64url");
  const hash = createHash("sha256").update(token).digest("hex");
  try {
    const invitation = await withTransaction(async client => {
      const inserted = await client.query(`INSERT INTO org.organization_invitations(organization_id, email, role, token_hash, invited_by_subject, expires_at)
        VALUES($1, $2, $3, $4, $5, now() + interval '7 days') RETURNING id, email, role, expires_at`, [organizationId, email, input.role, hash, access.subject]);
      await client.query("INSERT INTO org.organization_audit_events(organization_id, actor_subject, action, details) VALUES($1, $2, 'invitation.created', jsonb_build_object('email', $3, 'role', $4, 'invitation_id', $5))", [organizationId, access.subject, email, input.role, inserted.rows[0].id]);
      return inserted.rows[0];
    });
    return NextResponse.json({ invitation, token, delivery: "not_configured" }, { status: 201 });
  } catch (error) {
    console.error("Invitation creation failed", (error as { code?: string }).code ?? "database_error");
    return NextResponse.json({ error: "Unable to create invitation" }, { status: 500 });
  }
}
