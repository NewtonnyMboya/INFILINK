import { createHash } from "node:crypto";
import { NextResponse } from "next/server";
import { auth } from "@/auth";
import { withTransaction } from "@/lib/db";

export const runtime = "nodejs";

export async function POST(request: Request) {
  const session = await auth();
  const subject = session?.user?.id?.trim();
  const email = session?.user?.email?.trim().toLowerCase();
  if (!subject) return NextResponse.json({ error: "Authentication required" }, { status: 401 });
  if (!email) return NextResponse.json({ error: "Your identity provider did not supply a verified email address" }, { status: 403 });

  let body: unknown;
  try { body = await request.json(); } catch { return NextResponse.json({ error: "Invalid JSON body" }, { status: 400 }); }
  const token = (body as { token?: unknown })?.token;
  if (typeof token !== "string" || token.length < 32 || token.length > 256) {
    return NextResponse.json({ error: "Invalid invitation token" }, { status: 400 });
  }
  const tokenHash = createHash("sha256").update(token).digest("hex");

  try {
    const outcome = await withTransaction(async (client) => {
      const found = await client.query(
        `SELECT i.id, i.organization_id, i.email, i.role, i.expires_at, i.accepted_at, i.revoked_at,
                o.name AS organization_name, o.slug, o.status AS organization_status
           FROM org.organization_invitations i
           JOIN org.organizations o ON o.id = i.organization_id
          WHERE i.token_hash = $1
          FOR UPDATE OF i`,
        [tokenHash]
      );
      const invitation = found.rows[0] as {
        id: string; organization_id: string; email: string; role: string; expires_at: Date;
        accepted_at: Date | null; revoked_at: Date | null; organization_name: string;
        slug: string; organization_status: string;
      } | undefined;
      if (!invitation) return { kind: "invalid" as const };
      if (invitation.accepted_at) return { kind: "used" as const };
      if (invitation.revoked_at) return { kind: "revoked" as const };
      if (new Date(invitation.expires_at).getTime() <= Date.now()) return { kind: "expired" as const };
      if (invitation.organization_status !== "active") return { kind: "organization_unavailable" as const };
      if (invitation.email.trim().toLowerCase() !== email) return { kind: "email_mismatch" as const };

      const existing = await client.query(
        "SELECT id FROM org.organization_memberships WHERE organization_id = $1 AND subject = $2 FOR UPDATE",
        [invitation.organization_id, subject]
      );
      if (existing.rowCount) return { kind: "already_member" as const };

      const member = await client.query(
        `INSERT INTO org.organization_memberships
           (organization_id, subject, email, display_name, role, status)
         VALUES ($1, $2, $3, $4, $5, 'active')
         RETURNING id, role, status`,
        [invitation.organization_id, subject, email, session?.user?.name ?? null, invitation.role]
      );
      await client.query(
        "UPDATE org.organization_invitations SET accepted_at = now() WHERE id = $1",
        [invitation.id]
      );
      await client.query(
        `INSERT INTO org.organization_audit_events
           (organization_id, actor_subject, action, target_subject, details)
         VALUES ($1, $2, 'invitation.accepted', $2, jsonb_build_object('invitation_id', $3, 'role', $4))`,
        [invitation.organization_id, subject, invitation.id, invitation.role]
      );
      return {
        kind: "accepted" as const,
        organization: { id: invitation.organization_id, name: invitation.organization_name, slug: invitation.slug },
        membership: member.rows[0]
      };
    });

    if (outcome.kind === "invalid") return NextResponse.json({ error: "Invitation not found" }, { status: 404 });
    if (outcome.kind === "used") return NextResponse.json({ error: "Invitation has already been accepted" }, { status: 409 });
    if (outcome.kind === "revoked") return NextResponse.json({ error: "Invitation has been revoked" }, { status: 410 });
    if (outcome.kind === "expired") return NextResponse.json({ error: "Invitation has expired" }, { status: 410 });
    if (outcome.kind === "organization_unavailable") return NextResponse.json({ error: "Organization is not accepting invitations" }, { status: 409 });
    if (outcome.kind === "email_mismatch") return NextResponse.json({ error: "Sign in with the email address that received this invitation" }, { status: 403 });
    if (outcome.kind === "already_member") return NextResponse.json({ error: "You are already a member of this organization" }, { status: 409 });
    return NextResponse.json(outcome);
  } catch (error) {
    console.error("Invitation acceptance failed", (error as { code?: string })?.code ?? "database_error");
    return NextResponse.json({ error: "Unable to accept invitation" }, { status: 500 });
  }
}
