import { NextResponse } from "next/server";
import { iilpAdminFetch, sameOriginRequest } from "@/lib/iilp-admin";

export const dynamic = "force-dynamic";

export async function POST(request: Request, context: { params: Promise<{ gatewayId: string; action: string }> }) {
  if (!sameOriginRequest(request)) return NextResponse.json({ error: "Cross-origin request rejected." }, { status: 403 });
  const { gatewayId, action } = await context.params;
  if (!/^[a-zA-Z0-9][a-zA-Z0-9._-]{1,63}$/.test(gatewayId) || !["activate", "revoke"].includes(action)) {
    return NextResponse.json({ error: "Invalid federation peer action." }, { status: 400 });
  }
  return iilpAdminFetch(`/api/iilp/v1/federation/peers/${encodeURIComponent(gatewayId)}/${action}`, { method: "POST" });
}
