import { NextResponse } from "next/server";
import { iilpAdminFetch, sameOriginRequest } from "@/lib/iilp-admin";

export const dynamic = "force-dynamic";

export async function POST(request: Request, context: { params: Promise<{ partnerId: string }> }) {
  if (!sameOriginRequest(request)) return NextResponse.json({ error: "Cross-origin request rejected." }, { status: 403 });
  const { partnerId } = await context.params;
  if (!/^[a-zA-Z0-9][a-zA-Z0-9._-]{1,63}$/.test(partnerId)) return NextResponse.json({ error: "Invalid partner ID." }, { status: 400 });
  return iilpAdminFetch(`/api/iilp/v1/partners/${encodeURIComponent(partnerId)}/revoke`, { method: "POST" });
}
