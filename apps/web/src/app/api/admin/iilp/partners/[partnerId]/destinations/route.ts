import { NextResponse } from "next/server";
import { iilpAdminFetch, sameOriginRequest } from "@/lib/iilp-admin";
export const dynamic = "force-dynamic";
const validId = (id: string) => /^[a-zA-Z0-9][a-zA-Z0-9._-]{1,63}$/.test(id);
export async function GET(_request: Request, context: { params: Promise<{ partnerId: string }> }) {
  const { partnerId } = await context.params;
  if (!validId(partnerId)) return NextResponse.json({ error: "Invalid partner ID." }, { status: 400 });
  return iilpAdminFetch(`/api/iilp/v1/partners/${encodeURIComponent(partnerId)}/destinations`);
}
export async function POST(request: Request, context: { params: Promise<{ partnerId: string }> }) {
  if (!sameOriginRequest(request)) return NextResponse.json({ error: "Cross-origin request rejected." }, { status: 403 });
  const { partnerId } = await context.params;
  if (!validId(partnerId)) return NextResponse.json({ error: "Invalid partner ID." }, { status: 400 });
  let body: unknown;
  try { body = await request.json(); } catch { return NextResponse.json({ error: "Invalid JSON body." }, { status: 400 }); }
  return iilpAdminFetch(`/api/iilp/v1/partners/${encodeURIComponent(partnerId)}/destinations`, { method: "POST", body: JSON.stringify(body) });
}
