import { NextResponse } from "next/server";
import { iilpAdminFetch, sameOriginRequest } from "@/lib/iilp-admin";

export const dynamic = "force-dynamic";

export async function GET() {
  return iilpAdminFetch("/api/iilp/v1/federation/peers");
}

export async function POST(request: Request) {
  if (!sameOriginRequest(request)) return NextResponse.json({ error: "Cross-origin request rejected." }, { status: 403 });
  let body: unknown;
  try { body = await request.json(); } catch { return NextResponse.json({ error: "Invalid JSON body." }, { status: 400 }); }
  return iilpAdminFetch("/api/iilp/v1/federation/peers", { method: "POST", body: JSON.stringify(body) });
}
