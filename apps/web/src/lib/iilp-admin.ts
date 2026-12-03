import { NextResponse } from "next/server";
import { auth } from "@/auth";

const ADMIN_ROLE = "infilink-admin";

export async function iilpAdminFetch(path: string, init: RequestInit = {}) {
  const session = await auth();
  const roles = (session?.user as unknown as { roles?: string[] } | undefined)?.roles ?? [];
  if (!session?.user || !roles.includes(ADMIN_ROLE)) {
    return NextResponse.json({ error: "Administrator role required." }, { status: 403 });
  }

  const base = process.env.IILP_GATEWAY_URL;
  const adminKey = process.env.IILP_ADMIN_KEY;
  if (!base || !adminKey || adminKey.length < 32) {
    return NextResponse.json({ error: "IILP administrator integration is not configured." }, { status: 503 });
  }

  let target: URL;
  try {
    target = new URL(path, base);
    if (target.protocol !== "https:" && target.hostname !== "127.0.0.1" && target.hostname !== "localhost") {
      return NextResponse.json({ error: "IILP gateway URL must use HTTPS." }, { status: 503 });
    }
  } catch {
    return NextResponse.json({ error: "IILP gateway URL is invalid." }, { status: 503 });
  }

  try {
    const upstream = await fetch(target, {
      ...init,
      cache: "no-store",
      headers: {
        accept: "application/json",
        ...(init.body ? { "content-type": "application/json" } : {}),
        authorization: `Bearer ${adminKey}`,
        ...init.headers
      },
      signal: AbortSignal.timeout(8000)
    });
    const payload = await upstream.json().catch(() => ({ error: "Gateway returned a non-JSON response." }));
    return NextResponse.json(payload, { status: upstream.status, headers: { "cache-control": "no-store" } });
  } catch {
    return NextResponse.json({ error: "IILP gateway is unavailable." }, { status: 502 });
  }
}

export function sameOriginRequest(request: Request) {
  const origin = request.headers.get("origin");
  if (!origin) return false;
  try {
    return new URL(origin).origin === new URL(request.url).origin;
  } catch {
    return false;
  }
}
