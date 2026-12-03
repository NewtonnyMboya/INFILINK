import { NextResponse } from "next/server";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type RouteContext = { params: Promise<{ name: string }> };

function response(body: Record<string, unknown>, status: number) {
  return NextResponse.json(body, {
    status,
    headers: {
      "Cache-Control": "no-store, max-age=0",
      "Pragma": "no-cache",
      "X-Content-Type-Options": "nosniff"
    }
  });
}

export async function GET(_request: Request, context: RouteContext) {
  const enabled = ["1", "true", "yes"].includes(
    (process.env.IILP_BROWSER_RESOLUTION_ENABLED ?? "false").toLowerCase()
  );
  if (!enabled) return response({ error: "IILP browser resolution is disabled." }, 503);

  const { name } = await context.params;
  const canonicalName = name.toLowerCase();
  if (!/^[a-z0-9][a-z0-9._-]{0,62}$/.test(canonicalName)) {
    return response({ error: "Invalid IILP name." }, 400);
  }

  const configuredBase = process.env.IILP_GATEWAY_URL;
  if (!configuredBase) return response({ error: "IILP resolver is not configured." }, 503);

  let gateway: URL;
  try {
    gateway = new URL(configuredBase);
    if (
      gateway.protocol !== "https:" ||
      (gateway.port && gateway.port !== "443") ||
      gateway.username ||
      gateway.password ||
      gateway.search ||
      gateway.hash
    ) throw new Error("Invalid gateway URL");
  } catch {
    return response({ error: "IILP resolver configuration is invalid." }, 503);
  }

  const basePath = gateway.pathname.replace(/\/$/, "");
  const target = new URL(
    `${basePath}/resolve/${encodeURIComponent(canonicalName)}`,
    gateway.origin
  );

  try {
    const upstream = await fetch(target, {
      method: "GET",
      cache: "no-store",
      redirect: "error",
      signal: AbortSignal.timeout(4500),
      headers: { Accept: "application/json" }
    });

    if (upstream.status === 404) return response({ error: "IILP name not found." }, 404);
    if (upstream.status === 503) return response({ error: "IILP resolver is unavailable." }, 503);
    if (!upstream.ok) return response({ error: "IILP resolution failed." }, 502);

    const data: unknown = await upstream.json();
    if (
      !data ||
      typeof data !== "object" ||
      !("status" in data) ||
      !("canonical" in data) ||
      !("destination" in data) ||
      data.status !== "resolved" ||
      data.canonical !== canonicalName ||
      typeof data.destination !== "string"
    ) {
      return response({ error: "IILP resolver returned an invalid response." }, 502);
    }

    return response({
      status: "resolved",
      canonical: data.canonical,
      destination: data.destination
    }, 200);
  } catch {
    return response({ error: "IILP resolver request failed or timed out." }, 502);
  }
}
