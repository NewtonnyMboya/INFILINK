import { NextResponse } from "next/server";

export const dynamic = "force-dynamic";

export async function GET() {
  const gatewayBase = process.env.IILP_GATEWAY_URL?.replace(/\/+$/, "");
  const issuer = process.env.AUTH_KEYCLOAK_ISSUER;

  let gateway: "not_configured" | "healthy" | "unavailable" = "not_configured";
  if (gatewayBase) {
    try {
      const healthUrl = new URL("/health", gatewayBase).toString();
      const response = await fetch(healthUrl, {
        method: "GET",
        cache: "no-store",
        signal: AbortSignal.timeout(4000)
      });
      gateway = response.ok ? "healthy" : "unavailable";
    } catch {
      gateway = "unavailable";
    }
  }

  const identity = issuer ? "configured" : "not_configured";
  const overall = gateway === "unavailable" ? "degraded" : "ok";

  return NextResponse.json({
    service: "infilink-web",
    status: overall,
    timestamp: new Date().toISOString(),
    integrations: {
      identity,
      iilp: gateway
    }
  }, { status: overall === "ok" ? 200 : 503 });
}
