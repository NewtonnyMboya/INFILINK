import { NextResponse } from "next/server";

export const dynamic = "force-dynamic";

export async function GET() {
  return NextResponse.json({
    service: "infilink-web",
    status: "ok",
    timestamp: new Date().toISOString(),
    integrations: {
      identity: Boolean(process.env.KEYCLOAK_ISSUER_URL && process.env.KEYCLOAK_CLIENT_ID),
      gateway: Boolean(process.env.IILP_GATEWAY_URL)
    }
  });
}
