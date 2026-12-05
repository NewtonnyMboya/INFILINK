import { NextResponse } from "next/server";
import { auth } from "@/auth";
import { readFile } from "node:fs/promises";

export const dynamic = "force-dynamic";

const probes = [
  { id: "web", name: "INFILINK Web Control Plane", detail: "Next.js operator dashboard", url: "http://127.0.0.1:3000/api/health" },
  { id: "api", name: "INFILINK Main API", detail: "Core application API", url: process.env.INFILINK_API_HEALTH_URL || "http://127.0.0.1:8000/health" },
  { id: "gateway", name: "IILP Gateway", detail: "Partner protocol gateway", url: process.env.IILP_GATEWAY_URL ? new URL("/health", process.env.IILP_GATEWAY_URL).toString() : "http://127.0.0.1:8100/health" },
  { id: "sentinel", name: "Sentinel Monitoring Service", detail: "Security and event verification", url: process.env.SENTINEL_HEALTH_URL || "http://127.0.0.1:8200/health" },
  { id: "nginx", name: "Nginx Reverse Proxy", detail: "Local ingress and routing", url: process.env.NGINX_HEALTH_URL || "http://127.0.0.1:8080/health" },
  { id: "database", name: "PostgreSQL", detail: "Database health endpoint", url: process.env.DATABASE_HEALTH_URL || "" }
];

async function check(p: { id: string; name: string; detail: string; url: string }) {
  if (!p.url) return { ...p, status: "not_configured" as const, latencyMs: null };
  const started = Date.now();
  try {
    const response = await fetch(p.url, { cache: "no-store", signal: AbortSignal.timeout(3500) });
    return { ...p, status: response.ok ? "healthy" as const : "degraded" as const, latencyMs: Date.now() - started };
  } catch {
    return { ...p, status: "offline" as const, latencyMs: null };
  }
}

export async function GET() {
  const session = await auth();
  const roles = (session?.user as { roles?: string[] } | undefined)?.roles ?? [];
  if (!session?.user) return NextResponse.json({ error: "authentication_required" }, { status: 401 });
  if (!roles.includes("infilink-admin") && !roles.includes("infilink-operator")) {
    return NextResponse.json({ error: "operator_role_required" }, { status: 403 });
  }

  const services = await Promise.all(probes.map(check));
  let incidents: Array<Record<string, string>> = [];
  try {
    const raw = await readFile(process.env.SENTINEL_INCIDENT_FILE || "/root/INFILINK-production/var/sentinel-incidents.jsonl", "utf8");
    incidents = raw.split("\n").filter(Boolean).slice(-50).reverse().flatMap((line) => {
      try {
        const item = JSON.parse(line);
        return [{
          timestamp: String(item.timestamp ?? item.time ?? ""),
          service: String(item.service ?? ""),
          event: String(item.event ?? ""),
          error: String(item.error ?? "")
        }];
      } catch {
        return [];
      }
    });
  } catch {
    // Incident history is optional; health probes remain available.
  }

  let metrics: Record<string, number> | null = null;
  try {
    const response = await fetch(process.env.SENTINEL_METRICS_URL || "http://127.0.0.1:8200/metrics", {
      cache: "no-store",
      signal: AbortSignal.timeout(2500)
    });
    if (response.ok) {
      const payload = await response.json();
      if (payload.counters && typeof payload.counters === "object") metrics = payload.counters;
    }
  } catch {
    // Metrics are optional and must not fail the overview request.
  }

  const configured = services.filter((service) => service.status !== "not_configured");
  const online = services.filter((service) => service.status === "healthy").length;
  const overall = configured.length > 0 && online === configured.length
    ? "healthy"
    : online === 0 ? "offline" : "degraded";

  return NextResponse.json(
    { generatedAt: new Date().toISOString(), overall, services, incidents, metrics },
    { headers: { "Cache-Control": "no-store" } }
  );
}