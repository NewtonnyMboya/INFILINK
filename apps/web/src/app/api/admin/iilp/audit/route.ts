import { iilpAdminFetch } from "@/lib/iilp-admin";
export const dynamic = "force-dynamic";
export async function GET() { return iilpAdminFetch("/api/iilp/v1/audit?limit=100"); }
