import { NextResponse } from "next/server";
import { auth } from "@/auth";
import { query, withTransaction } from "@/lib/db";
export const runtime = "nodejs";
export async function GET() {
  const session = await auth(); const subject = session?.user?.id?.trim();
  if (!subject) return NextResponse.json({error:"Authentication required"},{status:401});
  const result = await query(`SELECT o.id,o.name,o.slug,o.status,o.created_at,m.role
    FROM org.organizations o JOIN org.organization_memberships m ON m.organization_id=o.id
    WHERE m.subject=$1 AND m.status='active' AND o.status='active' ORDER BY o.created_at DESC`,[subject]);
  return NextResponse.json({organizations:result.rows});
}
export async function POST(request: Request) {
  const session = await auth(); const subject = session?.user?.id?.trim();
  if (!subject) return NextResponse.json({error:"Authentication required"},{status:401});
  let body: unknown; try { body=await request.json(); } catch { return NextResponse.json({error:"Invalid JSON body"},{status:400}); }
  const input=body as {name?:unknown;slug?:unknown};
  const name=typeof input.name==="string"?input.name.trim():"";
  const supplied=typeof input.slug==="string"?input.slug.trim().toLowerCase():"";
  const slug=(supplied||name.normalize("NFKD").replace(/[\u0300-\u036f]/g,"").toLowerCase().replace(/[^a-z0-9]+/g,"-").replace(/^-|-$/g,"")).slice(0,63);
  if(name.length<2||name.length>120) return NextResponse.json({error:"Name must be 2–120 characters"},{status:400});
  if(slug.length<3||!/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(slug)) return NextResponse.json({error:"Invalid organization slug"},{status:400});
  try {
    const organization=await withTransaction(async client=>{
      const created=await client.query("INSERT INTO org.organizations(name,slug,created_by_subject) VALUES($1,$2,$3) RETURNING id,name,slug,status,created_at",[name,slug,subject]);
      const org=created.rows[0];
      await client.query("INSERT INTO org.organization_memberships(organization_id,subject,email,display_name,role,status) VALUES($1,$2,$3,$4,'owner','active')",[org.id,subject,session?.user?.email??null,session?.user?.name??null]);
      await client.query("INSERT INTO org.organization_audit_events(organization_id,actor_subject,action,details) VALUES($1,$2,'organization.created',jsonb_build_object('slug',$3))",[org.id,subject,slug]);
      return org;
    });
    return NextResponse.json({organization},{status:201});
  } catch(error) {
    const code=(error as {code?:string}).code;
    if(code==="23505") return NextResponse.json({error:"That organization slug is already in use"},{status:409});
    console.error("Organization creation failed",code??"database_error");
    return NextResponse.json({error:"Unable to create organization"},{status:500});
  }
}
