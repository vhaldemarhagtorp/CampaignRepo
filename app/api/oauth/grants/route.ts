import { NextRequest, NextResponse } from "next/server";
import { requireUser } from "@/lib/auth";
import { getDb } from "@/lib/db";
import { listMcpOAuthFamilies, revokeMcpOAuthFamilyForUser } from "@/lib/mcp-oauth";

export const dynamic = "force-dynamic";

export async function GET() {
  const user = await requireUser();
  return NextResponse.json({ grants: listMcpOAuthFamilies(user.id).map((grant) => ({
    ...grant,
    revoked: grant.revokedAt !== null,
    createdAt: new Date(grant.createdAt).toISOString(),
    expiresAt: new Date(grant.expiresAt).toISOString()
  })) }, { headers: { "Cache-Control": "no-store" } });
}

export async function DELETE(req: NextRequest) {
  const user = await requireUser();
  const body = await req.json().catch(() => ({}));
  const familyId = typeof body.familyId === "string" ? body.familyId : "";
  if (!familyId || familyId.length > 64) return NextResponse.json({ error: "Invalid grant id." }, { status: 400 });
  const exists = getDb().prepare("SELECT 1 FROM mcp_oauth_tokens WHERE userId=? AND familyId=?").get(user.id, familyId);
  if (!exists) return NextResponse.json({ error: "Grant not found." }, { status: 404 });
  revokeMcpOAuthFamilyForUser(user.id, familyId);
  return NextResponse.json({ ok: true }, { headers: { "Cache-Control": "no-store" } });
}
