import { NextRequest, NextResponse } from "next/server";
import { publicUrl } from "@/lib/url";

export const dynamic = "force-dynamic";

export async function GET(req: NextRequest, context: { params: Promise<{ path: string[] }> }) {
  const { path } = await context.params;
  if (path.join("/") !== "api/mcp") return NextResponse.json({ error: "Not found" }, { status: 404 });
  return NextResponse.json({
    resource: publicUrl(req, "/api/mcp").toString(),
    authorization_servers: [publicUrl(req, "/").toString().replace(/\/$/, "")],
    scopes_supported: ["mcp:tools"],
    bearer_methods_supported: ["header"]
  }, { headers: { "Cache-Control": "public, max-age=300" } });
}
