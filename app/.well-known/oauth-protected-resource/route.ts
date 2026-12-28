import { NextRequest, NextResponse } from "next/server";
import { publicUrl } from "@/lib/url";

export const dynamic = "force-dynamic";

function metadata(req: NextRequest) {
  const resource = publicUrl(req, "/api/mcp").toString();
  const issuer = publicUrl(req, "/").toString().replace(/\/$/, "");
  return NextResponse.json({
    resource,
    authorization_servers: [issuer],
    scopes_supported: ["mcp:tools"],
    bearer_methods_supported: ["header"]
  }, { headers: { "Cache-Control": "public, max-age=300" } });
}

export async function GET(req: NextRequest) { return metadata(req); }
