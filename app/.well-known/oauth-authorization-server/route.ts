import { NextRequest, NextResponse } from "next/server";
import { publicUrl } from "@/lib/url";

export const dynamic = "force-dynamic";

export async function GET(req: NextRequest) {
  const issuer = publicUrl(req, "/").toString().replace(/\/$/, "");
  return NextResponse.json({
    issuer,
    authorization_endpoint: publicUrl(req, "/oauth/authorize").toString(),
    token_endpoint: publicUrl(req, "/oauth/token").toString(),
    response_types_supported: ["code"],
    response_modes_supported: ["query"],
    grant_types_supported: ["authorization_code", "refresh_token"],
    token_endpoint_auth_methods_supported: ["none"],
    code_challenge_methods_supported: ["S256"],
    scopes_supported: ["mcp:tools"],
    client_id_metadata_document_supported: true,
    authorization_response_iss_parameter_supported: true
  }, { headers: { "Cache-Control": "public, max-age=300" } });
}
