import { NextRequest, NextResponse } from "next/server";
import { exchangeAuthorizationCode, rotateRefreshToken } from "@/lib/mcp-oauth";
import { fetchOAuthClientMetadata } from "@/lib/oauth-client";
import { publicUrl } from "@/lib/url";
import { checkLogin, clientIp, recordFailure, recordSuccess } from "@/lib/login-throttle";

export const dynamic = "force-dynamic";

function tokenError(error: string, status = 400) {
  return NextResponse.json({ error }, { status, headers: { "Cache-Control": "no-store", Pragma: "no-cache" } });
}

export async function OPTIONS() {
  return new NextResponse(null, { status: 204, headers: {
    "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type", "Access-Control-Max-Age": "600"
  } });
}

export async function POST(req: NextRequest) {
  const form = await req.formData();
  const grantType = String(form.get("grant_type") || "");
  const clientId = String(form.get("client_id") || "");
  const resource = String(form.get("resource") || "");
  const expectedResource = publicUrl(req, "/api/mcp").toString();
  const throttleKeys = ["mcp-oauth-ip:" + clientIp(req), "mcp-oauth-client-ip:" + (clientId || "unknown") + ":" + clientIp(req)];
  const throttle = checkLogin(throttleKeys);
  if (!throttle.allowed) return tokenError("slow_down", 429);
  if (!clientId || resource !== expectedResource) {
    recordFailure(throttleKeys);
    return tokenError("invalid_request");
  }
  try {
    const client = await fetchOAuthClientMetadata(clientId);
    let result;
    if (grantType === "authorization_code") {
      const code = String(form.get("code") || "");
      const redirectUri = String(form.get("redirect_uri") || "");
      const verifier = String(form.get("code_verifier") || "");
      if (!code || !verifier || !client.redirect_uris.includes(redirectUri)) { recordFailure(throttleKeys); return tokenError("invalid_grant"); }
      result = exchangeAuthorizationCode({ code, clientId, redirectUri, resource, codeVerifier: verifier });
    } else if (grantType === "refresh_token") {
      const refreshToken = String(form.get("refresh_token") || "");
      if (!refreshToken) { recordFailure(throttleKeys); return tokenError("invalid_grant"); }
      result = rotateRefreshToken({ refreshToken, clientId, resource });
    } else {
      recordFailure(throttleKeys);
      return tokenError("unsupported_grant_type");
    }
    recordSuccess(throttleKeys);
    return NextResponse.json(result, { headers: {
      "Cache-Control": "no-store", Pragma: "no-cache", "Access-Control-Allow-Origin": "*"
    } });
  } catch (error) {
    recordFailure(throttleKeys);
    return tokenError(error instanceof Error && error.message === "invalid_client" ? "invalid_client" : "invalid_grant",
      error instanceof Error && error.message === "invalid_client" ? 401 : 400);
  }
}
