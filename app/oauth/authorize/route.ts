import { NextRequest, NextResponse } from "next/server";
import { currentUser } from "@/lib/auth";
import { createPendingAuthorization, deletePendingAuthorization, getPendingAuthorization, issueAuthorizationCode } from "@/lib/mcp-oauth";
import { fetchOAuthClientMetadata } from "@/lib/oauth-client";
import { publicUrl } from "@/lib/url";
import { checkLogin, clientIp, recordFailure, recordSuccess } from "@/lib/login-throttle";

export const dynamic = "force-dynamic";

function html(value: string) {
  return value.replace(/[&<>"']/g, (char) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[char]!));
}
function errorPage(message: string, status = 400) {
  return new NextResponse(`<!doctype html><html><head><meta charset="utf-8"><title>CampaignRepo authorization</title></head><body><main><h1>Authorization could not continue</h1><p>${html(message)}</p></main></body></html>`, {
    status, headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" }
  });
}
function callbackError(redirectUri: string, state: string, issuer: string, error: string) {
  const url = new URL(redirectUri);
  url.searchParams.set("error", error);
  url.searchParams.set("state", state);
  url.searchParams.set("iss", issuer);
  return NextResponse.redirect(url);
}

export async function GET(req: NextRequest) {
  const q = req.nextUrl.searchParams;
  const clientId = q.get("client_id") || "";
  const redirectUri = q.get("redirect_uri") || "";
  const state = q.get("state") || "";
  const challenge = q.get("code_challenge") || "";
  const method = q.get("code_challenge_method") || "";
  const resource = q.get("resource") || "";
  const responseType = q.get("response_type") || "";
  const scope = q.get("scope") || "mcp:tools";
  const throttleKeys = ["mcp-oauth-ip:" + clientIp(req), "mcp-oauth-client-ip:" + (clientId || "unknown") + ":" + clientIp(req)];
  const throttle = checkLogin(throttleKeys);
  if (!throttle.allowed) return errorPage("Too many authorization attempts. Please wait before trying again.", 429);

  if (responseType !== "code" || !state || state.length > 1024 || method !== "S256" ||
      !/^[A-Za-z0-9_-]{43,128}$/.test(challenge) || scope !== "mcp:tools") {
    recordFailure(throttleKeys);
    return errorPage("Invalid authorization request. Authorization Code with PKCE S256 and the mcp:tools scope are required.");
  }

  let client;
  try { client = await fetchOAuthClientMetadata(clientId); }
  catch { recordFailure(throttleKeys); return errorPage("The OAuth client could not be verified.", 400); }
  if (!client.redirect_uris.includes(redirectUri)) { recordFailure(throttleKeys); return errorPage("The redirect URI is not registered for this client."); }
  const expectedResource = publicUrl(req, "/api/mcp").toString();
  if (resource !== expectedResource) { recordFailure(throttleKeys); return errorPage("The requested resource does not match this MCP server."); }
  recordSuccess(throttleKeys);

  const user = await currentUser();
  if (!user) {
    const login = publicUrl(req, "/login");
    login.searchParams.set("next", req.nextUrl.pathname + req.nextUrl.search);
    return NextResponse.redirect(login);
  }
  if (user.mustChangePassword) return NextResponse.redirect(publicUrl(req, "/change-password"));

  const pending = createPendingAuthorization({
    clientId, clientName: client.client_name, redirectUri, state,
    codeChallenge: challenge, resource, scope, userId: user.id
  });
  const action = publicUrl(req, "/oauth/authorize").toString();
  return new NextResponse(`<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Authorize CampaignRepo</title><style>body{font:16px system-ui;max-width:560px;margin:12vh auto;padding:24px;color:#171717}main{border:1px solid #ddd;border-radius:16px;padding:28px}button{padding:12px 18px;border-radius:8px;border:0;background:#171717;color:white;font-size:15px;cursor:pointer}.secondary{background:#eee;color:#171717;margin-left:8px}.muted{color:#666}</style></head><body><main><h1>Connect ${html(client.client_name)}</h1><p>This application is requesting access to your CampaignRepo account.</p><p><strong>Permission:</strong> Read and manage campaign information using your existing CampaignRepo access.</p><p><strong>Redirect host:</strong> ${html(new URL(redirectUri).host)}</p><p class="muted">Campaign membership and GM/player permissions continue to apply. You can revoke this connection by revoking its OAuth tokens.</p><form method="post" action="${html(action)}"><input type="hidden" name="request_id" value="${html(pending.id)}"><input type="hidden" name="csrf" value="${html(pending.csrf)}"><button name="decision" value="allow">Authorize</button><button class="secondary" name="decision" value="deny">Cancel</button></form></main></body></html>`, {
    headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer" }
  });
}

export async function POST(req: NextRequest) {
  const user = await currentUser();
  if (!user || user.mustChangePassword) return errorPage("Please sign in again before authorizing this connection.", 401);
  const form = await req.formData();
  const id = String(form.get("request_id") || "");
  const csrf = String(form.get("csrf") || "");
  const decision = String(form.get("decision") || "");
  if (!id || !csrf || !["allow", "deny"].includes(decision)) return errorPage("Invalid consent request.");
  const pending = getPendingAuthorization(id, csrf, user.id) as any;
  if (!pending) return errorPage("This authorization request has expired. Start the connection again.", 400);
  deletePendingAuthorization(id);
  const issuer = publicUrl(req, "/").toString().replace(/\/$/, "");
  if (decision === "deny") return callbackError(pending.redirectUri, pending.state, issuer, "access_denied");
  const code = issueAuthorizationCode({
    clientId: pending.clientId, redirectUri: pending.redirectUri, resource: pending.resource,
    scope: pending.scope, codeChallenge: pending.codeChallenge, userId: user.id
  });
  const redirect = new URL(pending.redirectUri);
  redirect.searchParams.set("code", code);
  redirect.searchParams.set("state", pending.state);
  redirect.searchParams.set("iss", issuer);
  return NextResponse.redirect(redirect);
}
