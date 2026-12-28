export type OAuthClientMetadata = {
  client_id: string;
  client_name: string;
  redirect_uris: string[];
  grant_types: string[];
  response_types: string[];
  token_endpoint_auth_method: string;
};

const CHATGPT_CLIENT_ORIGIN = "https://chatgpt.com";

export async function fetchOAuthClientMetadata(clientId: string): Promise<OAuthClientMetadata> {
  let url: URL;
  try { url = new URL(clientId); } catch { throw new Error("invalid_client"); }
  if (url.protocol !== "https:" || url.origin !== CHATGPT_CLIENT_ORIGIN || url.search || url.hash ||
      !/^\/oauth\/(client\.json|[A-Za-z0-9_-]+\/client\.json)$/.test(url.pathname)) {
    throw new Error("invalid_client");
  }
  let response: Response;
  try {
    response = await fetch(url.toString(), {
      method: "GET",
      redirect: "error",
      cache: "no-store",
      signal: AbortSignal.timeout(5000),
      headers: { Accept: "application/json" }
    });
  } catch { throw new Error("invalid_client"); }
  if (!response.ok) throw new Error("invalid_client");
  const raw = await response.text();
  if (raw.length > 32_768) throw new Error("invalid_client");
  let data: any;
  try { data = JSON.parse(raw); } catch { throw new Error("invalid_client"); }
  if (data.client_id !== clientId || typeof data.client_name !== "string" ||
      !Array.isArray(data.redirect_uris) || !Array.isArray(data.grant_types) ||
      !Array.isArray(data.response_types) ||
      !Array.isArray(data.token_endpoint_auth_methods_supported) ||
      !data.token_endpoint_auth_methods_supported.includes("none") ||
      !data.grant_types.includes("authorization_code") || !data.grant_types.includes("refresh_token") ||
      !data.response_types.includes("code")) throw new Error("invalid_client");
  const redirects = data.redirect_uris.filter((value: unknown) => typeof value === "string" && isAllowedRedirectUri(value));
  if (!redirects.length) throw new Error("invalid_client");
  return {
    client_id: clientId,
    client_name: data.client_name.slice(0, 120),
    redirect_uris: redirects,
    grant_types: data.grant_types,
    response_types: data.response_types,
    // The authorization server advertises only "none"; ChatGPT's supported
    // methods include "none" even when its legacy singular preference is private_key_jwt.
    token_endpoint_auth_method: "none"
  };
}

function isAllowedRedirectUri(value: string) {
  try {
    const url = new URL(value);
    if (url.origin !== "https://chatgpt.com" || url.search || url.hash) return false;
    return url.pathname === "/connector_platform_oauth_redirect" ||
      /^\/connector\/oauth\/[A-Za-z0-9_-]+$/.test(url.pathname);
  } catch { return false; }
}
