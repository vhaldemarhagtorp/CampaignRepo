import { afterEach, describe, expect, it, vi } from "vitest";
import { fetchOAuthClientMetadata } from "@/lib/oauth-client";

const clientId = "https://chatgpt.com/oauth/client.json";
const redirectUri = "https://chatgpt.com/connector_platform_oauth_redirect";

afterEach(() => vi.unstubAllGlobals());

describe("ChatGPT CIMD validation", () => {
  it("accepts the current ChatGPT document when none is in the supported-method intersection", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(JSON.stringify({
      client_id: clientId,
      client_name: "ChatGPT",
      redirect_uris: [redirectUri],
      grant_types: ["authorization_code", "refresh_token", "urn:ietf:params:oauth:grant-type:jwt-bearer"],
      response_types: ["code"],
      token_endpoint_auth_method: "private_key_jwt",
      token_endpoint_auth_methods_supported: ["none", "private_key_jwt"],
      jwks_uri: "https://chatgpt.com/oauth/jwks.json"
    }), { status: 200, headers: { "Content-Type": "application/json" } })));
    const client = await fetchOAuthClientMetadata(clientId);
    expect(client.client_name).toBe("ChatGPT");
    expect(client.token_endpoint_auth_method).toBe("none");
    expect(client.redirect_uris).toContain(redirectUri);
  });

  it("rejects metadata that does not support the authorization server's none method", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(JSON.stringify({
      client_id: clientId,
      client_name: "ChatGPT",
      redirect_uris: [redirectUri],
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      token_endpoint_auth_method: "private_key_jwt",
      token_endpoint_auth_methods_supported: ["private_key_jwt"]
    }), { status: 200 })));
    await expect(fetchOAuthClientMetadata(clientId)).rejects.toThrow("invalid_client");
  });
});
