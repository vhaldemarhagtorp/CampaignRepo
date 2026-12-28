import { beforeEach, describe, expect, it } from "vitest";
import { getDb } from "@/lib/db";
import { exchangeAuthorizationCode, issueAuthorizationCode, resolveMcpOAuthAccessToken, rotateRefreshToken } from "@/lib/mcp-oauth";
import crypto from "node:crypto";

const clientId = "https://chatgpt.com/oauth/client.json";
const redirectUri = "https://chatgpt.com/connector_platform_oauth_redirect";
const resource = "https://campaign.example/api/mcp";
let userId: number;

function verifier() { return crypto.randomBytes(32).toString("base64url"); }
function challenge(value: string) { return crypto.createHash("sha256").update(value).digest("base64url"); }

beforeEach(() => {
  const db = getDb();
  db.prepare("DELETE FROM mcp_oauth_tokens").run();
  db.prepare("DELETE FROM mcp_oauth_codes").run();
  db.prepare("DELETE FROM users").run();
  userId = Number(db.prepare("INSERT INTO users (email,name,passwordHash) VALUES (?,?,?)")
    .run("oauth@test", "OAuth Test", "x").lastInsertRowid);
});

describe("MCP OAuth token lifecycle", () => {
  it("exchanges a PKCE-bound code and enforces the resource audience", () => {
    const v = verifier();
    const code = issueAuthorizationCode({ clientId, redirectUri, resource, scope: "mcp:tools", codeChallenge: challenge(v), userId });
    const pair = exchangeAuthorizationCode({ code, clientId, redirectUri, resource, codeVerifier: v });
    expect(resolveMcpOAuthAccessToken(pair.access_token, resource)?.id).toBe(userId);
    expect(resolveMcpOAuthAccessToken(pair.access_token, "https://other.example/mcp")).toBeNull();
  });

  it("rejects a wrong verifier and prevents code replay", () => {
    const v = verifier();
    const code = issueAuthorizationCode({ clientId, redirectUri, resource, scope: "mcp:tools", codeChallenge: challenge(v), userId });
    expect(() => exchangeAuthorizationCode({ code, clientId, redirectUri, resource, codeVerifier: verifier() })).toThrow("invalid_grant");
    exchangeAuthorizationCode({ code, clientId, redirectUri, resource, codeVerifier: v });
    expect(() => exchangeAuthorizationCode({ code, clientId, redirectUri, resource, codeVerifier: v })).toThrow("invalid_grant");
  });

  it("rotates refresh tokens and rejects reuse of the previous token", () => {
    const v = verifier();
    const code = issueAuthorizationCode({ clientId, redirectUri, resource, scope: "mcp:tools", codeChallenge: challenge(v), userId });
    const first = exchangeAuthorizationCode({ code, clientId, redirectUri, resource, codeVerifier: v });
    const second = rotateRefreshToken({ refreshToken: first.refresh_token, clientId, resource });
    expect(resolveMcpOAuthAccessToken(first.access_token, resource)).not.toBeNull();
    expect(() => rotateRefreshToken({ refreshToken: first.refresh_token, clientId, resource })).toThrow("invalid_grant");
    expect(resolveMcpOAuthAccessToken(second.access_token, resource)).toBeNull();
  });
});
