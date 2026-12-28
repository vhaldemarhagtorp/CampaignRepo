import crypto from "node:crypto";
import { getDb, publicUser } from "@/lib/db";

const ACCESS_TTL_MS = 15 * 60 * 1000;
const REFRESH_TTL_MS = 30 * 24 * 60 * 60 * 1000;
const CODE_TTL_MS = 5 * 60 * 1000;

export type McpOAuthUser = NonNullable<ReturnType<typeof publicUser>>;
export type PendingAuthorization = {
  id: string;
  csrf: string;
  clientId: string;
  clientName: string;
  redirectUri: string;
  state: string;
  codeChallenge: string;
  resource: string;
  scope: string;
  userId: number;
};

function digest(value: string) {
  return crypto.createHash("sha256").update(value).digest("hex");
}
function randomToken(bytes = 32) {
  return crypto.randomBytes(bytes).toString("base64url");
}
function now() { return Date.now(); }

const db = getDb();
db.exec(`
CREATE TABLE IF NOT EXISTS mcp_oauth_pending (
  id TEXT PRIMARY KEY, csrfHash TEXT NOT NULL, clientId TEXT NOT NULL,
  clientName TEXT NOT NULL, redirectUri TEXT NOT NULL, state TEXT NOT NULL,
  codeChallenge TEXT NOT NULL, resource TEXT NOT NULL, scope TEXT NOT NULL,
  userId INTEGER NOT NULL, expiresAt INTEGER NOT NULL, createdAt INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS mcp_oauth_codes (
  codeHash TEXT PRIMARY KEY, clientId TEXT NOT NULL, redirectUri TEXT NOT NULL,
  resource TEXT NOT NULL, scope TEXT NOT NULL, codeChallenge TEXT NOT NULL,
  userId INTEGER NOT NULL, expiresAt INTEGER NOT NULL, consumedAt INTEGER,
  createdAt INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS mcp_oauth_tokens (
  tokenHash TEXT PRIMARY KEY, tokenType TEXT NOT NULL CHECK(tokenType IN ('access','refresh')),
  familyId TEXT NOT NULL, clientId TEXT NOT NULL, resource TEXT NOT NULL,
  scope TEXT NOT NULL, userId INTEGER NOT NULL, expiresAt INTEGER NOT NULL,
  revokedAt INTEGER, replacedByHash TEXT, lastUsedAt INTEGER, createdAt INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS mcp_oauth_tokens_family_idx ON mcp_oauth_tokens(familyId);
CREATE INDEX IF NOT EXISTS mcp_oauth_tokens_user_idx ON mcp_oauth_tokens(userId);
CREATE INDEX IF NOT EXISTS mcp_oauth_pending_expiry_idx ON mcp_oauth_pending(expiresAt);
CREATE INDEX IF NOT EXISTS mcp_oauth_codes_expiry_idx ON mcp_oauth_codes(expiresAt);
`);

export function createPendingAuthorization(input: Omit<PendingAuthorization, "id" | "csrf">) {
  const id = randomToken(24);
  const csrf = randomToken(24);
  db.prepare(`INSERT INTO mcp_oauth_pending
    (id,csrfHash,clientId,clientName,redirectUri,state,codeChallenge,resource,scope,userId,expiresAt,createdAt)
    VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`)
    .run(id, digest(csrf), input.clientId, input.clientName, input.redirectUri, input.state,
      input.codeChallenge, input.resource, input.scope, input.userId, now() + 10 * 60 * 1000, now());
  return { id, csrf };
}

export function getPendingAuthorization(id: string, csrf: string, userId: number) {
  const row = db.prepare(`SELECT * FROM mcp_oauth_pending
    WHERE id=? AND csrfHash=? AND userId=? AND expiresAt>?`).get(id, digest(csrf), userId, now()) as any;
  return row ? row as PendingAuthorization : null;
}

export function deletePendingAuthorization(id: string) {
  db.prepare("DELETE FROM mcp_oauth_pending WHERE id=?").run(id);
}

export function issueAuthorizationCode(input: {
  clientId: string; redirectUri: string; resource: string; scope: string;
  codeChallenge: string; userId: number;
}) {
  const code = randomToken(32);
  db.prepare(`INSERT INTO mcp_oauth_codes
    (codeHash,clientId,redirectUri,resource,scope,codeChallenge,userId,expiresAt,createdAt)
    VALUES (?,?,?,?,?,?,?,?,?)`)
    .run(digest(code), input.clientId, input.redirectUri, input.resource, input.scope,
      input.codeChallenge, input.userId, now() + CODE_TTL_MS, now());
  return code;
}

function issueTokenPair(userId: number, clientId: string, resource: string, scope: string, familyId?: string) {
  const family = familyId || randomToken(18);
  const accessToken = randomToken(32);
  const refreshToken = randomToken(48);
  const insert = db.prepare(`INSERT INTO mcp_oauth_tokens
    (tokenHash,tokenType,familyId,clientId,resource,scope,userId,expiresAt,createdAt)
    VALUES (?,?,?,?,?,?,?,?,?)`);
  const created = now();
  insert.run(digest(accessToken), "access", family, clientId, resource, scope, userId, created + ACCESS_TTL_MS, created);
  insert.run(digest(refreshToken), "refresh", family, clientId, resource, scope, userId, created + REFRESH_TTL_MS, created);
  return { access_token: accessToken, token_type: "Bearer", expires_in: Math.floor(ACCESS_TTL_MS / 1000), refresh_token: refreshToken, scope };
}

export function exchangeAuthorizationCode(input: {
  code: string; clientId: string; redirectUri: string; resource: string; codeVerifier: string;
}) {
  if (!/^[A-Za-z0-9._~-]{43,128}$/.test(input.codeVerifier)) throw new Error("invalid_grant");
  const challenge = crypto.createHash("sha256").update(input.codeVerifier).digest("base64url");
  return db.transaction(() => {
    const row = db.prepare("SELECT * FROM mcp_oauth_codes WHERE codeHash=?").get(digest(input.code)) as any;
    if (!row || row.consumedAt || row.expiresAt <= now() || row.clientId !== input.clientId ||
        row.redirectUri !== input.redirectUri || row.resource !== input.resource || row.codeChallenge !== challenge) {
      throw new Error("invalid_grant");
    }
    const consume = db.prepare("UPDATE mcp_oauth_codes SET consumedAt=? WHERE codeHash=? AND consumedAt IS NULL AND expiresAt>?")
      .run(now(), digest(input.code), now());
    if (consume.changes !== 1) throw new Error("invalid_grant");
    return issueTokenPair(row.userId, row.clientId, row.resource, row.scope);
  }).immediate();
}

export function rotateRefreshToken(input: { refreshToken: string; clientId: string; resource: string }) {
  const result = db.transaction(() => {
    const tokenHash = digest(input.refreshToken);
    const row = db.prepare("SELECT * FROM mcp_oauth_tokens WHERE tokenHash=? AND tokenType='refresh'").get(tokenHash) as any;
    if (!row) return { error: true as const };
    if (row.revokedAt) {
      // Reuse of a rotated refresh token revokes the complete token family.
      db.prepare("UPDATE mcp_oauth_tokens SET revokedAt=COALESCE(revokedAt,?) WHERE familyId=?").run(now(), row.familyId);
      return { error: true as const };
    }
    if (row.expiresAt <= now() || row.clientId !== input.clientId || row.resource !== input.resource) {
      return { error: true as const };
    }
    const next = issueTokenPair(row.userId, row.clientId, row.resource, row.scope, row.familyId);
    const nextHash = digest(next.refresh_token);
    const changed = db.prepare("UPDATE mcp_oauth_tokens SET revokedAt=?,replacedByHash=? WHERE tokenHash=? AND revokedAt IS NULL")
      .run(now(), nextHash, tokenHash);
    if (changed.changes !== 1) {
      db.prepare("UPDATE mcp_oauth_tokens SET revokedAt=COALESCE(revokedAt,?) WHERE familyId=?").run(now(), row.familyId);
      return { error: true as const };
    }
    return { value: next };
  }).immediate();
  if ("error" in result) throw new Error("invalid_grant");
  return result.value;
}

export function resolveMcpOAuthAccessToken(token: string, resource: string): McpOAuthUser | null {
  const tokenHash = digest(token);
  const row = db.prepare(`SELECT users.* FROM mcp_oauth_tokens
    JOIN users ON users.id=mcp_oauth_tokens.userId
    WHERE mcp_oauth_tokens.tokenHash=? AND mcp_oauth_tokens.tokenType='access'
      AND mcp_oauth_tokens.revokedAt IS NULL AND mcp_oauth_tokens.expiresAt>?
      AND mcp_oauth_tokens.resource=? AND mcp_oauth_tokens.scope='mcp:tools'
      AND users.disabled=0 AND users.mustChangePassword=0`)
    .get(tokenHash, now(), resource) as any;
  if (!row) return null;
  db.prepare("UPDATE mcp_oauth_tokens SET lastUsedAt=? WHERE tokenHash=?").run(now(), tokenHash);
  return publicUser(row);
}

export function revokeMcpOAuthFamilyForUser(userId: number, familyId: string) {
  db.prepare("UPDATE mcp_oauth_tokens SET revokedAt=COALESCE(revokedAt,?) WHERE userId=? AND familyId=?")
    .run(now(), userId, familyId);
}

export function pruneMcpOAuthArtifacts() {
  const cutoff = now();
  db.prepare("DELETE FROM mcp_oauth_pending WHERE expiresAt<?").run(cutoff);
  db.prepare("DELETE FROM mcp_oauth_codes WHERE expiresAt<? OR (consumedAt IS NOT NULL AND consumedAt<?)")
    .run(cutoff, cutoff - 24 * 60 * 60 * 1000);
  db.prepare("DELETE FROM mcp_oauth_tokens WHERE expiresAt<? AND revokedAt IS NOT NULL")
    .run(cutoff - 30 * 24 * 60 * 60 * 1000);
}

export function listMcpOAuthFamilies(userId: number) {
  return db.prepare(`SELECT familyId, clientId, resource, MIN(createdAt) AS createdAt,
      MAX(expiresAt) AS expiresAt, MAX(revokedAt) AS revokedAt
    FROM mcp_oauth_tokens WHERE userId=? GROUP BY familyId,clientId,resource
    ORDER BY createdAt DESC`).all(userId) as Array<{
      familyId: string; clientId: string; resource: string; createdAt: number; expiresAt: number; revokedAt: number | null
    }>;
}
