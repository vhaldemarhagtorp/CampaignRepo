# CampaignRepo MCP OAuth 2.1 — implementation and deployment notes

Status: implemented on `feat/mcp-oauth-2-1`; awaiting final CI and live ChatGPT end-to-end verification. Nothing has been deployed to the VPS.

## Existing implementation

- `GET/POST /api/mcp` exposes the MCP endpoint.
- MCP `initialize` and initialization notifications are intentionally accepted without credentials; data methods require authentication.
- `lib/auth.ts::requireApiUser` accepts a personal `crepo_...` bearer token, a legacy query token, or an in-app session cookie.
- `api_tokens` stores a SHA-256 hash of a random 192-bit token, associates it with a user, records last use, and supports per-token revocation.
- `GET/POST/DELETE /api/tokens` manages personal tokens for the signed-in user.
- `lib/oauth.ts` and `/api/auth/oauth/*` implement Google/GitHub sign-in for the CampaignRepo website only. They are not an OAuth authorization server for MCP clients.
- MCP currently has no OAuth protected-resource metadata, authorization-server metadata, authorization endpoint, token endpoint, PKCE verifier, client identity, resource/audience binding, or OAuth consent flow.

## Key distinction

Keep website sign-in OAuth (Google/GitHub) separate from MCP authorization. The local CampaignRepo account/session is the user identity for granting an MCP client access. Existing personal MCP tokens remain supported for clients that accept a manually supplied bearer token; they are not a substitute for ChatGPT's interactive OAuth connection flow.

## Implemented architecture

The branch implements the following authorization server in CampaignRepo, reusing local user sessions and the existing SQLite database:

1. Resource metadata at `/.well-known/oauth-protected-resource` (and, if needed for path-based discovery, the MCP-path variant). Advertise the canonical HTTPS MCP resource URL and authorization-server issuer.
2. Authorization-server metadata at `/.well-known/oauth-authorization-server`, with issuer, authorization/token endpoints, supported grants, scopes, `code_challenge_methods_supported: ["S256"]`, and supported token endpoint client-auth methods.
3. Authorization endpoint: validate client identity, exact registered redirect URI, response type, state, requested scopes, PKCE S256 challenge, and the `resource` parameter; require a logged-in CampaignRepo user; show explicit consent; issue a short-lived, single-use authorization code.
4. Token endpoint: exchange code only once, verify PKCE, client and redirect URI, and resource binding; issue short-lived access token and rotating refresh token. Support refresh-token reuse detection/revocation.
5. Resource-server auth: accept OAuth bearer access tokens as well as existing personal API tokens. Verify token hash, expiry, revocation, user enabled state, resource/audience and scopes on every MCP data request. Return 401 with a correct `WWW-Authenticate` metadata challenge when missing/invalid.
6. Keep the current MCP tool authorization rules (campaign membership, GM/player role, approval workflow) as an additional authorization layer. OAuth scopes must not bypass campaign permissions.
7. SQLite tables are created idempotently; authorization/token endpoints use the existing in-process login throttle; consent is protected by a user-bound CSRF token; state is preserved and returned. A periodic cleanup scheduler for expired artifacts remains a follow-up item.

## Client registration direction

Prefer Client ID Metadata Documents (CIMD) for ChatGPT when supported by the current OpenAI connector configuration. Do not assume DCR is required: the current MCP authorization guidance deprecates DCR in the 2026-07-28 protocol revision and OpenAI documents CIMD as the preferred approach. Validate the ChatGPT client metadata document and redirect URI strictly. If product configuration requires DCR or a predefined client instead, add only the selected registration mode rather than exposing unrestricted public registration by default.

## Important implementation constraints

- The `resource` parameter must be preserved through authorization and token exchange and bound to the issued access token.
- PKCE S256 is mandatory; do not allow `plain`.
- Redirect URIs must match exactly; no wildcard or open redirect behavior.
- Authorization codes must be high entropy, short-lived, single-use, and stored hashed.
- Access and refresh tokens should be opaque high-entropy values stored hashed in SQLite. Refresh rotation must invalidate the previous token atomically.
- User consent is explicit; default access is limited to the single CampaignRepo account/campaign permissions already granted to that user.
- Do not expose a token in a URL or accept query-string access tokens for the new OAuth flow. Consider deprecating the legacy query-token fallback separately, with compatibility review.
- Keep existing personal tokens working during migration.
- Do not change, stop, remove, or proxy through RPG Engine. CampaignRepo remains the only application involved.
- Do not change the live VPS until tests pass and a backup/rollback plan is approved.

## Verification / remaining before deployment

- Discovery documents are valid and self-consistent; issuer and resource values are canonical HTTPS URLs.
- Authorization rejects unsupported response types, unknown clients, mismatched redirect URIs, missing/invalid state, unsupported scopes, missing resource, and non-S256 PKCE.
- Login and consent are required; denied consent issues no code.
- Code exchange rejects incorrect verifier, wrong client, wrong redirect URI, wrong resource, expired/replayed code.
- Refresh rotates tokens; replay of an old refresh token is detected and handled safely.
- Expired/revoked/disabled-user/wrong-audience tokens fail with 401 and the protected-resource challenge.
- Existing PAT authentication remains compatible.
- CI currently runs `npm run typecheck`, `npm test`, and `npm run build`; the original implementation commit passed all three. Later compatibility and tool-level auth changes are being re-verified on the latest branch head.
- Unit coverage includes PKCE, audience binding, authorization-code replay, refresh-token rotation/reuse, ChatGPT CIMD auth-method negotiation, unauthenticated tool discovery and tool-level OAuth challenges.
- Still required: verify the exact deployed ChatGPT connector configuration and complete a real authorization/refresh/tool-call/revocation round trip against a staging instance.
- No production VPS deployment until final CI is green and a backup/rollback plan is approved.
