# Decap CMS Employee Gateway Implementation Plan

Status: implementation in progress. This document records implemented development-branch components and remaining production gates; it does not claim production readiness.

## Existing implementation boundary

The development branch contains employee password verification, opaque database-backed sessions, login/current-session/logout handlers, CORS, D1 schema, first-admin bootstrap script, PKCE authorization-code issuance/exchange, `/git/settings`, and a repository-scoped GitHub-compatible API proxy backed by server-side GitHub App installation tokens. The live CMS configuration remains unchanged. Keep the production `admin/config.yml` on its current GitHub backend until the acceptance criteria below pass.

## Decap's actual PKCE contract

The Decap Git Gateway backend selects its PKCE login page when `backend.auth_type: pkce` is configured. The page:

1. Redirects the browser to `{base_url}/{auth_endpoint}` with `client_id`, `redirect_uri`, `response_type=code`, `scope`, `state`, `code_challenge_method=S256`, and `code_challenge`.
2. Expects the authorization endpoint to return the browser to the exact `redirect_uri` with `code` and the unchanged `state`.
3. POSTs `client_id`, `code`, `grant_type=authorization_code`, `redirect_uri`, and `code_verifier` to `{base_url}/{auth_token_endpoint}`.
4. Expects JSON containing at least `access_token`; optional `token_type`, `expires_in`, and identity claims are used by the CMS.

Therefore, a cookie-only `/employee-auth/login` endpoint is not sufficient. A separate employee sign-in screen/session handoff and one-time authorization-code store are required. The code must be bound to the client, exact redirect URI, PKCE S256 challenge, short expiry, and single use.

## Decap Git Gateway contract to implement

With `gateway_url: https://auth.huiketrailer.com/git`, Decap first calls:

- `GET /git/settings` with `Authorization: Bearer <employee access token>`.
- The response must be JSON and declare `github_enabled: true` (and optionally `roles`).

It then creates a GitHub backend API client rooted at `/git/github`. That client expects a GitHub-compatible REST surface, including the repository and Git data operations needed by Decap's GitHub backend. The gateway must authenticate every request, enforce the employee's active status and role, and restrict all repository paths to `huike-trailer/huiketrailer-website`. It must not trust a repository, owner, or upstream URL supplied by the browser.

Minimum route families to support and test against the exact Decap version pinned by the site:

- Repository metadata and branch/ref reads.
- Contents API reads and writes (including base64 uploads).
- Git blobs, trees, commits, refs, and compare operations.
- Pull request/workflow operations only if enabled by the site's editorial workflow configuration.
- Rate-limit / error response compatibility and pagination headers.

The gateway should translate an employee bearer token into a server-side GitHub App installation token (preferred) or another server-held credential. Never return that upstream credential to the browser. Never accept a raw GitHub credential from an employee as a substitute for the employee session.

## Implemented Git Gateway components (development branch)\n\n- `GET /oauth/authorize`: employee sign-in screen; validates the fixed CMS client, exact admin callback URL, state, and S256 challenge before issuing a short-lived single-use code.\n- `POST /oauth/token`: binds code to client and redirect URI, verifies PKCE, rejects expired/replayed codes and inactive employees, and returns a 15-minute opaque access token.\n- `GET /git/settings`: validates the employee bearer token and returns `github_enabled: true` plus the employee role.\n- `/git/github/...`: validates the employee token on every request, returns a synthetic read-only `/user` identity, and proxies repository API calls only for `huike-trailer/huiketrailer-website`. It obtains GitHub App installation tokens server-side; no upstream token is exposed to the browser.\n- Repository administration, security, workflow, secrets, collaborators, and other sensitive API areas are blocked. Pagination Link headers are rewritten to the gateway path.\n- GitHub App credentials are runtime secrets, not repository variables.\n\n## Employee management

Admin-only employee API endpoints are now implemented for listing employees, creating editor accounts, enabling/disabling accounts, and resetting passwords. Each mutation requires an active administrator session, checks exact Origin, revokes sessions/access tokens on disable/reset, and writes an audit event. Final-active-admin protection is enforced in the update statement. The visual employee management UI remains outstanding. Employee accounts cannot self-promote.

## Security requirements

- Access tokens must be high entropy, short lived, audience/client bound, and stored hashed server-side where practical.
- Authorization codes are single-use and expire quickly; PKCE S256 verification is mandatory.
- Validate exact allowed redirect URIs; do not allow open redirects.
- Validate Origin and use credentialed CORS only for the exact production site origins.
- Protect state-changing routes from CSRF; do not rely on CORS as the only CSRF defense.
- Apply both per-account and per-IP throttles, including an IP-wide ceiling. The development branch now applies username+IP throttling and a separate IP-wide threshold.
- Restrict upstream GitHub calls to the one configured repository and an explicit method/path allowlist; defend against path traversal and URL injection.
- Do not log passwords, authorization codes, access tokens, cookies, or upstream credentials.
- Keep secrets in Worker secrets, never in repository files or browser JavaScript.

## Acceptance criteria before production switch

1. Unit tests cover PKCE challenge mismatch, expired/replayed authorization code, redirect URI mismatch, disabled employee, revoked session, role denial, CSRF/Origin rejection, and IP/account rate limits.
2. Integration tests use a real D1 test database and a non-production GitHub repository.
3. Browser E2E test: employee signs in, CMS restores session after reload, lists products, edits a product, uploads an image, saves a commit, and publishes successfully.
4. Admin E2E test: administrator creates an employee, employee logs in, administrator disables the employee, and the employee immediately loses access.
5. Production D1 binding, Worker custom domain, secrets, migrations, and rollback procedure are verified before changing `admin/config.yml`.

## Current status

This plan is not implementation. The employee-auth PR remains a draft implementation. Do not merge it as a production CMS backend or switch the live CMS configuration until all acceptance criteria pass. Remaining work includes employee management UI/API, stronger IP-wide abuse limits, full browser E2E against the pinned Decap version, real D1 integration, GitHub App installation setup, and upload/edit/publish validation.


## Employee administration API implementation

The development branch exposes:
- `GET /employee-auth/users`: list non-sensitive employee account metadata.
- `POST /employee-auth/users`: create editor accounts (12-character minimum password).
- `POST /employee-auth/users/{uuid}/disable`: disable an account and revoke sessions/access tokens.
- `POST /employee-auth/users/{uuid}/enable`: re-enable an account.
- `POST /employee-auth/users/{uuid}/reset-password`: reset password and revoke existing sessions/tokens.
- All endpoints require an active admin session and exact site Origin. Mutations are written to `cms_audit_log`; final-admin deactivation is prevented atomically.
