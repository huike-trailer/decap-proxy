# Employee CMS authentication deployment notes

This development branch contains the employee authentication, PKCE authorization, repository-scoped Git Gateway proxy, and admin employee APIs. It is **not yet the production CMS backend**: Cloudflare resources, GitHub App installation, visual admin UI integration, and real browser end-to-end validation remain before switching the live CMS.

## Required Cloudflare resources

1. Create a D1 database in the same Cloudflare account as the `decap-proxy` Worker.
2. Add its real database ID to `wrangler.toml` under a `[[d1_databases]]` binding named `CMS_DB`. Never commit a placeholder ID.
3. Attach the Worker to the same-site custom domain `auth.huiketrailer.com`. The browser CMS at `huiketrailer.com` must call this host with `credentials: 'include'`.
4. Keep `GITHUB_OAUTH_SECRET` as a Worker secret for the legacy backend during transition. For the employee Git Gateway, create a GitHub App installed only on `huiketrailer-website` with repository **Contents: read/write** and **Metadata: read-only** permissions. Store `GITHUB_APP_ID`, `GITHUB_APP_INSTALLATION_ID`, and `GITHUB_APP_PRIVATE_KEY` as Worker secrets. Never commit the private key or installation token. The App must be restricted to the single website repository.

## Apply schema and create the first administrator

From a trusted terminal with Wrangler authenticated to the correct Cloudflare account:

```sh
npx wrangler d1 migrations apply <YOUR_D1_DATABASE_NAME> --remote
CMS_DB_NAME=<YOUR_D1_DATABASE_NAME> node scripts/bootstrap-admin.mjs
```

The bootstrap script prompts for the username and password without echoing the password. It derives the same PBKDF2-SHA256 format used by the Worker and inserts an administrator only when no administrator exists. The password is never placed in shell history or sent to GitHub.

## Current status / limitations

- Employee login, session lookup, logout, account+IP and IP-wide throttling, dummy password verification, and credentialed CORS/preflight handlers are implemented on the development branch.
- PKCE authorization page, one-time code exchange, `/git/settings`, and a repository-scoped GitHub-compatible API proxy backed by server-side GitHub App installation tokens are implemented in code, but not yet production-tested.
- Admin-only employee API supports listing, creating editor accounts, enabling/disabling, password reset, session/token revocation, and audit logging. The visual employee management UI is implemented separately in website PR #8; its production integration remains dependent on this Worker and D1 setup.
- D1 binding, `auth.huiketrailer.com` custom domain, and GitHub App secrets are not configured by this repository; these must be set in the Cloudflare account.
- The separate website repository PR [#8](https://github.com/huike-trailer/huiketrailer-website/pull/8) contains the visual employee management page at `/admin/employees.html`, including create, enable/disable, and password reset flows. It depends on this Worker and D1 setup being deployed and browser-tested.
- Full browser E2E testing of employee login, product edits, image uploads, commits, and publication remains outstanding.
- `admin/config.yml` intentionally remains on the existing GitHub backend. Do not change it until the above work is complete and verified.


## GitHub App gateway credentials (development branch)

Create a GitHub App and install it only on the `huiketrailer-website` repository. Grant only:
- Repository metadata: read-only (required by GitHub).
- Repository contents: read and write.

Set these Worker secrets from a trusted terminal (never paste their values into chat or commit them):

```sh
npx wrangler secret put GITHUB_APP_ID
npx wrangler secret put GITHUB_APP_INSTALLATION_ID
npx wrangler secret put GITHUB_APP_PRIVATE_KEY
```

The private key is the PEM private key downloaded from the GitHub App settings. The Worker signs a short-lived App JWT, exchanges it for an installation token, and uses that token only for the configured repository API request. Installation tokens are not returned to the CMS browser.

The Git Gateway endpoints in the development branch are:
- `GET /git/settings`
- `GET /git/github/user` (read-only employee identity)
- `/git/github/repos/huike-trailer/huiketrailer-website/...` (repository-scoped GitHub REST API)

Do not configure the live Decap CMS to use these endpoints until D1 migrations, Worker secrets/custom domain, and end-to-end browser tests have all been completed.

## Admin employee API (development branch)

All endpoints require an active administrator session cookie and an exact trusted `Origin`:
- `GET /employee-auth/users` — list usernames, roles, status, creation time, and last login (no password data).
- `POST /employee-auth/users` — create an editor account with `{ "username": "...", "password": "at least 12 characters" }`.
- `POST /employee-auth/users/{uuid}/disable` — disable account and revoke its sessions and access tokens.
- `POST /employee-auth/users/{uuid}/enable` — re-enable account.
- `POST /employee-auth/users/{uuid}/reset-password` — set a new password and revoke existing sessions/tokens.

Admin mutations are recorded in `cms_audit_log`. The final active administrator cannot be disabled. The visual employee management screen is maintained separately in website PR #8 and must be deployed only after the Worker API is configured.
