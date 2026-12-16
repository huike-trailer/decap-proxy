# Employee CMS authentication deployment notes

This repository currently contains the employee password/session foundation only. It is **not yet the production CMS backend** and must not replace the existing GitHub backend until the full Git Gateway API and end-to-end CMS tests are implemented.

## Required Cloudflare resources

1. Create a D1 database in the same Cloudflare account as the `decap-proxy` Worker.
2. Add its real database ID to `wrangler.toml` under a `[[d1_databases]]` binding named `CMS_DB`. Never commit a placeholder ID.
3. Attach the Worker to the same-site custom domain `auth.huiketrailer.com`. The browser CMS at `huiketrailer.com` must call this host with `credentials: 'include'`.
4. Keep `GITHUB_OAUTH_SECRET` as a Worker secret. Do not put credentials in this repository.

## Apply schema and create the first administrator

From a trusted terminal with Wrangler authenticated to the correct Cloudflare account:

```sh
npx wrangler d1 migrations apply <YOUR_D1_DATABASE_NAME> --remote
CMS_DB_NAME=<YOUR_D1_DATABASE_NAME> node scripts/bootstrap-admin.mjs
```

The bootstrap script prompts for the username and password without echoing the password. It derives the same PBKDF2-SHA256 format used by the Worker and inserts an administrator only when no administrator exists. The password is never placed in shell history or sent to GitHub.

## Current status / limitations

- Employee login, session lookup, logout, per-username+IP login throttling, dummy password verification, and credentialed CORS/preflight handlers are implemented on the development branch.
- D1 binding and the `auth.huiketrailer.com` custom domain are not configured by this repository.
- There is not yet a secure in-CMS employee invitation/disable UI.
- The complete Git Gateway content API (read, list, commit, media upload, and publication operations) is not yet implemented.
- `admin/config.yml` intentionally remains on the existing GitHub backend. Do not change it until the above work is complete and verified.
