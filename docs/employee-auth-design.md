# Employee CMS authentication implementation

## Product requirements

- Each employee has an independent username and password.
- Every active employee receives the editor role and can edit, save, and publish CMS content.
- The website repository remains private; employees must not receive GitHub credentials or repository permissions.
- Existing GitHub OAuth and the current CMS backend remain unchanged until the replacement is fully implemented and verified.

## Architecture

- Cloudflare Worker remains the public API boundary.
- Cloudflare D1 stores employee accounts, password hashes/salts, login throttling state, and hashed session tokens.
- A server-side GitHub fine-grained token is stored only as a Worker secret and restricted to the website repository.
- The Worker validates employee sessions and performs GitHub repository operations server-side.
- Browser code never receives the GitHub token or password hashes.

## D1 schema

The first migration is `migrations/0001_employee_auth.sql`. It creates:
- `cms_users`: unique usernames, password hash/salt, role, active state, lockout counters, and audit timestamps.
- `cms_sessions`: only a hash of each session token, with expiry and revocation fields.
- `cms_login_attempts`: hashed login identities and temporary throttling state.

## Required security properties before production

1. Use a memory-hard password hash where supported, or a carefully parameterized PBKDF2 implementation using Web Crypto; never store plaintext passwords.
2. Generate high-entropy opaque session tokens, store only their SHA-256 hashes, use Secure/HttpOnly/SameSite cookies, and enforce expiry and revocation.
3. Rate-limit login attempts by both normalized username and client network signal; avoid account-enumeration responses.
4. Require HTTPS, validate exact CMS origins, enforce CSRF protection for cookie-authenticated mutations, and set restrictive CORS.
5. Keep the GitHub token in Worker Secrets, scoped to this single repository with Contents read/write and Metadata read only.
6. Implement and test the Decap Git Gateway protocol end-to-end, including authentication response shape, JWT/session validation, file operations, media operations, and status endpoint.
7. Do not change `admin/config.yml` to `git-gateway` until the complete protocol is implemented and integration-tested against the exact Decap CMS version deployed by the site.

## Deployment dependencies

The Worker needs a D1 binding named `DB`, and Worker Secrets for the repository-scoped GitHub token and session signing material. Those account-level resources cannot be created by a GitHub repository commit; they must exist in Cloudflare before deployment.

## Current implementation status

This branch adds the initial D1 schema and this implementation plan only. It does not yet provide employee login or Git Gateway endpoints and is not deployable as the replacement CMS authentication system.
