# Mizuki-auth

Auth helper for Amia33/Mizuki-blog. A Hono app deployed to Vercel that verifies
signed password checks from the Cloudflare blog Worker.

## Local development

```sh
pnpm install
cp .env.example .env
# fill VERIFY_PATH, VERIFY_HOST, ARGON2_PEPPER, AUTH_HMAC_SECRET
pnpm dev
```

`pnpm dev` uses the in-memory rate-limit/nonce store and listens on
`http://localhost:3000/<VERIFY_PATH>` by default.

## Tests

```sh
pnpm typecheck
pnpm test
pnpm test:e2e
```

The E2E script loads `.env.e2e` if present (gitignored) or reads `E2E_*`
environment variables from CI. Copy the commented E2E entries from
`.env.example` into `.env.e2e`, fill them locally, and never commit real values.
The legacy `E2E_CONFIG` block in `scripts/e2e.ts` must stay blank; the script
exits non-zero if it detects values pasted there.

## Rate limits

- Per IP: 10 requests/minute (caps password guessing; the blog edge limiter also
  enforces 5/minute per IP+slug via `UNLOCK_LIMITER`).
- Global: 300 requests/minute (safety circuit breaker for Argon2/Upstash load).
  Requests must still pass Turnstile at the blog edge.

## Configuration

`VERIFY_PATH`, `VERIFY_HOST`, `ARGON2_PEPPER`, and `AUTH_HMAC_SECRET` are
required. `ARGON2_PEPPER` and `AUTH_HMAC_SECRET` must be base64 of at least 32
bytes (`openssl rand -base64 32`). Missing or invalid values throw `ConfigError`
at startup, so cold start fails instead of serving a broken verifier.

Production uses Upstash Redis via `MIZUKI_KV_REST_API_URL` and
`MIZUKI_KV_REST_API_TOKEN`.

## Vercel Deployment Protection

The verifier is called by the blog Worker using HMAC signing plus the
`x-vercel-protection-bypass` header. To enable protection on Vercel:

1. Project → Settings → Deployment Protection → enable **Vercel Authentication**
   with scope **All Deployments** (protects production, previews, and generated
   URLs). Use **Standard Protection** only if other consumers need public preview
   access; production would then rely on HMAC and rate limits alone.
2. Project → Settings → Deployment Protection → **Protection Bypass for
   Automation** → create a secret for the blog Worker.
3. Store the bypass secret only in the Cloudflare Secrets Store as
   `VERCEL_PROTECTION_BYPASS` (bound through `cloudflare.config.ts` in the blog
   repo). Ensure `VERCEL_VERIFY_URL`/`VERCEL_VERIFY_HOST` point to the protected
   production domain and the Worker sends `x-vercel-protection-bypass`.
4. Rotate the bypass secret when needed and redeploy; do not expose it to preview
   Workers or build branches.
5. Keep the GitHub repository private with minimal collaborators and never commit
   `.env*` files (`.env.e2e` is gitignored).

Note: the Vercel Hobby plan supports personal private GitHub repositories, but
not GitHub organization-owned private repositories (those require a Pro/team
plan).
