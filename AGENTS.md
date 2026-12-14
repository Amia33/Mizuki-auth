# AGENTS.md

A [Hono](https://hono.dev) app deployed to Vercel. `src/index.ts` is the Hono app (default export); Vercel runs it as the function.

## Files

- `src/index.ts` — validates required env vars, mounts `GET /` and `POST /${ARGON2_PATH}`, applies the body limit and 404 handler.
- `src/routes/verify.ts` — the verify handler: content type, signature, nonce, payload, hash params, Argon2.
- `src/hmac.ts` — parses and verifies the `CfVercel-Sig` HMAC-SHA-256 header, including the clock-skew window.
- `src/nonce.ts` — Upstash Redis nonce store (`SET NX EX`); unavailable store fails closed.
- `src/validation.ts` — request payload shape plus password/hash rules.
- `src/argon2.ts` — Argon2id options, recommended-params check, and password verification.

## Run

This project uses pnpm (`pnpm-lock.yaml`). The only `package.json` script is `prepare` (`husky`), so run tooling through `pnpm exec`:

- `pnpm install`
- `pnpm exec tsc --noEmit` type-checks.
- `pnpm exec eslint .` lints.
- `pnpm exec prettier --check .` checks formatting.
- `vc dev` starts the local server (needs the Vercel CLI). It is for humans; do not start it to check your work.
- `vc build` builds locally.
- `vc deploy` deploys.

Commits run `pnpm lint-staged` (eslint + prettier on staged files) via the Husky `pre-commit` hook.

## Hono CLI

Run `pnpm exec hono --help` first, and use the CLI instead of a dev server.

## Docs

Fetch https://hono.dev/llms.txt to find the page, then fetch it with the `Accept: text/markdown` header, for example `curl -H "Accept: text/markdown" https://hono.dev/docs/guides/best-practices`.
