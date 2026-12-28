# AGENTS.md

A [Hono](https://hono.dev) app deployed to Vercel. The Hono app is `src/index.ts` (default export); Vercel runs it as the function.

## Run

The commands below are written for npm. If the project has a `pnpm-lock.yaml`, `yarn.lock`, or `bun.lock`, use that package manager instead.

- `pnpm install`
- `pnpm dev` starts the local server with the in-memory store (loads `.env`).
- `pnpm typecheck` / `pnpm test` run checks and unit tests.
- `pnpm test:e2e` reads `E2E_*` from `.env.e2e` (gitignored) or CI env; never put secret values in the tracked script.
- `vc dev` starts the local server (needs the Vercel CLI). It is for humans; do not start it to check your work.
- `vc deploy` deploys.

Required env at startup: `VERIFY_PATH`, `VERIFY_HOST`, `ARGON2_PEPPER`, and `AUTH_HMAC_SECRET`; invalid values fail cold start. Deployment Protection (Vercel Authentication + Protection Bypass for Automation) setup is documented in `README.md`; do not change production/Vercel settings from an agent session unless asked.

## Hono CLI

Run `npx hono --help` first, and use the CLI instead of a dev server.

## Docs

Fetch https://hono.dev/llms.txt to find the page, then fetch it with the `Accept: text/markdown` header, for example `curl -H "Accept: text/markdown" https://hono.dev/docs/guides/best-practices`.
