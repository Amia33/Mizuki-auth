# Mizuki-auth

Argon2 verification helper for Mizuki-blog  
Following is the template's original README content.

## Argon2 verify endpoint

`POST /${ARGON2_PATH}` verifies a password hash without exposing the route name.

Environment variables (Vercel Project Settings → Environment Variables):

| Variable            | Required | Purpose                                                                            |
| ------------------- | -------- | ---------------------------------------------------------------------------------- |
| `ARGON2_PATH`       | yes      | Secret path segment, lowercase `a-z` and `0-9` only (for example `verifya1b2c3d4`) |
| `ARGON2_SECRET`     | yes      | Argon2 pepper used when the hash was generated, 64 lowercase hex characters        |
| `ARGON2_HMAC_KEY`   | yes      | Shared key used to sign requests from the Worker, 64 lowercase hex characters      |
| `KV_REST_API_URL`   | yes      | Upstash Redis REST URL from the Vercel integration                                 |
| `KV_REST_API_TOKEN` | yes      | Upstash Redis REST token from the Vercel integration                               |

The app validates all of these at startup and throws if one is missing or
malformed, so a bad deploy fails loudly instead of silently dropping the route.
It exposes only `GET /` and `POST /${ARGON2_PATH}`. If [Deployment
Protection](https://vercel.com/docs/deployment-protection) is enabled, configure
its bypass at the Vercel level; the app does not read
`x-vercel-protection-bypass`. Both the HMAC key and the pepper are used as UTF-8
strings (64 ASCII bytes), not decoded from hex — keep both sides identical.

Generate the secrets locally, then paste them into the Vercel dashboard:

```sh
# 32 random bytes, hex-encoded (64 characters). Run this twice:
# once for ARGON2_SECRET, once for ARGON2_HMAC_KEY.
openssl rand -hex 32

# 16-byte random path segment
openssl rand -hex 16
```

The Worker signs `<timestamp>.<nonce>.<sha256-hex-of-body>` with HMAC-SHA-256 and
sends `<timestamp>.<nonce>.<hmac-hex>` in `CfVercel-Sig`. `nonce` is 16 random
bytes as 32 lowercase hex characters. Timestamps older than 30 seconds or more
than 5 seconds in the future are rejected, and each nonce is accepted once
(stored in Upstash Redis for 60 seconds), so replayed requests return `401`.

```ts
const toHex = (bytes: Uint8Array) =>
  [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");

const body = JSON.stringify({ user_input: password, desired_hash: storedHash });
const timestamp = String(Math.floor(Date.now() / 1000));
const nonce = toHex(crypto.getRandomValues(new Uint8Array(16)));

const bodyDigest = toHex(
  new Uint8Array(
    await crypto.subtle.digest("SHA-256", new TextEncoder().encode(body)),
  ),
);
const key = await crypto.subtle.importKey(
  "raw",
  new TextEncoder().encode(env.ARGON2_HMAC_KEY),
  { name: "HMAC", hash: "SHA-256" },
  false,
  ["sign"],
);
const mac = toHex(
  new Uint8Array(
    await crypto.subtle.sign(
      "HMAC",
      key,
      new TextEncoder().encode(`${timestamp}.${nonce}.${bodyDigest}`),
    ),
  ),
);

const res = await fetch(`${VERCEL_ORIGIN}/${env.ARGON2_PATH}`, {
  method: "POST",
  redirect: "manual",
  headers: {
    "content-type": "application/json; charset=utf-8",
    "x-vercel-protection-bypass": env.VERCEL_AUTOMATION_BYPASS_SECRET,
    "CfVercel-Sig": `${timestamp}.${nonce}.${mac}`,
  },
  body,
});

const { success } = (await res.json()) as { success: boolean };
```

The hash must be produced with the same secret bytes and `argon2id` defaults:

```ts
import { argon2id, hash } from "argon2";

const desired_hash = await hash(password, {
  type: argon2id,
  memoryCost: 19456, // 19 MiB
  timeCost: 2,
  parallelism: 1,
  secret: Buffer.from(process.env.ARGON2_SECRET!, "utf8"),
});
```

`user_input` may only contain `A-Z`, `a-z`, `0-9`, and `!@#$%^&*` and may be at
most 128 characters. Request bodies are capped at 1 KiB.

- `200 { success: true }` — password matches.
- `200 { success: false }` — password does not match. No `error` field is set.
- `400 { success: false, error: "bad_request" }` — invalid JSON, body shape,
  password characters, or hash format.
- `401 { success: false, error: "unauthorized" }` — missing, malformed, stale,
  future-dated, tampered, or replayed `CfVercel-Sig` signature.
- `413 { success: false, error: "payload_too_large" }` — body exceeds 1 KiB.
- `415 { success: false, error: "unsupported_media_type" }` — content type is
  not exactly `application/json; charset=utf-8`.
- `400 { success: false, error: "unsupported_hash" }` — the hash does not use
  `m=19456`, `t=2`, `p=1`; it is not verified.
- `500 { success: false, error: "verify_failed" }` — Argon2 threw.
- `500 { success: false, error: "internal" }` — the Upstash nonce store is
  unavailable (the endpoint fails closed).
- `404` — any path or method other than `GET /` and `POST /${ARGON2_PATH}`.

## Test production

`scripts/test-production.mjs` signs real requests and checks the success,
wrong-password, tampered-signature, expired/future timestamp, missing-header,
nonce-replay, oversized-body, content-type, malformed-JSON, and
unsupported-hash cases.

Fill in the `CONFIG` block at the top of the script (secrets stay in the file
instead of your shell environment), then run:

```sh
pnpm test:prod
```

```js
const CONFIG = {
  VERCEL_ORIGIN: "https://your-project.vercel.app",
  ARGON2_PATH: "verifya1b2c3d4",
  ARGON2_HMAC_KEY: "<64-hex>",
  ARGON2_SECRET: "<64-hex>",
  VERCEL_AUTOMATION_BYPASS_SECRET: "",
  TEST_PASSWORD: "TestPassword1!",
  TEST_WRONG_PASSWORD: "WrongPassword1!",
  TEST_HASH: "",
};
```

Set `TEST_HASH` instead of `ARGON2_SECRET` to use a precomputed hash, and
`TEST_PASSWORD`/`TEST_WRONG_PASSWORD` to change the test credentials (the
password charset must match the rules above). Do not commit a filled-in
`CONFIG`.

## Template README

Prerequisites:

- [Vercel CLI](https://vercel.com/docs/cli) installed globally

To develop locally:

```
npm install
vc dev
```

```
open http://localhost:3000
```

To build locally:

```
npm install
vc build
```

To deploy:

```
npm install
vc deploy
```
