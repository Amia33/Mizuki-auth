# Mizuki-auth

Argon2 verification helper for Mizuki-blog  
Following is the template's original README content.

## Argon2 verify endpoint

`POST /${ARGON2_PATH}` verifies a password hash without exposing the route name.

Environment variables (Vercel Project Settings → Environment Variables):

| Variable          | Required | Purpose                                            |
| ----------------- | -------- | -------------------------------------------------- |
| `ARGON2_PATH`     | yes      | Secret path segment, for example `verify-a1b2c3d4` |
| `ARGON2_SECRET`   | yes      | Argon2 pepper used when the hash was generated     |
| `ARGON2_HMAC_KEY` | yes      | Shared key used to sign requests from the Worker   |

The app exposes only `GET /` and `POST /${ARGON2_PATH}`. If any of
`ARGON2_PATH`, `ARGON2_SECRET`, or `ARGON2_HMAC_KEY` is unset, only `GET /` is
registered and the verify route does not exist. If [Deployment
Protection](https://vercel.com/docs/deployment-protection) is enabled, configure
its bypass at the Vercel level; the app does not read
`x-vercel-protection-bypass`.

Generate the secrets locally, then paste them into the Vercel dashboard:

```sh
# 32 random bytes, hex-encoded (64 characters). Run this twice:
# once for ARGON2_SECRET, once for ARGON2_HMAC_KEY.
openssl rand -hex 32

# 16-byte random path segment
openssl rand -hex 16
```

The Worker signs `<timestamp>.<sha256-hex-of-body>` with HMAC-SHA-256 and sends
`<timestamp>.<hmac-hex>` in `CfVercel-Sig`. Timestamps outside ±30 seconds are
rejected.

```ts
const body = JSON.stringify({ user_input: password, desired_hash: storedHash });
const timestamp = String(Math.floor(Date.now() / 1000));
const toHex = (bytes: Uint8Array) =>
  [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");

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
      new TextEncoder().encode(`${timestamp}.${bodyDigest}`),
    ),
  ),
);

const res = await fetch(`${VERCEL_ORIGIN}/${env.ARGON2_PATH}`, {
  method: "POST",
  redirect: "manual",
  headers: {
    "content-type": "application/json",
    "x-vercel-protection-bypass": env.VERCEL_AUTOMATION_BYPASS_SECRET,
    "CfVercel-Sig": `${timestamp}.${mac}`,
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

`user_input` may only contain `A-Z`, `a-z`, `0-9`, and `!@#$%^&*`. Hashes that
do not use the recommended parameters (`m=19456`, `t=2`, `p=1`) return
`{ success: false }` without being verified.

- `200 { success: true }` — password matches.
- `200 { success: false }` — password does not match, or the hash does not use
  the recommended parameters.
- `400` — invalid JSON, body shape, password characters, or hash format.
- `401` — missing, malformed, or expired `CfVercel-Sig` signature.
- `404` — any path or method other than `GET /` and `POST /${ARGON2_PATH}`,
  including when the `ARGON2_*` variables are not configured.

## Test production

`scripts/test-production.mjs` signs real requests and checks the success,
wrong-password, tampered-signature, expired-timestamp, and missing-header cases.

Fill in the `CONFIG` block at the top of the script (secrets stay in the file
instead of your shell environment), then run:

```sh
pnpm test:prod
```

```js
const CONFIG = {
  VERCEL_ORIGIN: "https://your-project.vercel.app",
  ARGON2_PATH: "verify-a1b2c3d4",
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
