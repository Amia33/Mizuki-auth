# Mizuki-auth

Argon2 verification helper for Mizuki-blog  
Following is the template's original README content.

## Argon2 verify endpoint

`POST /${ARGON2_PATH}` verifies a password hash without exposing the route name.

Environment variables (Vercel Project Settings → Environment Variables):

| Variable        | Required | Purpose                                            |
| --------------- | -------- | -------------------------------------------------- |
| `ARGON2_PATH`   | yes      | Secret path segment, for example `verify-a1b2c3d4` |
| `ARGON2_SECRET` | yes      | Argon2 pepper used when the hash was generated     |

The app exposes only `GET /` and `POST /${ARGON2_PATH}`. If `ARGON2_PATH` is
unset, only `GET /` is registered. If [Deployment
Protection](https://vercel.com/docs/deployment-protection) is enabled, configure
its bypass at the Vercel level; the app does not read
`x-vercel-protection-bypass`.

Generate the secrets locally, then paste them into the Vercel dashboard:

```sh
# 32-byte pepper, hex-encoded (no quoting issues in .env files)
openssl rand -hex 32

# 16-byte random path segment
openssl rand -hex 16
```

Request from the Cloudflare Worker:

```ts
const res = await fetch(`${VERCEL_ORIGIN}/${env.ARGON2_PATH}`, {
  method: "POST",
  headers: {
    "content-type": "application/json",
  },
  body: JSON.stringify({ user_input: password, desired_hash: storedHash }),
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
- `404` — any path or method other than `GET /` and `POST /${ARGON2_PATH}`.
- `500` — `ARGON2_SECRET` is not configured.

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
