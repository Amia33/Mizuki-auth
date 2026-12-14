// Entrypoint: validates the required environment variables at startup, then wires
// the health route, the secret verify route, the body limit, and the 404 handler.
import { Hono } from "hono";
import type { Context } from "hono";
import { bodyLimit } from "hono/body-limit";
import { createNonceStore } from "./nonce.js";
import { createVerifyHandler } from "./routes/verify.js";

const MAX_BODY_BYTES = 1024;

const requiredEnv = {
  ARGON2_PATH: process.env.ARGON2_PATH,
  ARGON2_HMAC_KEY: process.env.ARGON2_HMAC_KEY,
  ARGON2_SECRET: process.env.ARGON2_SECRET,
  KV_REST_API_URL: process.env.KV_REST_API_URL,
  KV_REST_API_TOKEN: process.env.KV_REST_API_TOKEN,
};

const missingEnv = Object.entries(requiredEnv)
  .filter(([, value]) => !value)
  .map(([name]) => name);

if (missingEnv.length > 0) {
  throw new Error(
    `Missing required environment variables: ${missingEnv.join(", ")}`,
  );
}

const secretPath = requiredEnv.ARGON2_PATH!.replace(/^\/+|\/+$/g, "");
if (!/^[a-z0-9]+$/.test(secretPath)) {
  throw new Error("ARGON2_PATH must only contain lowercase a-z and 0-9");
}

const hmacKey = requiredEnv.ARGON2_HMAC_KEY!;
const pepper = requiredEnv.ARGON2_SECRET!;

for (const [name, value] of [
  ["ARGON2_HMAC_KEY", hmacKey],
  ["ARGON2_SECRET", pepper],
] as const) {
  if (!/^[0-9a-f]{64}$/.test(value)) {
    throw new Error(
      `${name} must be 64 lowercase hex characters (openssl rand -hex 32)`,
    );
  }
}

const nonces = createNonceStore(
  requiredEnv.KV_REST_API_URL!,
  requiredEnv.KV_REST_API_TOKEN!,
);

const app = new Hono();

const welcomeStrings = [
  "Hello Hono!",
  "To learn more about Hono on Vercel, visit https://vercel.com/docs/frameworks/backend/hono",
];

app.get("/", (c) => {
  c.header("Cache-Control", "no-store");
  return c.text(welcomeStrings.join("\n\n"));
});

app.notFound((c) => {
  c.header("Cache-Control", "no-store");
  return c.text("404 Not Found", 404);
});

const onPayloadTooLarge = (c: Context) => {
  c.header("Cache-Control", "no-store");
  return c.json({ success: false, error: "payload_too_large" }, 413);
};

app.post(
  `/${secretPath}`,
  bodyLimit({ maxSize: MAX_BODY_BYTES, onError: onPayloadTooLarge }),
  createVerifyHandler({ hmacKey, pepper, nonces }),
);

export default app;
