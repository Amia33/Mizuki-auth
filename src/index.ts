import { Hono } from "hono";
import { createVerifyHandler } from "./routes/verify.js";

const app = new Hono();

const welcomeStrings = [
  "Hello Hono!",
  "To learn more about Hono on Vercel, visit https://vercel.com/docs/frameworks/backend/hono",
];

app.get("/", (c) => {
  return c.text(welcomeStrings.join("\n\n"));
});

const secretPath = process.env.ARGON2_PATH?.replace(/^\/+|\/+$/g, "");
const hmacKey = process.env.ARGON2_HMAC_KEY;
const pepper = process.env.ARGON2_SECRET;

if (secretPath && hmacKey && pepper) {
  app.post(`/${secretPath}`, createVerifyHandler({ hmacKey, pepper }));
}

export default app;
