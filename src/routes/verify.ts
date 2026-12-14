import type { Context, Handler } from "hono";
import { usesRecommendedParams, verifyPassword } from "../argon2.js";
import { parseVerifyPayload } from "../validation.js";

const respond = (
  c: Context,
  success: boolean,
  status: 200 | 400 | 500 = 200,
) => {
  c.header("Cache-Control", "no-store");
  return c.json({ success }, status);
};

export const verifyHandler: Handler = async (c) => {
  const pepper = process.env.ARGON2_SECRET;

  if (!pepper) {
    console.error("Missing ARGON2_SECRET environment variable");
    return respond(c, false, 500);
  }

  let payload: unknown;
  try {
    payload = await c.req.json();
  } catch {
    return respond(c, false, 400);
  }

  const parsed = parseVerifyPayload(payload);
  if (!parsed) {
    return respond(c, false, 400);
  }

  if (!usesRecommendedParams(parsed.desiredHash)) {
    return respond(c, false);
  }

  let success = false;
  try {
    success = await verifyPassword(
      parsed.userInput,
      parsed.desiredHash,
      pepper,
    );
  } catch (error) {
    console.error(
      "argon2 verify failed:",
      error instanceof Error ? error.message : error,
    );
  }

  return respond(c, success);
};
