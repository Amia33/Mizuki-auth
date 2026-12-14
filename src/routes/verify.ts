import type { Context, Handler } from "hono";
import { usesRecommendedParams, verifyPassword } from "../argon2.js";
import { SIGNATURE_HEADER, verifyRequestSignature } from "../hmac.js";
import { parseVerifyPayload } from "../validation.js";

type VerifyHandlerOptions = {
  hmacKey: string;
  pepper: string;
};

const respond = (
  c: Context,
  success: boolean,
  status: 200 | 400 | 401 = 200,
) => {
  c.header("Cache-Control", "no-store");
  return c.json({ success }, status);
};

export const createVerifyHandler =
  ({ hmacKey, pepper }: VerifyHandlerOptions): Handler =>
  async (c) => {
    const rawBody = await c.req.text();

    if (
      !verifyRequestSignature(c.req.header(SIGNATURE_HEADER), rawBody, hmacKey)
    ) {
      return respond(c, false, 401);
    }

    let payload: unknown;
    try {
      payload = JSON.parse(rawBody);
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
