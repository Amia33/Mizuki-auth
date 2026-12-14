// POST /${ARGON2_PATH}: validates the content type, verifies the request signature,
// consumes the nonce, parses the payload, and checks the password with Argon2.
import type { Context, Handler } from "hono";
import { usesRecommendedParams, verifyPassword } from "../argon2.js";
import { SIGNATURE_HEADER, verifyRequestSignature } from "../hmac.js";
import type { NonceStore } from "../nonce.js";
import { parseVerifyPayload } from "../validation.js";

type ErrorCode =
  | "unauthorized"
  | "bad_request"
  | "unsupported_media_type"
  | "unsupported_hash"
  | "verify_failed"
  | "internal";

type VerifyHandlerOptions = {
  hmacKey: string;
  pepper: string;
  nonces: NonceStore;
};

const EXPECTED_CONTENT_TYPE = "application/json; charset=utf-8";

const respond = (
  c: Context,
  body: { success: boolean; error?: ErrorCode },
  status: 200 | 400 | 401 | 415 | 500 = 200,
) => {
  c.header("Cache-Control", "no-store");
  return c.json(body, status);
};

export const createVerifyHandler =
  ({ hmacKey, pepper, nonces }: VerifyHandlerOptions): Handler =>
  async (c) => {
    const contentType = c.req.header("content-type")?.toLowerCase();

    if (contentType !== EXPECTED_CONTENT_TYPE) {
      return respond(
        c,
        { success: false, error: "unsupported_media_type" },
        415,
      );
    }

    const rawBody = await c.req.text();

    const signature = verifyRequestSignature(
      c.req.header(SIGNATURE_HEADER),
      rawBody,
      hmacKey,
    );

    if (!signature) {
      return respond(c, { success: false, error: "unauthorized" }, 401);
    }

    let fresh: boolean;
    try {
      fresh = await nonces.consume(signature.nonce);
    } catch (error) {
      console.error(
        "nonce store unavailable:",
        error instanceof Error ? error.message : error,
      );
      return respond(c, { success: false, error: "internal" }, 500);
    }

    if (!fresh) {
      console.error("replayed nonce:", signature.nonce);
      return respond(c, { success: false, error: "unauthorized" }, 401);
    }

    let payload: unknown;
    try {
      payload = JSON.parse(rawBody);
    } catch {
      return respond(c, { success: false, error: "bad_request" }, 400);
    }

    const parsed = parseVerifyPayload(payload);
    if (!parsed) {
      return respond(c, { success: false, error: "bad_request" }, 400);
    }

    if (!usesRecommendedParams(parsed.desiredHash)) {
      return respond(c, { success: false, error: "unsupported_hash" }, 400);
    }

    let success: boolean;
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
      return respond(c, { success: false, error: "verify_failed" }, 500);
    }

    return respond(c, success ? { success: true } : { success: false });
  };
