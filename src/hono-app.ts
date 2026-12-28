import { isIP } from "node:net";
import { Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
import { validatePasswordHash, verifyPassword } from "./argon2.js";
import {
  MAX_BODY_BYTES,
  NONCE_TTL_SECONDS,
  PASSWORD_MAX_LENGTH,
  SLUG_MAX_LENGTH,
  type VerifierConfig,
} from "./config.js";
import {
  VERIFY_HEADERS,
  buildCanonicalString,
  isValidNonce,
  isValidSignatureFormat,
  parseTimestampHeader,
  verifySignature,
} from "./crypto.js";
import {
  ERRCODES,
  errorResponse,
  jsonResponse,
  type Errcode,
  type VerifyResponseBody,
} from "./errors.js";
import { logEvent } from "./log.js";
import { StoreError, type RateLimitBlock, type VerifyStore } from "./store.js";

const PASSWORD_PATTERN = new RegExp(
  `^[A-Za-z0-9!@#$%^&*]{1,${PASSWORD_MAX_LENGTH}}$`,
);
const SLUG_PATTERN = new RegExp(`^[a-z0-9-]{1,${SLUG_MAX_LENGTH}}$`);

interface VerifyPayload {
  slug: string;
  password: string;
  passwordHash: string;
  clientIp: string;
}

interface LogState {
  clientIp: string | null;
  timestampAgeSeconds: number | null;
  nonceResult: "skipped" | "fresh" | "replayed";
  rateLimited: boolean;
  rateLimitBlock: RateLimitBlock | null;
}

function logVerify(
  startedAt: number,
  status: number,
  body: VerifyResponseBody,
  state: LogState,
): void {
  const outcome = body.valid
    ? "valid"
    : body.errcode === ERRCODES.INVALID_PASSWORD
      ? "invalid"
      : status >= 500
        ? "error"
        : "rejected";
  logEvent("info", "verify", {
    outcome,
    errcode: body.errcode ?? null,
    status,
    clientIp: state.clientIp,
    timestampAgeSeconds: state.timestampAgeSeconds,
    nonceResult: state.nonceResult,
    rateLimited: state.rateLimited,
    rateLimitBlock: state.rateLimitBlock,
    durationMs: Math.round(performance.now() - startedAt),
  });
}

function parseJson(
  rawBody: Buffer,
): { ok: true; value: unknown } | { ok: false } {
  try {
    return { ok: true, value: JSON.parse(rawBody.toString("utf8")) as unknown };
  } catch {
    return { ok: false };
  }
}

function extractClientIp(value: unknown): string | null {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return null;
  }
  const candidate = (value as Record<string, unknown>).clientIp;
  if (typeof candidate === "string" && isIP(candidate) !== 0) return candidate;
  return null;
}

function parsePayload(
  value: unknown,
):
  | { ok: true; payload: VerifyPayload }
  | { ok: false; status: number; errcode: Errcode } {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return { ok: false, status: 400, errcode: ERRCODES.INVALID_BODY };
  }
  const obj = value as Record<string, unknown>;
  if (Object.keys(obj).length !== 4) {
    return { ok: false, status: 400, errcode: ERRCODES.INVALID_BODY };
  }
  const { slug, password, passwordHash, clientIp } = obj;
  if (
    typeof slug !== "string" ||
    typeof password !== "string" ||
    typeof passwordHash !== "string" ||
    typeof clientIp !== "string"
  ) {
    return { ok: false, status: 400, errcode: ERRCODES.INVALID_BODY };
  }
  if (!SLUG_PATTERN.test(slug)) {
    return { ok: false, status: 400, errcode: ERRCODES.INVALID_SLUG };
  }
  if (!PASSWORD_PATTERN.test(password)) {
    return { ok: false, status: 400, errcode: ERRCODES.INVALID_BODY };
  }
  if (isIP(clientIp) === 0) {
    return { ok: false, status: 400, errcode: ERRCODES.INVALID_BODY };
  }
  return { ok: true, payload: { slug, password, passwordHash, clientIp } };
}

export function createApp(
  config: VerifierConfig,
  store: VerifyStore,
  app: Hono = new Hono(),
): Hono {
  app.get("/", () => jsonResponse(200, { ok: true }));

  const requestStarts = new WeakMap<object, number>();

  app.post(
    `/${config.verifyPath}`,
    async (c, next) => {
      requestStarts.set(c, performance.now());
      await next();
    },
    bodyLimit({
      maxSize: MAX_BODY_BYTES,
      onError: (c) => {
        const startedAt = requestStarts.get(c) ?? performance.now();
        logEvent("warn", "verify_rejected", {
          reason: "body_too_large",
          status: 413,
          durationMs: Math.round(performance.now() - startedAt),
        });
        return errorResponse(413, ERRCODES.INVALID_BODY);
      },
    }),
    async (c) => {
      const startedAt = performance.now();
      const state: LogState = {
        clientIp: null,
        timestampAgeSeconds: null,
        nonceResult: "skipped",
        rateLimited: false,
        rateLimitBlock: null,
      };
      const finish = (status: number, body: VerifyResponseBody): Response => {
        logVerify(startedAt, status, body, state);
        return jsonResponse(status, body);
      };
      const fail = (status: number, errcode: Errcode): Response =>
        finish(status, { valid: false, errcode });

      try {
        const contentType = c.req.header("content-type")?.trim().toLowerCase();
        if (contentType !== "application/json") {
          return fail(415, ERRCODES.INVALID_BODY);
        }
        const host = c.req.header("host")?.trim().toLowerCase();
        if (!host || host !== config.verifyHost) {
          return fail(401, ERRCODES.INVALID_SIGNATURE);
        }
        const timestamp = parseTimestampHeader(
          c.req.header(VERIFY_HEADERS.timestamp),
          Math.floor(Date.now() / 1000),
        );
        if (!timestamp.ok) {
          state.timestampAgeSeconds = timestamp.ageSeconds;
          return fail(
            401,
            timestamp.reason === "expired"
              ? ERRCODES.EXPIRED_REQUEST
              : ERRCODES.INVALID_SIGNATURE,
          );
        }
        state.timestampAgeSeconds = timestamp.ageSeconds;

        const nonce = c.req.header(VERIFY_HEADERS.nonce);
        if (!isValidNonce(nonce)) {
          return fail(401, ERRCODES.INVALID_SIGNATURE);
        }
        const signature = c.req.header(VERIFY_HEADERS.signature);
        if (!isValidSignatureFormat(signature)) {
          return fail(401, ERRCODES.INVALID_SIGNATURE);
        }

        const rawBody = Buffer.from(await c.req.arrayBuffer());
        const canonical = buildCanonicalString({
          timestamp: timestamp.timestamp,
          nonce,
          verifyPath: config.verifyPath,
          verifyHost: config.verifyHost,
          rawBody,
        });
        if (!verifySignature(config.authHmacSecret, canonical, signature)) {
          return fail(401, ERRCODES.INVALID_SIGNATURE);
        }

        const parsedJson = parseJson(rawBody);
        const clientIp = parsedJson.ok
          ? extractClientIp(parsedJson.value)
          : null;
        state.clientIp = clientIp;

        let rateLimit;
        try {
          rateLimit = await store.checkRateLimit(clientIp ?? "unknown");
        } catch (error) {
          if (error instanceof StoreError) {
            logEvent("warn", "store_error", {
              store: "rate_limit",
              errorName: error.name,
            });
            return fail(503, ERRCODES.SERVICE_UNAVAILABLE);
          }
          throw error;
        }
        if (!rateLimit.allowed) {
          state.rateLimited = true;
          state.rateLimitBlock = rateLimit.blockedBy ?? null;
          return fail(429, ERRCODES.RATE_LIMITED);
        }

        let nonceFresh: boolean;
        try {
          nonceFresh = await store.consumeNonce(nonce, NONCE_TTL_SECONDS);
        } catch (error) {
          if (error instanceof StoreError) {
            logEvent("warn", "store_error", {
              store: "nonce",
              errorName: error.name,
            });
            return fail(503, ERRCODES.SERVICE_UNAVAILABLE);
          }
          throw error;
        }
        if (!nonceFresh) {
          state.nonceResult = "replayed";
          return fail(401, ERRCODES.REPLAY_DETECTED);
        }
        state.nonceResult = "fresh";

        if (!parsedJson.ok) {
          return fail(400, ERRCODES.INVALID_BODY);
        }
        const parsed = parsePayload(parsedJson.value);
        if (!parsed.ok) {
          return fail(parsed.status, parsed.errcode);
        }
        const hashValidation = validatePasswordHash(
          parsed.payload.passwordHash,
        );
        if (!hashValidation.ok) {
          return fail(400, hashValidation.errcode);
        }

        let valid: boolean;
        try {
          valid = await verifyPassword(
            parsed.payload.passwordHash,
            parsed.payload.password,
            config.argon2Pepper,
          );
        } catch {
          return fail(500, ERRCODES.VERIFY_ERROR);
        }
        if (valid) {
          return finish(200, { valid: true });
        }
        return finish(200, {
          valid: false,
          errcode: ERRCODES.INVALID_PASSWORD,
        });
      } catch {
        return fail(500, ERRCODES.VERIFY_ERROR);
      }
    },
  );

  return app;
}
