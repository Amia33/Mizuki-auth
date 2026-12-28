import { logEvent } from "./log.js";

export const TIMESTAMP_SKEW_SECONDS = 60;
export const NONCE_TTL_SECONDS = 130;
// Per-IP cap: generous for a human, caps online password guessing. The blog
// edge limiter also enforces 5/min per IP+slug (UNLOCK_LIMITER).
export const RATE_LIMIT_IP_PER_MIN = 10;
// Global cap: safety circuit breaker for Argon2/Upstash load, not an
// anti-brute-force control. Exhausting it needs roughly 30 distinct IPs each
// sending at their per-IP cap, and each request also passes Turnstile at the
// blog edge.
export const RATE_LIMIT_GLOBAL_PER_MIN = 300;
export const MAX_BODY_BYTES = 4096;
export const PASSWORD_MAX_LENGTH = 128;
export const SLUG_MAX_LENGTH = 128;
export const VERIFY_PATH_MAX_LENGTH = 128;
export const CANONICAL_CONTENT_TYPE = "application/json";
export const MIN_SECRET_BYTES = 32;

const STRICT_BASE64_PATTERN =
  /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const VERIFY_PATH_PATTERN = new RegExp(
  `^[a-z0-9]{1,${VERIFY_PATH_MAX_LENGTH}}$`,
);
const VERIFY_HOST_PATTERN = /^[a-z0-9.-]+(?::\d{1,5})?$/;

export class ConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ConfigError";
  }
}

function configError(message: string): ConfigError {
  logEvent("error", "config_error", { message });
  return new ConfigError(message);
}

export interface VerifierConfig {
  verifyPath: string;
  verifyHost: string;
  authHmacSecret: Buffer;
  argon2Pepper: Buffer;
}

export function strictBase64Decode(value: string | undefined): Buffer | null {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    !STRICT_BASE64_PATTERN.test(value)
  ) {
    return null;
  }
  const decoded = Buffer.from(value, "base64");
  if (decoded.toString("base64") !== value) return null;
  return decoded;
}

export function decodeBase64Secret(value: string | undefined): Buffer | null {
  const decoded = strictBase64Decode(value);
  if (!decoded || decoded.length < MIN_SECRET_BYTES) return null;
  return decoded;
}

export function validateVerifyHost(value: string): boolean {
  if (!VERIFY_HOST_PATTERN.test(value)) return false;
  try {
    return new URL(`https://${value}`).host === value;
  } catch {
    return false;
  }
}

export function readConfig(
  env: Record<string, string | undefined>,
): VerifierConfig {
  const verifyPath = env.VERIFY_PATH;
  if (!verifyPath || !VERIFY_PATH_PATTERN.test(verifyPath)) {
    throw configError(
      `Invalid config: VERIFY_PATH must be a lowercase a-z0-9 segment (1-${VERIFY_PATH_MAX_LENGTH} chars)`,
    );
  }
  const verifyHost = env.VERIFY_HOST;
  if (!verifyHost || !validateVerifyHost(verifyHost)) {
    throw configError(
      "Invalid config: VERIFY_HOST must be a lowercase host[:port] without scheme or path",
    );
  }
  const authHmacSecret = decodeBase64Secret(env.AUTH_HMAC_SECRET);
  if (!authHmacSecret) {
    throw configError(
      `Invalid config: AUTH_HMAC_SECRET must be base64 of at least ${MIN_SECRET_BYTES} bytes`,
    );
  }
  const argon2Pepper = decodeBase64Secret(env.ARGON2_PEPPER);
  if (!argon2Pepper) {
    throw configError(
      `Invalid config: ARGON2_PEPPER must be base64 of at least ${MIN_SECRET_BYTES} bytes`,
    );
  }
  return { verifyPath, verifyHost, authHmacSecret, argon2Pepper };
}
