export const TIMESTAMP_SKEW_SECONDS = 60;
export const NONCE_TTL_SECONDS = 130;
export const RATE_LIMIT_IP_PER_MIN = 10;
export const RATE_LIMIT_GLOBAL_PER_MIN = 30;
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

export interface VerifierConfig {
  verifyPath: string;
  verifyHost: string;
  authHmacSecret: Buffer;
  argon2Pepper: Buffer | null;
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
    throw new ConfigError(
      `Invalid config: VERIFY_PATH must be a lowercase a-z0-9 segment (1-${VERIFY_PATH_MAX_LENGTH} chars)`,
    );
  }
  const verifyHost = env.VERIFY_HOST;
  if (!verifyHost || !validateVerifyHost(verifyHost)) {
    throw new ConfigError(
      "Invalid config: VERIFY_HOST must be a lowercase host[:port] without scheme or path",
    );
  }
  const authHmacSecret = decodeBase64Secret(env.AUTH_HMAC_SECRET);
  if (!authHmacSecret) {
    throw new ConfigError(
      `Invalid config: AUTH_HMAC_SECRET must be base64 of at least ${MIN_SECRET_BYTES} bytes`,
    );
  }
  const argon2Pepper = decodeBase64Secret(env.ARGON2_PEPPER);
  if (!argon2Pepper) {
    console.error("Config error: ARGON2_PEPPER is missing or invalid");
  }
  return { verifyPath, verifyHost, authHmacSecret, argon2Pepper };
}
