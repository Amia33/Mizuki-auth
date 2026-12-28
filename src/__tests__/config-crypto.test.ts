import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  ConfigError,
  RATE_LIMIT_GLOBAL_PER_MIN,
  RATE_LIMIT_IP_PER_MIN,
  decodeBase64Secret,
  readConfig,
  strictBase64Decode,
  validateVerifyHost,
} from "../config.js";
import {
  buildCanonicalString,
  computeSignature,
  isValidNonce,
  parseTimestampHeader,
  verifySignature,
} from "../crypto.js";

const SECRET_32 = Buffer.alloc(32, 0x22);
const PEPPER_32 = Buffer.alloc(32, 0x11);

const VECTOR_BODY = Buffer.from(
  '{"slug":"test-slug","password":"TestPass123!","passwordHash":"hash","clientIp":"203.0.113.1"}',
  "utf8",
);
const VECTOR_PATH = "coroner5456";
const VECTOR_HOST = "example.test";
const VECTOR_CANONICAL = [
  "1700000000",
  "AAAAAAAAAAAAAAAAAAAAAA",
  "POST",
  VECTOR_PATH,
  VECTOR_HOST,
  "application/json",
  "e5c0aa72388bd5c74a7570c4cb88201b48d5d4cf0bf43940d00034d1e2bc56c8",
].join("\n");
const VECTOR_SIGNATURE = "XLHNpJDQwrLntTyHEP79olNPF67HSfjV1hHEC5Q5Kdw";

describe("crypto", () => {
  it("matches the fixed canonical vector and signature", () => {
    const canonical = buildCanonicalString({
      timestamp: "1700000000",
      nonce: "AAAAAAAAAAAAAAAAAAAAAA",
      verifyPath: VECTOR_PATH,
      verifyHost: VECTOR_HOST,
      rawBody: VECTOR_BODY,
    });
    expect(canonical).toBe(VECTOR_CANONICAL);
    expect(computeSignature(SECRET_32, canonical)).toBe(VECTOR_SIGNATURE);
    expect(verifySignature(SECRET_32, canonical, VECTOR_SIGNATURE)).toBe(true);
    expect(verifySignature(SECRET_32, `${canonical}x`, VECTOR_SIGNATURE)).toBe(
      false,
    );
    expect(verifySignature(SECRET_32, canonical, "A".repeat(43))).toBe(false);
    expect(verifySignature(SECRET_32, canonical, "short")).toBe(false);
  });

  it("validates nonces", () => {
    expect(isValidNonce(Buffer.alloc(16, 1).toString("base64url"))).toBe(true);
    expect(isValidNonce(Buffer.alloc(32, 1).toString("base64url"))).toBe(true);
    expect(isValidNonce("short")).toBe(false);
    expect(isValidNonce(Buffer.alloc(15, 1).toString("base64url"))).toBe(false);
    expect(isValidNonce("A".repeat(129))).toBe(false);
    expect(isValidNonce("not valid base64url!!")).toBe(false);
    expect(isValidNonce(undefined)).toBe(false);
  });

  it("validates timestamps within the skew window", () => {
    const now = 1_700_000_000;
    expect(parseTimestampHeader(String(now - 60), now)).toMatchObject({
      ok: true,
      ageSeconds: 60,
    });
    expect(parseTimestampHeader(String(now + 60), now)).toMatchObject({
      ok: true,
      ageSeconds: -60,
    });
    expect(parseTimestampHeader(String(now - 61), now)).toMatchObject({
      ok: false,
      reason: "expired",
    });
    expect(parseTimestampHeader(String(now + 61), now)).toMatchObject({
      ok: false,
      reason: "expired",
    });
    expect(parseTimestampHeader(undefined, now)).toMatchObject({
      ok: false,
      reason: "format",
    });
    expect(parseTimestampHeader("12.5", now)).toMatchObject({
      ok: false,
      reason: "format",
    });
    expect(parseTimestampHeader(`0${now}`, now)).toMatchObject({
      ok: false,
      reason: "format",
    });
  });
});

describe("config", () => {
  let errorSpy: ReturnType<typeof vi.spyOn>;

  beforeEach(() => {
    errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  const baseEnv = {
    VERIFY_PATH: "coroner5456",
    VERIFY_HOST: "example.test",
    ARGON2_PEPPER: PEPPER_32.toString("base64"),
    AUTH_HMAC_SECRET: SECRET_32.toString("base64"),
  };

  it("uses calibrated rate limit constants", () => {
    expect(RATE_LIMIT_IP_PER_MIN).toBe(10);
    expect(RATE_LIMIT_GLOBAL_PER_MIN).toBe(300);
  });

  it("accepts valid config", () => {
    const config = readConfig(baseEnv);
    expect(config.verifyPath).toBe("coroner5456");
    expect(config.verifyHost).toBe("example.test");
    expect(config.authHmacSecret.equals(SECRET_32)).toBe(true);
    expect(config.argon2Pepper.equals(PEPPER_32)).toBe(true);
  });

  it("accepts localhost with port as VERIFY_HOST", () => {
    expect(validateVerifyHost("localhost:3000")).toBe(true);
    expect(validateVerifyHost("example.vercel.app")).toBe(true);
    expect(validateVerifyHost("https://example.test")).toBe(false);
    expect(validateVerifyHost("example.test/path")).toBe(false);
    expect(validateVerifyHost("EXAMPLE.TEST")).toBe(false);
    expect(validateVerifyHost("example.test?x=1")).toBe(false);
    expect(validateVerifyHost("example.test:99999")).toBe(false);
    expect(validateVerifyHost("a b")).toBe(false);
  });

  it.each([
    ["missing", undefined],
    ["empty", ""],
    ["leading slash", "/coroner5456"],
    ["trailing slash", "coroner5456/"],
    ["uppercase", "Coroner5456"],
    ["hyphen", "coroner-5456"],
    ["space", "coroner 5456"],
    ["too long", "a".repeat(129)],
  ])("rejects invalid VERIFY_PATH (%s)", (_label, value) => {
    expect(() => readConfig({ ...baseEnv, VERIFY_PATH: value })).toThrow(
      ConfigError,
    );
  });

  it.each([
    ["missing", undefined],
    ["empty", ""],
    ["scheme", "https://example.test"],
    ["path", "example.test/verify"],
    ["uppercase", "Example.Test"],
    ["query", "example.test?x=1"],
    ["space", "example test"],
  ])("rejects invalid VERIFY_HOST (%s)", (_label, value) => {
    expect(() => readConfig({ ...baseEnv, VERIFY_HOST: value })).toThrow(
      ConfigError,
    );
  });

  it.each([
    ["missing", undefined],
    ["empty", ""],
    ["invalid chars", "not base64!!"],
    ["short secret", Buffer.alloc(31, 1).toString("base64")],
    ["unpadded", Buffer.alloc(32, 1).toString("base64").replace(/=+$/, "")],
  ])("rejects invalid AUTH_HMAC_SECRET (%s)", (_label, value) => {
    expect(() => readConfig({ ...baseEnv, AUTH_HMAC_SECRET: value })).toThrow(
      ConfigError,
    );
  });

  it("throws and logs safely for missing/invalid pepper", () => {
    const shortPepper = Buffer.alloc(31, 1).toString("base64");
    for (const value of [undefined, "", "not base64!!", shortPepper]) {
      let thrown: unknown;
      try {
        readConfig({ ...baseEnv, ARGON2_PEPPER: value });
      } catch (error) {
        thrown = error;
      }
      expect(thrown).toBeInstanceOf(ConfigError);
      const message = (thrown as Error).message;
      expect(message).not.toContain(baseEnv.AUTH_HMAC_SECRET);
      expect(message).not.toContain(PEPPER_32.toString("base64"));
      if (value) expect(message).not.toContain(value);
    }
    expect(errorSpy).toHaveBeenCalled();
    for (const call of errorSpy.mock.calls) {
      const text = call.map(String).join(" ");
      expect(text).not.toContain(baseEnv.AUTH_HMAC_SECRET);
      expect(text).not.toContain(PEPPER_32.toString("base64"));
      expect(text).not.toContain(shortPepper);
    }
  });

  it("strictly decodes base64", () => {
    const encoded = SECRET_32.toString("base64");
    expect(strictBase64Decode(encoded)?.equals(SECRET_32)).toBe(true);
    expect(strictBase64Decode(`${encoded}\n`)).toBeNull();
    expect(strictBase64Decode(encoded.replace(/=+$/, ""))).toBeNull();
    expect(strictBase64Decode("")).toBeNull();
    expect(decodeBase64Secret(encoded)?.length).toBe(32);
    expect(
      decodeBase64Secret(Buffer.alloc(31, 1).toString("base64")),
    ).toBeNull();
  });
});
