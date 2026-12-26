import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import { CANONICAL_CONTENT_TYPE, TIMESTAMP_SKEW_SECONDS } from "./config.js";

export const VERIFY_HEADERS = {
  timestamp: "x-verify-timestamp",
  nonce: "x-verify-nonce",
  signature: "x-verify-signature",
} as const;

const SIGNATURE_PATTERN = /^[A-Za-z0-9_-]{43}$/;
const NONCE_PATTERN = /^[A-Za-z0-9_-]{22,128}$/;
const TIMESTAMP_PATTERN = /^\d{1,12}$/;

export interface CanonicalRequestInput {
  timestamp: string;
  nonce: string;
  verifyPath: string;
  verifyHost: string;
  rawBody: Buffer;
}

export function sha256Hex(data: Buffer): string {
  return createHash("sha256").update(data).digest("hex");
}

export function buildCanonicalString(input: CanonicalRequestInput): string {
  return [
    input.timestamp,
    input.nonce,
    "POST",
    input.verifyPath,
    input.verifyHost,
    CANONICAL_CONTENT_TYPE,
    sha256Hex(input.rawBody),
  ].join("\n");
}

export function computeSignature(secret: Buffer, canonical: string): string {
  return createHmac("sha256", secret)
    .update(canonical, "utf8")
    .digest("base64url");
}

export function isValidSignatureFormat(
  signature: string | undefined,
): signature is string {
  return typeof signature === "string" && SIGNATURE_PATTERN.test(signature);
}

export function verifySignature(
  secret: Buffer,
  canonical: string,
  signature: string | undefined,
): boolean {
  if (!isValidSignatureFormat(signature)) return false;
  const provided = Buffer.from(signature, "base64url");
  if (provided.length !== 32) return false;
  const expected = createHmac("sha256", secret)
    .update(canonical, "utf8")
    .digest();
  if (expected.length !== provided.length) return false;
  return timingSafeEqual(expected, provided);
}

export function isValidNonce(nonce: string | undefined): nonce is string {
  if (typeof nonce !== "string" || !NONCE_PATTERN.test(nonce)) return false;
  const decoded = Buffer.from(nonce, "base64url");
  return decoded.length >= 16 && decoded.toString("base64url") === nonce;
}

export type TimestampCheck =
  | { ok: true; timestamp: string; ageSeconds: number }
  | { ok: false; reason: "format" | "expired"; ageSeconds: number | null };

export function parseTimestampHeader(
  value: string | undefined,
  nowSeconds: number,
): TimestampCheck {
  if (typeof value !== "string" || !TIMESTAMP_PATTERN.test(value)) {
    return { ok: false, reason: "format", ageSeconds: null };
  }
  const timestampNumber = Number(value);
  if (
    !Number.isSafeInteger(timestampNumber) ||
    String(timestampNumber) !== value
  ) {
    return { ok: false, reason: "format", ageSeconds: null };
  }
  const ageSeconds = nowSeconds - timestampNumber;
  if (Math.abs(ageSeconds) > TIMESTAMP_SKEW_SECONDS) {
    return { ok: false, reason: "expired", ageSeconds };
  }
  return { ok: true, timestamp: value, ageSeconds };
}
