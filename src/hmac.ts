// Parses and verifies the `CfVercel-Sig` header, formatted as
// `<timestamp>.<nonce>.<hmac-sha256-hex>`, within a bounded clock-skew window.
import { createHash, createHmac, timingSafeEqual } from "node:crypto";

export const SIGNATURE_HEADER = "CfVercel-Sig";
export const MAX_PAST_SKEW_SECONDS = 30;
export const MAX_FUTURE_SKEW_SECONDS = 5;

const TIMESTAMP_PATTERN = /^\d{10}$/;
const NONCE_PATTERN = /^[0-9a-f]{32}$/;
const DIGEST_PATTERN = /^[0-9a-f]{64}$/i;

export type VerifiedSignature = {
  timestamp: number;
  nonce: string;
};

export const verifyRequestSignature = (
  header: string | undefined,
  rawBody: string,
  secret: string,
  nowSeconds: number = Math.floor(Date.now() / 1000),
): VerifiedSignature | null => {
  if (!header) {
    return null;
  }

  const parts = header.split(".");
  if (parts.length !== 3) {
    return null;
  }

  const [timestamp, nonce, providedDigest] = parts;

  if (
    !TIMESTAMP_PATTERN.test(timestamp) ||
    !NONCE_PATTERN.test(nonce) ||
    !DIGEST_PATTERN.test(providedDigest)
  ) {
    return null;
  }

  const timestampSeconds = Number(timestamp);

  if (
    timestampSeconds < nowSeconds - MAX_PAST_SKEW_SECONDS ||
    timestampSeconds > nowSeconds + MAX_FUTURE_SKEW_SECONDS
  ) {
    return null;
  }

  const bodyDigest = createHash("sha256").update(rawBody).digest("hex");
  const expectedDigest = createHmac("sha256", secret)
    .update(`${timestamp}.${nonce}.${bodyDigest}`)
    .digest();
  const providedBytes = Buffer.from(providedDigest, "hex");

  if (
    providedBytes.length !== expectedDigest.length ||
    !timingSafeEqual(providedBytes, expectedDigest)
  ) {
    return null;
  }

  return { timestamp: timestampSeconds, nonce };
};
