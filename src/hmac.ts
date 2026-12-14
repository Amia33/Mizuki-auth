import { createHash, createHmac, timingSafeEqual } from "node:crypto";

export const SIGNATURE_HEADER = "CfVercel-Sig";
export const MAX_CLOCK_SKEW_SECONDS = 30;

const TIMESTAMP_PATTERN = /^\d{10}$/;
const DIGEST_PATTERN = /^[0-9a-f]{64}$/i;

export const verifyRequestSignature = (
  header: string | undefined,
  rawBody: string,
  secret: string,
  nowSeconds: number = Math.floor(Date.now() / 1000),
): boolean => {
  if (!header) {
    return false;
  }

  const parts = header.split(".");
  if (parts.length !== 2) {
    return false;
  }

  const [timestamp, providedDigest] = parts;

  if (
    !TIMESTAMP_PATTERN.test(timestamp) ||
    !DIGEST_PATTERN.test(providedDigest)
  ) {
    return false;
  }

  if (Math.abs(nowSeconds - Number(timestamp)) > MAX_CLOCK_SKEW_SECONDS) {
    return false;
  }

  const bodyDigest = createHash("sha256").update(rawBody).digest("hex");
  const expectedDigest = createHmac("sha256", secret)
    .update(`${timestamp}.${bodyDigest}`)
    .digest();
  const providedBytes = Buffer.from(providedDigest, "hex");

  return (
    providedBytes.length === expectedDigest.length &&
    timingSafeEqual(providedBytes, expectedDigest)
  );
};
