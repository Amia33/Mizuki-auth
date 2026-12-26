import { needsRehash, verify } from "argon2";
import { decodeBase64Secret } from "./config.js";
import { ERRCODES, type Errcode } from "./errors.js";

const ALLOWED_PARAMS = {
  memoryCost: 19456,
  timeCost: 2,
  parallelism: 1,
};

const SALT_SEGMENT_PATTERN = /^[A-Za-z0-9+/]{22}$/;
const HASH_SEGMENT_PATTERN = /^[A-Za-z0-9+/]{43}$/;

export type HashValidation = { ok: true } | { ok: false; errcode: Errcode };

export function decodePepper(raw: string | undefined): Buffer | null {
  return decodeBase64Secret(raw);
}

export function validatePasswordHash(hash: unknown): HashValidation {
  if (typeof hash !== "string" || hash.length === 0) {
    return { ok: false, errcode: ERRCODES.INVALID_HASH };
  }
  const parts = hash.split("$");
  if (parts[0] !== "" || parts.length < 2) {
    return { ok: false, errcode: ERRCODES.INVALID_HASH };
  }
  const algorithm = parts[1];
  if (algorithm === "argon2i" || algorithm === "argon2d") {
    return { ok: false, errcode: ERRCODES.UNSUPPORTED_HASH_PARAMS };
  }
  if (algorithm !== "argon2id") {
    return { ok: false, errcode: ERRCODES.INVALID_HASH };
  }

  let needsRehashResult: boolean;
  try {
    needsRehashResult = needsRehash(hash, ALLOWED_PARAMS);
  } catch {
    return { ok: false, errcode: ERRCODES.INVALID_HASH };
  }
  if (needsRehashResult) {
    return { ok: false, errcode: ERRCODES.UNSUPPORTED_HASH_PARAMS };
  }

  if (parts.length !== 6) {
    return { ok: false, errcode: ERRCODES.INVALID_HASH };
  }
  const salt = parts[4];
  const digest = parts[5];
  if (!SALT_SEGMENT_PATTERN.test(salt) || !HASH_SEGMENT_PATTERN.test(digest)) {
    return { ok: false, errcode: ERRCODES.INVALID_HASH };
  }
  return { ok: true };
}

export async function verifyPassword(
  hash: string,
  password: string,
  pepper: Buffer,
): Promise<boolean> {
  return verify(hash, password, { secret: pepper });
}
