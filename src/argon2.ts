// Argon2id parameters shared by verification and the "recommended params" check.
import { argon2id, needsRehash, verify } from "argon2";

export const ARGON2_OPTIONS = {
  type: argon2id,
  memoryCost: 19456,
  timeCost: 2,
  parallelism: 1,
} as const;

const REHASH_OPTIONS = {
  memoryCost: ARGON2_OPTIONS.memoryCost,
  timeCost: ARGON2_OPTIONS.timeCost,
  parallelism: ARGON2_OPTIONS.parallelism,
};

export const usesRecommendedParams = (digest: string): boolean => {
  try {
    return !needsRehash(digest, REHASH_OPTIONS);
  } catch {
    return false;
  }
};

export const verifyPassword = (
  password: string,
  digest: string,
  pepper: string,
): Promise<boolean> =>
  verify(digest, password, { secret: Buffer.from(pepper, "utf8") });
