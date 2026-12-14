// Upstash Redis nonce store. `SET NX EX` accepts each nonce once; a store that
// errors or times out propagates the error so the verify route can fail closed.
import { Redis } from "@upstash/redis";

export const NONCE_TTL_SECONDS = 60;
export const UPSTASH_TIMEOUT_MS = 3000;
export const UPSTASH_MAX_RETRIES = 1;

export type NonceStore = {
  consume: (nonce: string) => Promise<boolean>;
};

export const createNonceStore = (url: string, token: string): NonceStore => {
  const redis = new Redis({
    url,
    token,
    retry: { retries: UPSTASH_MAX_RETRIES, backoff: () => 100 },
    signal: () => AbortSignal.timeout(UPSTASH_TIMEOUT_MS),
  });

  return {
    consume: async (nonce) => {
      const result = await redis.set(`argon2:nonce:${nonce}`, "1", {
        nx: true,
        ex: NONCE_TTL_SECONDS,
      });

      return result === "OK";
    },
  };
};
