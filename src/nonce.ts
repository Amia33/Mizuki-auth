import { Redis } from "@upstash/redis";

export const NONCE_TTL_SECONDS = 60;

export type NonceStore = {
  consume: (nonce: string) => Promise<boolean>;
};

export const createNonceStore = (url: string, token: string): NonceStore => {
  const redis = new Redis({ url, token });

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
