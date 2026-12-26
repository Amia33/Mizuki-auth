import { Ratelimit } from "@upstash/ratelimit";
import { Redis } from "@upstash/redis";
import {
  ConfigError,
  RATE_LIMIT_GLOBAL_PER_MIN,
  RATE_LIMIT_IP_PER_MIN,
} from "./config.js";

export type RateLimitBlock = "ip" | "global";

export interface RateLimitResult {
  allowed: boolean;
  blockedBy?: RateLimitBlock;
}

export interface VerifyStore {
  checkRateLimit(clientIp: string): Promise<RateLimitResult>;
  consumeNonce(nonce: string, ttlSeconds: number): Promise<boolean>;
}

export class StoreError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "StoreError";
  }
}

export function createUpstashStore(
  env: Record<string, string | undefined>,
): VerifyStore {
  const url = env.MIZUKI_KV_REST_API_URL;
  const token = env.MIZUKI_KV_REST_API_TOKEN;
  if (!url || !token) {
    throw new ConfigError(
      "Invalid config: MIZUKI_KV_REST_API_URL and MIZUKI_KV_REST_API_TOKEN are required",
    );
  }
  const redis = new Redis({ url, token });
  const ipLimiter = new Ratelimit({
    redis,
    limiter: Ratelimit.slidingWindow(RATE_LIMIT_IP_PER_MIN, "1 m"),
    prefix: "mizuki-auth:rl:ip",
    ephemeralCache: new Map<string, number>(),
    analytics: false,
    timeout: 1000,
  });
  const globalLimiter = new Ratelimit({
    redis,
    limiter: Ratelimit.slidingWindow(RATE_LIMIT_GLOBAL_PER_MIN, "1 m"),
    prefix: "mizuki-auth:rl:global",
    ephemeralCache: new Map<string, number>(),
    analytics: false,
    timeout: 1000,
  });

  const applyLimiter = async (
    limiter: Ratelimit,
    identifier: string,
    blockedBy: RateLimitBlock,
  ): Promise<RateLimitBlock | null> => {
    let result;
    try {
      result = await limiter.limit(identifier);
    } catch {
      throw new StoreError("rate limit store unavailable");
    }
    if (result.reason === "timeout") {
      throw new StoreError("rate limit store timeout");
    }
    if (!result.success) return blockedBy;
    return null;
  };

  return {
    async checkRateLimit(clientIp: string): Promise<RateLimitResult> {
      const ipBlocked = await applyLimiter(ipLimiter, clientIp, "ip");
      if (ipBlocked) return { allowed: false, blockedBy: ipBlocked };
      const globalBlocked = await applyLimiter(
        globalLimiter,
        "global",
        "global",
      );
      if (globalBlocked) return { allowed: false, blockedBy: globalBlocked };
      return { allowed: true };
    },
    async consumeNonce(nonce: string, ttlSeconds: number): Promise<boolean> {
      let result: string | null;
      try {
        result = await redis.set(`mizuki-auth:nonce:${nonce}`, "1", {
          nx: true,
          ex: ttlSeconds,
        });
      } catch {
        throw new StoreError("nonce store unavailable");
      }
      if (result === "OK") return true;
      if (result === null) return false;
      throw new StoreError("unexpected nonce store result");
    },
  };
}

export interface MemoryStoreOptions {
  ipLimit?: number;
  globalLimit?: number;
  failRateLimit?: boolean;
  failNonce?: boolean;
  now?: () => number;
}

interface WindowEntry {
  count: number;
  resetAt: number;
}

export function createMemoryStore(
  options: MemoryStoreOptions = {},
): VerifyStore {
  const ipLimit = options.ipLimit ?? RATE_LIMIT_IP_PER_MIN;
  const globalLimit = options.globalLimit ?? RATE_LIMIT_GLOBAL_PER_MIN;
  const failRateLimit = options.failRateLimit ?? false;
  const failNonce = options.failNonce ?? false;
  const now = options.now ?? (() => Date.now());
  const windows = new Map<string, WindowEntry>();
  const nonces = new Map<string, number>();

  const checkWindow = (key: string, limit: number): boolean => {
    const current = now();
    let entry = windows.get(key);
    if (!entry || current >= entry.resetAt) {
      entry = { count: 0, resetAt: current + 60_000 };
      windows.set(key, entry);
    }
    entry.count += 1;
    return entry.count <= limit;
  };

  return {
    async checkRateLimit(clientIp: string): Promise<RateLimitResult> {
      if (failRateLimit) throw new StoreError("rate limit store unavailable");
      if (!checkWindow(`ip:${clientIp}`, ipLimit)) {
        return { allowed: false, blockedBy: "ip" };
      }
      if (!checkWindow("global", globalLimit)) {
        return { allowed: false, blockedBy: "global" };
      }
      return { allowed: true };
    },
    async consumeNonce(nonce: string, ttlSeconds: number): Promise<boolean> {
      if (failNonce) throw new StoreError("nonce store unavailable");
      const current = now();
      for (const [key, expiresAt] of nonces) {
        if (current >= expiresAt) nonces.delete(key);
      }
      if (nonces.has(nonce)) return false;
      nonces.set(nonce, current + ttlSeconds * 1000);
      return true;
    },
  };
}
