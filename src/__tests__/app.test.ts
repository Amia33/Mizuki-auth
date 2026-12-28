import { randomBytes } from "node:crypto";
import type { Hono } from "hono";
import { hash as argon2Hash } from "argon2";
import {
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from "vitest";
import { createApp } from "../hono-app.js";
import { validatePasswordHash } from "../argon2.js";
import { MAX_BODY_BYTES, type VerifierConfig } from "../config.js";
import { buildCanonicalString, computeSignature } from "../crypto.js";
import { createMemoryStore, type MemoryStoreOptions } from "../store.js";

const VERIFY_PATH = "coroner5456";
const VERIFY_HOST = "example.test";
const PASSWORD = "TestPass123!";
const PEPPER = Buffer.alloc(32, 0x11);
const HMAC_SECRET = Buffer.alloc(32, 0x22);
const PEPPER_B64 = PEPPER.toString("base64");
const HMAC_SECRET_B64 = HMAC_SECRET.toString("base64");

let validHash: string;
const logLines: string[] = [];

beforeAll(async () => {
  validHash = await argon2Hash(PASSWORD, {
    memoryCost: 19456,
    timeCost: 2,
    parallelism: 1,
    secret: PEPPER,
  });
});

beforeEach(() => {
  logLines.length = 0;
  for (const method of ["log", "info", "warn", "error"] as const) {
    vi.spyOn(console, method).mockImplementation((...args: unknown[]) => {
      logLines.push(args.map((arg) => String(arg)).join(" "));
    });
  }
});

afterEach(() => {
  vi.restoreAllMocks();
});

function makeConfig(overrides: Partial<VerifierConfig> = {}): VerifierConfig {
  return {
    verifyPath: VERIFY_PATH,
    verifyHost: VERIFY_HOST,
    authHmacSecret: HMAC_SECRET,
    argon2Pepper: PEPPER,
    ...overrides,
  };
}

function makeApp(
  options: {
    config?: Partial<VerifierConfig>;
    store?: MemoryStoreOptions;
  } = {},
): Hono {
  return createApp(
    makeConfig(options.config),
    createMemoryStore({
      ipLimit: 1000,
      globalLimit: 1000,
      ...options.store,
    }),
  );
}

interface HeaderOptions {
  timestamp?: number | string;
  nonce?: string;
  signature?: string | null;
  contentType?: string;
  host?: string;
}

function makeHeaders(
  rawBody: string,
  options: HeaderOptions = {},
): Record<string, string> {
  const timestamp = String(options.timestamp ?? Math.floor(Date.now() / 1000));
  const nonce = options.nonce ?? randomBytes(16).toString("base64url");
  const canonical = buildCanonicalString({
    timestamp,
    nonce,
    verifyPath: VERIFY_PATH,
    verifyHost: VERIFY_HOST,
    rawBody: Buffer.from(rawBody, "utf8"),
  });
  const signature =
    options.signature === undefined
      ? computeSignature(HMAC_SECRET, canonical)
      : options.signature;
  const headers: Record<string, string> = {
    "content-type": options.contentType ?? "application/json",
    host: options.host ?? VERIFY_HOST,
    "x-verify-timestamp": timestamp,
    "x-verify-nonce": nonce,
  };
  if (signature !== null) headers["x-verify-signature"] = signature;
  return headers;
}

async function send(
  app: Hono,
  rawBody: string,
  headers: Record<string, string>,
): Promise<Response> {
  return app.request(`https://${VERIFY_HOST}/${VERIFY_PATH}`, {
    method: "POST",
    headers,
    body: rawBody,
  });
}

async function sendSigned(
  app: Hono,
  rawBody: string,
  options: HeaderOptions = {},
): Promise<Response> {
  return send(app, rawBody, makeHeaders(rawBody, options));
}

function makeBody(overrides: Record<string, unknown> = {}): string {
  return JSON.stringify({
    slug: "test-slug",
    password: PASSWORD,
    passwordHash: validHash,
    clientIp: "203.0.113.10",
    ...overrides,
  });
}

interface ResBody {
  valid?: boolean;
  errcode?: string;
  ok?: boolean;
}

async function readJson(res: Response): Promise<ResBody> {
  return (await res.json()) as ResBody;
}

async function expectErrorResponse(
  res: Response,
  status: number,
  errcode: string,
): Promise<void> {
  const body = await readJson(res);
  expect(res.status).toBe(status);
  expect(body).toEqual({ valid: false, errcode });
}

async function expectValidResponse(
  res: Response,
  valid: boolean,
  errcode?: string,
): Promise<void> {
  const body = await readJson(res);
  expect(res.status).toBe(200);
  if (errcode) {
    expect(body).toEqual({ valid, errcode });
  } else {
    expect(body).toEqual({ valid });
  }
}

describe("app routes", () => {
  it("returns health with safe headers", async () => {
    const app = makeApp();
    const res = await app.request(`https://${VERIFY_HOST}/`);
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ ok: true });
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(res.headers.get("x-content-type-options")).toBe("nosniff");
  });

  it("accepts a valid signed request", async () => {
    const app = makeApp();
    const res = await sendSigned(app, makeBody());
    await expectValidResponse(res, true);
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(res.headers.get("x-content-type-options")).toBe("nosniff");
    expect(res.headers.get("content-type")).toContain("application/json");
  });

  it("returns generic INVALID_PASSWORD for wrong password", async () => {
    const app = makeApp();
    const res = await sendSigned(app, makeBody({ password: "WrongPass123!" }));
    await expectValidResponse(res, false, "INVALID_PASSWORD");
  });

  it("accepts 128-char password as schema-valid", async () => {
    const app = makeApp();
    const res = await sendSigned(app, makeBody({ password: "A".repeat(128) }));
    await expectValidResponse(res, false, "INVALID_PASSWORD");
  });

  it("rejects missing/wrong signature headers", async () => {
    const app = makeApp();
    const raw = makeBody();

    const missingSig = makeHeaders(raw, { signature: null });
    await expectErrorResponse(
      await send(app, raw, missingSig),
      401,
      "INVALID_SIGNATURE",
    );

    await expectErrorResponse(
      await sendSigned(app, raw, { signature: "A".repeat(43) }),
      401,
      "INVALID_SIGNATURE",
    );

    await expectErrorResponse(
      await sendSigned(app, raw, { signature: "abcd" }),
      401,
      "INVALID_SIGNATURE",
    );
  });

  it("rejects missing or malformed timestamp headers", async () => {
    const app = makeApp();
    const raw = makeBody();

    const missingTs = makeHeaders(raw);
    delete missingTs["x-verify-timestamp"];
    await expectErrorResponse(
      await send(app, raw, missingTs),
      401,
      "INVALID_SIGNATURE",
    );

    await expectErrorResponse(
      await sendSigned(app, raw, { timestamp: "abc" }),
      401,
      "INVALID_SIGNATURE",
    );
  });

  it("rejects stale and future timestamps", async () => {
    const app = makeApp();
    const raw = makeBody();
    const now = Math.floor(Date.now() / 1000);

    await expectErrorResponse(
      await sendSigned(app, raw, { timestamp: now - 120 }),
      401,
      "EXPIRED_REQUEST",
    );
    await expectErrorResponse(
      await sendSigned(app, raw, { timestamp: now + 120 }),
      401,
      "EXPIRED_REQUEST",
    );
  });

  it("rejects missing or invalid nonce headers", async () => {
    const app = makeApp();
    const raw = makeBody();

    const missingNonce = makeHeaders(raw);
    delete missingNonce["x-verify-nonce"];
    await expectErrorResponse(
      await send(app, raw, missingNonce),
      401,
      "INVALID_SIGNATURE",
    );

    await expectErrorResponse(
      await sendSigned(app, raw, { nonce: "short" }),
      401,
      "INVALID_SIGNATURE",
    );
  });

  it("rejects tampered body after signing", async () => {
    const app = makeApp();
    const signedBody = makeBody();
    const headers = makeHeaders(signedBody);
    const tamperedBody = makeBody({ slug: "other-slug" });
    await expectErrorResponse(
      await send(app, tamperedBody, headers),
      401,
      "INVALID_SIGNATURE",
    );
  });

  it("rejects host header mismatch", async () => {
    const app = makeApp();
    const raw = makeBody();
    const res = await sendSigned(app, raw, { host: "other.test" });
    await expectErrorResponse(res, 401, "INVALID_SIGNATURE");
  });

  it("rejects wrong content types", async () => {
    const app = makeApp();
    const raw = makeBody();
    await expectErrorResponse(
      await sendSigned(app, raw, { contentType: "text/plain" }),
      415,
      "INVALID_BODY",
    );
    await expectErrorResponse(
      await sendSigned(app, raw, {
        contentType: "application/json; charset=utf-8",
      }),
      415,
      "INVALID_BODY",
    );
  });

  it("rejects oversized bodies", async () => {
    const app = makeApp();
    const raw = "x".repeat(MAX_BODY_BYTES + 1);
    await expectErrorResponse(await sendSigned(app, raw), 413, "INVALID_BODY");
  });

  it("rejects malformed JSON and invalid schema", async () => {
    const app = makeApp();

    const malformed = "{not-json";
    await expectErrorResponse(
      await sendSigned(app, malformed),
      400,
      "INVALID_BODY",
    );

    const arrayBody = "[]";
    await expectErrorResponse(
      await sendSigned(app, arrayBody),
      400,
      "INVALID_BODY",
    );

    await expectErrorResponse(
      await sendSigned(app, makeBody({ extra: true })),
      400,
      "INVALID_BODY",
    );

    const missingField = JSON.stringify({
      slug: "test-slug",
      password: PASSWORD,
      passwordHash: validHash,
    });
    await expectErrorResponse(
      await sendSigned(app, missingField),
      400,
      "INVALID_BODY",
    );

    await expectErrorResponse(
      await sendSigned(app, makeBody({ password: 123 })),
      400,
      "INVALID_BODY",
    );
  });

  it("validates slug and password constraints", async () => {
    const app = makeApp();

    await expectErrorResponse(
      await sendSigned(app, makeBody({ slug: "Bad Slug!" })),
      400,
      "INVALID_SLUG",
    );
    await expectErrorResponse(
      await sendSigned(app, makeBody({ slug: "a".repeat(129) })),
      400,
      "INVALID_SLUG",
    );

    for (const password of ["", "bad pass", "pässword1", "a".repeat(129)]) {
      await expectErrorResponse(
        await sendSigned(app, makeBody({ password })),
        400,
        "INVALID_BODY",
      );
    }
  });

  it("validates clientIp", async () => {
    const app = makeApp();
    await expectErrorResponse(
      await sendSigned(app, makeBody({ clientIp: "not-an-ip" })),
      400,
      "INVALID_BODY",
    );
    await expectErrorResponse(
      await sendSigned(app, makeBody({ clientIp: "2001:db8::zz" })),
      400,
      "INVALID_BODY",
    );
  });

  it("rejects unsupported or malformed password hashes before verify", async () => {
    const app = makeApp();

    await expectErrorResponse(
      await sendSigned(
        app,
        makeBody({
          passwordHash: validHash.replace("$argon2id$", "$argon2i$"),
        }),
      ),
      400,
      "UNSUPPORTED_HASH_PARAMS",
    );

    await expectErrorResponse(
      await sendSigned(app, makeBody({ passwordHash: "not-a-hash" })),
      400,
      "INVALID_HASH",
    );

    await expectErrorResponse(
      await sendSigned(
        app,
        makeBody({
          passwordHash: validHash.replace("m=19456", "m=65536"),
        }),
      ),
      400,
      "UNSUPPORTED_HASH_PARAMS",
    );

    await expectErrorResponse(
      await sendSigned(
        app,
        makeBody({
          passwordHash: validHash.replace("v=19", "v=16"),
        }),
      ),
      400,
      "UNSUPPORTED_HASH_PARAMS",
    );

    await expectErrorResponse(
      await sendSigned(app, makeBody({ passwordHash: validHash.slice(0, -1) })),
      400,
      "INVALID_HASH",
    );
  });

  it("rejects nonce replay", async () => {
    const app = makeApp();
    const raw = makeBody();
    const headers = makeHeaders(raw);

    await expectValidResponse(await send(app, raw, headers), true);
    await expectErrorResponse(
      await send(app, raw, headers),
      401,
      "REPLAY_DETECTED",
    );
  });

  it("enforces per-IP and global rate limits", async () => {
    const perIpApp = makeApp({ store: { ipLimit: 1, globalLimit: 100 } });
    const perIpBody = JSON.stringify({ clientIp: "203.0.113.55" });
    await expectErrorResponse(
      await sendSigned(perIpApp, perIpBody),
      400,
      "INVALID_BODY",
    );
    await expectErrorResponse(
      await sendSigned(perIpApp, perIpBody),
      429,
      "RATE_LIMITED",
    );

    const globalApp = makeApp({ store: { ipLimit: 100, globalLimit: 1 } });
    await expectErrorResponse(
      await sendSigned(globalApp, JSON.stringify({ clientIp: "203.0.113.56" })),
      400,
      "INVALID_BODY",
    );
    await expectErrorResponse(
      await sendSigned(globalApp, JSON.stringify({ clientIp: "203.0.113.57" })),
      429,
      "RATE_LIMITED",
    );
  });

  it("fails closed when the store is unavailable", async () => {
    const raw = makeBody();

    const rateLimitDownApp = makeApp({ store: { failRateLimit: true } });
    await expectErrorResponse(
      await sendSigned(rateLimitDownApp, raw),
      503,
      "SERVICE_UNAVAILABLE",
    );

    const nonceDownApp = makeApp({ store: { failNonce: true } });
    await expectErrorResponse(
      await sendSigned(nonceDownApp, raw),
      503,
      "SERVICE_UNAVAILABLE",
    );
  });

  it("logs only non-sensitive outcome fields", async () => {
    const app = makeApp();
    const raw = makeBody();
    const headers = makeHeaders(raw);
    const nonce = headers["x-verify-nonce"];
    const signature = headers["x-verify-signature"];
    await expectValidResponse(await send(app, raw, headers), true);
    await expectValidResponse(
      await sendSigned(app, makeBody({ password: "WrongPass123!" })),
      false,
      "INVALID_PASSWORD",
    );

    expect(logLines.length).toBe(2);
    const first = JSON.parse(logLines[0]) as Record<string, unknown>;
    expect(first).toMatchObject({
      level: "info",
      event: "verify",
      outcome: "valid",
      errcode: null,
      status: 200,
      clientIp: "203.0.113.10",
      nonceResult: "fresh",
      rateLimited: false,
      rateLimitBlock: null,
    });
    expect(typeof first.timestampAgeSeconds).toBe("number");
    expect(typeof first.durationMs).toBe("number");

    const second = JSON.parse(logLines[1]) as Record<string, unknown>;
    expect(second.level).toBe("info");
    expect(second.event).toBe("verify");
    expect(second.outcome).toBe("invalid");
    expect(second.errcode).toBe("INVALID_PASSWORD");

    const allLogs = logLines.join("\n");
    for (const sensitive of [
      PASSWORD,
      "WrongPass123!",
      validHash,
      PEPPER_B64,
      HMAC_SECRET_B64,
      nonce,
      signature,
    ]) {
      expect(allLogs).not.toContain(sensitive);
    }
    expect(allLogs).toContain("203.0.113.10");
  });

  it("logs compact verify_rejected for oversized bodies without sensitive values", async () => {
    const app = makeApp();
    const raw = "x".repeat(MAX_BODY_BYTES + 1);
    const headers = makeHeaders(raw);
    const nonce = headers["x-verify-nonce"];
    const signature = headers["x-verify-signature"];
    await expectErrorResponse(
      await send(app, raw, headers),
      413,
      "INVALID_BODY",
    );

    expect(logLines.length).toBe(1);
    const event = JSON.parse(logLines[0]) as Record<string, unknown>;
    expect(event).toMatchObject({
      level: "warn",
      event: "verify_rejected",
      reason: "body_too_large",
      status: 413,
    });
    expect(typeof event.durationMs).toBe("number");
    expect(event).not.toHaveProperty("clientIp");
    const allLogs = logLines.join("\n");
    for (const sensitive of [
      PASSWORD,
      validHash,
      PEPPER_B64,
      HMAC_SECRET_B64,
      nonce,
      signature,
      "x".repeat(64),
    ]) {
      expect(allLogs).not.toContain(sensitive);
    }
  });

  it("logs store errors with store and error name", async () => {
    const rateLimitApp = makeApp({ store: { failRateLimit: true } });
    await expectErrorResponse(
      await sendSigned(rateLimitApp, makeBody()),
      503,
      "SERVICE_UNAVAILABLE",
    );
    const rateLimitEvents = logLines.map(
      (line) => JSON.parse(line) as Record<string, unknown>,
    );
    const rateLimitStoreError = rateLimitEvents.find(
      (event) => event.event === "store_error",
    );
    expect(rateLimitStoreError).toMatchObject({
      level: "warn",
      store: "rate_limit",
      errorName: "StoreError",
    });
    const rateLimitVerify = rateLimitEvents.find(
      (event) => event.event === "verify",
    );
    expect(rateLimitVerify).toMatchObject({
      outcome: "error",
      errcode: "SERVICE_UNAVAILABLE",
      status: 503,
    });

    logLines.length = 0;
    const nonceApp = makeApp({ store: { failNonce: true } });
    await expectErrorResponse(
      await sendSigned(nonceApp, makeBody()),
      503,
      "SERVICE_UNAVAILABLE",
    );
    const nonceEvents = logLines.map(
      (line) => JSON.parse(line) as Record<string, unknown>,
    );
    const nonceStoreError = nonceEvents.find(
      (event) => event.event === "store_error",
    );
    expect(nonceStoreError).toMatchObject({
      level: "warn",
      store: "nonce",
      errorName: "StoreError",
    });
  });
});

describe("argon2 hash validation", () => {
  it("accepts the expected hash format and has static segment lengths", async () => {
    const secondHash = await argon2Hash("AnotherPass1!", {
      memoryCost: 19456,
      timeCost: 2,
      parallelism: 1,
      secret: Buffer.alloc(32, 0x99),
    });
    for (const hash of [validHash, secondHash]) {
      const parts = hash.split("$");
      expect(parts).toHaveLength(6);
      expect(parts[4]).toMatch(/^[A-Za-z0-9+/]{22}$/);
      expect(parts[5]).toMatch(/^[A-Za-z0-9+/]{43}$/);
      expect(validatePasswordHash(hash)).toEqual({ ok: true });
    }
  });

  it("rejects malformed, wrong-algorithm, wrong-version, and wrong-param hashes", () => {
    expect(validatePasswordHash("not-a-hash")).toEqual({
      ok: false,
      errcode: "INVALID_HASH",
    });
    expect(
      validatePasswordHash(validHash.replace("$argon2id$", "$argon2i$")),
    ).toEqual({ ok: false, errcode: "UNSUPPORTED_HASH_PARAMS" });
    expect(
      validatePasswordHash(validHash.replace("$argon2id$", "$argon2d$")),
    ).toEqual({ ok: false, errcode: "UNSUPPORTED_HASH_PARAMS" });
    expect(
      validatePasswordHash(validHash.replace("$argon2id$", "$other$")),
    ).toEqual({ ok: false, errcode: "INVALID_HASH" });
    expect(
      validatePasswordHash(validHash.replace("m=19456", "m=65536")),
    ).toEqual({ ok: false, errcode: "UNSUPPORTED_HASH_PARAMS" });
    expect(validatePasswordHash(validHash.replace("t=2", "t=3"))).toEqual({
      ok: false,
      errcode: "UNSUPPORTED_HASH_PARAMS",
    });
    expect(validatePasswordHash(validHash.replace("p=1", "p=2"))).toEqual({
      ok: false,
      errcode: "UNSUPPORTED_HASH_PARAMS",
    });
    expect(validatePasswordHash(validHash.replace("v=19", "v=16"))).toEqual({
      ok: false,
      errcode: "UNSUPPORTED_HASH_PARAMS",
    });
    expect(validatePasswordHash(validHash.replace("$v=19$", "$"))).toEqual({
      ok: false,
      errcode: "UNSUPPORTED_HASH_PARAMS",
    });

    const parts = validHash.split("$");
    const tooShortSalt = [...parts];
    tooShortSalt[4] = parts[4].slice(1);
    expect(validatePasswordHash(tooShortSalt.join("$"))).toEqual({
      ok: false,
      errcode: "INVALID_HASH",
    });

    const badSaltChar = [...parts];
    badSaltChar[4] = `!${parts[4].slice(1)}`;
    expect(validatePasswordHash(badSaltChar.join("$"))).toEqual({
      ok: false,
      errcode: "INVALID_HASH",
    });

    const tooShortHash = [...parts];
    tooShortHash[5] = parts[5].slice(0, -1);
    expect(validatePasswordHash(tooShortHash.join("$"))).toEqual({
      ok: false,
      errcode: "INVALID_HASH",
    });

    const badHashChar = [...parts];
    badHashChar[5] = `${parts[5].slice(0, -1)}_`;
    expect(validatePasswordHash(badHashChar.join("$"))).toEqual({
      ok: false,
      errcode: "INVALID_HASH",
    });
  });
});
