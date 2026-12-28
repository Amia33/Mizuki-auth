import { existsSync } from "node:fs";
import { createHash, createHmac, randomBytes } from "node:crypto";
import { hash as argon2Hash } from "argon2";

const E2E_ENV_FILE = ".env.e2e";
if (existsSync(E2E_ENV_FILE)) {
  process.loadEnvFile(E2E_ENV_FILE);
}

// Legacy block kept only to detect values pasted into the tracked script.
// Leave it blank: put E2E_* values in .env.e2e (gitignored) or CI env vars.
const E2E_CONFIG = {
  baseUrl: "",
  verifyPath: "",
  verifyHost: "",
  authHmacSecret: "",
  argon2Pepper: "",
  testPassword: "",
  protectionBypass: "",
  skipRateLimitTest: false,
};

const legacyHasValues = Object.values(E2E_CONFIG).some((value) =>
  typeof value === "string" ? value.trim() !== "" : value,
);
if (legacyHasValues) {
  console.error(
    "Legacy E2E_CONFIG block contains values. Clear it / revert scripts/e2e.ts and move values into .env.e2e (gitignored) or CI environment variables.",
  );
  process.exit(1);
}

function envFlag(value: string | undefined): boolean {
  if (value === undefined) return false;
  const normalized = value.trim().toLowerCase();
  return normalized === "1" || normalized === "true";
}

const config = {
  baseUrl: process.env.E2E_BASE_URL ?? "",
  verifyPath: process.env.E2E_VERIFY_PATH ?? "",
  verifyHost: process.env.E2E_VERIFY_HOST ?? "",
  authHmacSecret: process.env.E2E_AUTH_HMAC_SECRET ?? "",
  argon2Pepper: process.env.E2E_ARGON2_PEPPER ?? "",
  testPassword: process.env.E2E_TEST_PASSWORD ?? "",
  protectionBypass: process.env.E2E_PROTECTION_BYPASS ?? "",
  skipRateLimitTest: envFlag(process.env.E2E_SKIP_RATE_LIMIT_TEST),
};

const REQUIRED_ENV_KEYS = [
  ["E2E_BASE_URL", config.baseUrl],
  ["E2E_VERIFY_PATH", config.verifyPath],
  ["E2E_VERIFY_HOST", config.verifyHost],
  ["E2E_AUTH_HMAC_SECRET", config.authHmacSecret],
  ["E2E_ARGON2_PEPPER", config.argon2Pepper],
  ["E2E_TEST_PASSWORD", config.testPassword],
] as const;

const missingKeys = REQUIRED_ENV_KEYS.filter(
  ([, value]) => value.trim() === "",
).map(([key]) => key);
if (missingKeys.length > 0) {
  console.error(
    `Missing E2E environment variables: ${missingKeys.join(", ")}. Set them in .env.e2e (gitignored) or CI env; see .env.example.`,
  );
  process.exit(1);
}
console.log(
  "E2E config loaded from environment/.env.e2e; values must never be committed to the repository.",
);

const baseUrl = config.baseUrl.replace(/\/+$/, "");
const verifyPath = config.verifyPath;
const verifyHost = config.verifyHost.toLowerCase();
let parsedBaseUrl: URL;
try {
  parsedBaseUrl = new URL(baseUrl);
} catch {
  console.error("E2E_BASE_URL must be a valid URL");
  process.exit(1);
}
if (parsedBaseUrl.host.toLowerCase() !== verifyHost) {
  console.error(
    `E2E_VERIFY_HOST (${verifyHost}) must equal the host of E2E_BASE_URL (${parsedBaseUrl.host})`,
  );
  process.exit(1);
}

const hmacSecret = Buffer.from(config.authHmacSecret, "base64");
const pepper = Buffer.from(config.argon2Pepper, "base64");
const targetUrl = `${baseUrl}/${verifyPath}`;
const validHash = await argon2Hash(config.testPassword, {
  memoryCost: 19456,
  timeCost: 2,
  parallelism: 1,
  secret: pepper,
});

interface HeaderOptions {
  timestamp?: number;
  nonce?: string;
  signature?: string | null;
  contentType?: string;
}

function buildSignedHeaders(
  rawForSignature: string,
  options: HeaderOptions = {},
): Record<string, string> {
  const timestamp = String(options.timestamp ?? Math.floor(Date.now() / 1000));
  const nonce = options.nonce ?? randomBytes(16).toString("base64url");
  const digest = createHash("sha256")
    .update(rawForSignature, "utf8")
    .digest("hex");
  const canonical = [
    timestamp,
    nonce,
    "POST",
    verifyPath,
    verifyHost,
    "application/json",
    digest,
  ].join("\n");
  const signature =
    options.signature === undefined
      ? createHmac("sha256", hmacSecret)
          .update(canonical, "utf8")
          .digest("base64url")
      : options.signature;
  const headers: Record<string, string> = {
    "content-type": options.contentType ?? "application/json",
    "x-verify-timestamp": timestamp,
    "x-verify-nonce": nonce,
  };
  if (signature !== null) {
    headers["x-verify-signature"] = signature;
  }
  return headers;
}

function withBypass(headers: Record<string, string>): Record<string, string> {
  const result = { ...headers };
  if (config.protectionBypass) {
    result["x-vercel-protection-bypass"] = config.protectionBypass;
  }
  return result;
}

async function post(
  rawBody: string,
  headers: Record<string, string>,
): Promise<Response> {
  return fetch(targetUrl, {
    method: "POST",
    headers: withBypass(headers),
    body: rawBody,
  });
}

async function getHealth(): Promise<Response> {
  return fetch(`${baseUrl}/`, {
    method: "GET",
    headers: withBypass({}),
  });
}

let ipCounter = 0;
function nextClientIp(): string {
  ipCounter += 1;
  return `203.0.113.${(ipCounter % 250) + 1}`;
}

function bodyFor(overrides: Record<string, unknown> = {}): string {
  return JSON.stringify({
    slug: "test-slug",
    password: config.testPassword,
    passwordHash: validHash,
    clientIp: nextClientIp(),
    ...overrides,
  });
}

function assert(condition: unknown, message: string): asserts condition {
  if (!condition) throw new Error(message);
}

async function jsonOf(res: Response): Promise<Record<string, unknown>> {
  const text = await res.text();
  try {
    const parsed = JSON.parse(text) as unknown;
    return parsed !== null && typeof parsed === "object"
      ? (parsed as Record<string, unknown>)
      : { __raw: text.slice(0, 200) };
  } catch {
    return { __raw: text.slice(0, 200) };
  }
}

async function expectValid(
  res: Response,
  expected: boolean,
  errcode?: string,
): Promise<void> {
  const body = await jsonOf(res);
  assert(
    res.status === 200,
    `expected status 200, got ${res.status} (${JSON.stringify(body)})`,
  );
  assert(
    body.valid === expected,
    `expected valid=${expected}, got ${JSON.stringify(body)}`,
  );
  if (errcode !== undefined) {
    assert(
      body.errcode === errcode,
      `expected errcode ${errcode}, got ${JSON.stringify(body)}`,
    );
  }
}

async function expectError(
  res: Response,
  status: number,
  errcode: string,
): Promise<void> {
  const body = await jsonOf(res);
  assert(
    res.status === status,
    `expected status ${status}, got ${res.status} (${JSON.stringify(body)})`,
  );
  assert(
    body.valid === false,
    `expected valid=false, got ${JSON.stringify(body)}`,
  );
  assert(
    body.errcode === errcode,
    `expected errcode ${errcode}, got ${JSON.stringify(body)}`,
  );
}

interface CaseOutcome {
  name: string;
  ok: boolean;
  detail?: string;
}

const outcomes: CaseOutcome[] = [];

async function runCase(name: string, fn: () => Promise<void>): Promise<void> {
  try {
    await fn();
    outcomes.push({ name, ok: true });
    console.log(`PASS  ${name}`);
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    outcomes.push({ name, ok: false, detail });
    console.log(`FAIL  ${name}: ${detail}`);
  }
}

await runCase("health GET /", async () => {
  const res = await getHealth();
  assert(res.status === 200, `expected status 200, got ${res.status}`);
  const body = await jsonOf(res);
  assert(body.ok === true, `expected {ok:true}, got ${JSON.stringify(body)}`);
});

await runCase("valid signed verify", async () => {
  const raw = bodyFor();
  await expectValid(await post(raw, buildSignedHeaders(raw)), true);
});

await runCase("wrong password", async () => {
  const raw = bodyFor({ password: "WrongPass123!" });
  await expectValid(
    await post(raw, buildSignedHeaders(raw)),
    false,
    "INVALID_PASSWORD",
  );
});

await runCase("missing signature header", async () => {
  const raw = bodyFor();
  const headers = buildSignedHeaders(raw, { signature: null });
  await expectError(await post(raw, headers), 401, "INVALID_SIGNATURE");
});

await runCase("wrong signature", async () => {
  const raw = bodyFor();
  const headers = buildSignedHeaders(raw, { signature: "A".repeat(43) });
  await expectError(await post(raw, headers), 401, "INVALID_SIGNATURE");
});

await runCase("short signature format", async () => {
  const raw = bodyFor();
  const headers = buildSignedHeaders(raw, { signature: "abcd" });
  await expectError(await post(raw, headers), 401, "INVALID_SIGNATURE");
});

await runCase("missing timestamp header", async () => {
  const raw = bodyFor();
  const headers = buildSignedHeaders(raw);
  delete headers["x-verify-timestamp"];
  await expectError(await post(raw, headers), 401, "INVALID_SIGNATURE");
});

await runCase("missing nonce header", async () => {
  const raw = bodyFor();
  const headers = buildSignedHeaders(raw);
  delete headers["x-verify-nonce"];
  await expectError(await post(raw, headers), 401, "INVALID_SIGNATURE");
});

await runCase("stale timestamp", async () => {
  const raw = bodyFor();
  const headers = buildSignedHeaders(raw, {
    timestamp: Math.floor(Date.now() / 1000) - 120,
  });
  await expectError(await post(raw, headers), 401, "EXPIRED_REQUEST");
});

await runCase("future timestamp", async () => {
  const raw = bodyFor();
  const headers = buildSignedHeaders(raw, {
    timestamp: Math.floor(Date.now() / 1000) + 120,
  });
  await expectError(await post(raw, headers), 401, "EXPIRED_REQUEST");
});

await runCase("tampered body", async () => {
  const signedRaw = bodyFor();
  const headers = buildSignedHeaders(signedRaw);
  const tampered = bodyFor();
  await expectError(await post(tampered, headers), 401, "INVALID_SIGNATURE");
});

await runCase("replay rejected", async () => {
  const raw = bodyFor();
  const headers = buildSignedHeaders(raw);
  await expectValid(await post(raw, headers), true);
  await expectError(await post(raw, headers), 401, "REPLAY_DETECTED");
});

await runCase("wrong content-type", async () => {
  const raw = bodyFor();
  const headers = buildSignedHeaders(raw, { contentType: "text/plain" });
  await expectError(await post(raw, headers), 415, "INVALID_BODY");
});

await runCase("oversized body", async () => {
  const raw = "x".repeat(5000);
  const headers = buildSignedHeaders(raw);
  await expectError(await post(raw, headers), 413, "INVALID_BODY");
});

await runCase("malformed JSON", async () => {
  const raw = "{not-json";
  await expectError(
    await post(raw, buildSignedHeaders(raw)),
    400,
    "INVALID_BODY",
  );
});

await runCase("bad slug", async () => {
  const raw = bodyFor({ slug: "Bad Slug!" });
  await expectError(
    await post(raw, buildSignedHeaders(raw)),
    400,
    "INVALID_SLUG",
  );
});

await runCase("slug too long", async () => {
  const raw = bodyFor({ slug: "a".repeat(129) });
  await expectError(
    await post(raw, buildSignedHeaders(raw)),
    400,
    "INVALID_SLUG",
  );
});

await runCase("password invalid charset", async () => {
  const raw = bodyFor({ password: "bad pass" });
  await expectError(
    await post(raw, buildSignedHeaders(raw)),
    400,
    "INVALID_BODY",
  );
});

await runCase("password too long", async () => {
  const raw = bodyFor({ password: "A".repeat(129) });
  await expectError(
    await post(raw, buildSignedHeaders(raw)),
    400,
    "INVALID_BODY",
  );
});

await runCase("invalid clientIp", async () => {
  const raw = bodyFor({ clientIp: "not-an-ip" });
  await expectError(
    await post(raw, buildSignedHeaders(raw)),
    400,
    "INVALID_BODY",
  );
});

await runCase("argon2i hash rejected", async () => {
  const raw = bodyFor({
    passwordHash: validHash.replace("$argon2id$", "$argon2i$"),
  });
  await expectError(
    await post(raw, buildSignedHeaders(raw)),
    400,
    "UNSUPPORTED_HASH_PARAMS",
  );
});

await runCase("malformed hash rejected", async () => {
  const raw = bodyFor({ passwordHash: "not-a-hash" });
  await expectError(
    await post(raw, buildSignedHeaders(raw)),
    400,
    "INVALID_HASH",
  );
});

await runCase("wrong Argon2 params", async () => {
  const raw = bodyFor({
    passwordHash: validHash.replace("m=19456", "m=65536"),
  });
  await expectError(
    await post(raw, buildSignedHeaders(raw)),
    400,
    "UNSUPPORTED_HASH_PARAMS",
  );
});

await runCase("wrong Argon2 version", async () => {
  const raw = bodyFor({ passwordHash: validHash.replace("v=19", "v=16") });
  await expectError(
    await post(raw, buildSignedHeaders(raw)),
    400,
    "UNSUPPORTED_HASH_PARAMS",
  );
});

await runCase("wrong hash segment length", async () => {
  const raw = bodyFor({ passwordHash: validHash.slice(0, -1) });
  await expectError(
    await post(raw, buildSignedHeaders(raw)),
    400,
    "INVALID_HASH",
  );
});

if (!config.skipRateLimitTest) {
  await runCase("rate limit exceeded", async () => {
    const ip = "198.51.100.42";
    for (let i = 0; i < 10; i += 1) {
      const raw = JSON.stringify({ clientIp: ip });
      await expectError(
        await post(raw, buildSignedHeaders(raw)),
        400,
        "INVALID_BODY",
      );
    }
    const raw = JSON.stringify({ clientIp: ip });
    await expectError(
      await post(raw, buildSignedHeaders(raw)),
      429,
      "RATE_LIMITED",
    );
  });
}

const failed = outcomes.filter((outcome) => !outcome.ok);
console.log(
  `\n${outcomes.length - failed.length}/${outcomes.length} E2E checks passed`,
);
if (failed.length > 0) process.exitCode = 1;
