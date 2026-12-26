import { createHash, createHmac, randomBytes } from "node:crypto";
import { hash as argon2Hash } from "argon2";

// Copy values into this block, run `pnpm test:e2e`, then restore it to blank.
// Local:      baseUrl "http://localhost:3000", verifyHost "localhost:3000",
//             protectionBypass "" (run `pnpm dev` first).
// Production: baseUrl "https://<domain>", verifyHost "<domain>",
//             protectionBypass = Vercel Protection Bypass secret.
// Note: the E2E run consumes requests against the verifier's per-IP/global
// rate limits, so wait a minute between repeated runs or set
// skipRateLimitTest to skip the deliberate limit-tripping case.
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

const REQUIRED_KEYS = [
  "baseUrl",
  "verifyPath",
  "verifyHost",
  "authHmacSecret",
  "argon2Pepper",
  "testPassword",
] as const;

const missingKeys = REQUIRED_KEYS.filter(
  (key) => E2E_CONFIG[key].trim() === "",
);
if (missingKeys.length > 0) {
  console.error(
    `E2E_CONFIG is missing values for: ${missingKeys.join(", ")}. Fill the block at the top of scripts/e2e.ts, run, then restore it.`,
  );
  process.exit(1);
}

const baseUrl = E2E_CONFIG.baseUrl.replace(/\/+$/, "");
const verifyPath = E2E_CONFIG.verifyPath;
const verifyHost = E2E_CONFIG.verifyHost.toLowerCase();
let parsedBaseUrl: URL;
try {
  parsedBaseUrl = new URL(baseUrl);
} catch {
  console.error("E2E_CONFIG.baseUrl must be a valid URL");
  process.exit(1);
}
if (parsedBaseUrl.host.toLowerCase() !== verifyHost) {
  console.error(
    `E2E_CONFIG.verifyHost (${verifyHost}) must equal the host of E2E_CONFIG.baseUrl (${parsedBaseUrl.host})`,
  );
  process.exit(1);
}

const hmacSecret = Buffer.from(E2E_CONFIG.authHmacSecret, "base64");
const pepper = Buffer.from(E2E_CONFIG.argon2Pepper, "base64");
const targetUrl = `${baseUrl}/${verifyPath}`;
const validHash = await argon2Hash(E2E_CONFIG.testPassword, {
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
  if (E2E_CONFIG.protectionBypass) {
    result["x-vercel-protection-bypass"] = E2E_CONFIG.protectionBypass;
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
    password: E2E_CONFIG.testPassword,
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

if (!E2E_CONFIG.skipRateLimitTest) {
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
