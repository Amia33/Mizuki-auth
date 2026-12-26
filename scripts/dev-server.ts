import { existsSync } from "node:fs";
import { serve } from "@hono/node-server";
import { createApp } from "../src/hono-app.js";
import { readConfig } from "../src/config.js";
import { createMemoryStore } from "../src/store.js";

if (existsSync(".env")) {
  process.loadEnvFile(".env");
}

const config = readConfig(process.env);
const app = createApp(config, createMemoryStore());
const port = Number(process.env.PORT ?? 3000);

serve({ fetch: (request) => app.fetch(request), port });
console.log(
  `Local verifier listening on http://localhost:${port}/${config.verifyPath}`,
);
