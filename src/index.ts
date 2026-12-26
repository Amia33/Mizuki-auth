import { Hono } from "hono";
import { readConfig } from "./config.js";
import { createApp } from "./hono-app.js";
import { createUpstashStore } from "./store.js";

const config = readConfig(process.env);
const store = createUpstashStore(process.env);

export default createApp(config, store, new Hono());
