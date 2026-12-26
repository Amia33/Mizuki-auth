import { createApp } from "./app.js";
import { readConfig } from "./config.js";
import { createUpstashStore } from "./store.js";

const config = readConfig(process.env);
const store = createUpstashStore(process.env);

export default createApp(config, store);
