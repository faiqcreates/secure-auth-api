import { createApp } from "./app.js";
import { EnvError, loadEnv } from "./config/env.js";
import { createLogger } from "./lib/logger.js";

let env;
try {
  env = loadEnv(process.env);
} catch (err) {
  // Message lists offending keys only, never their values.
  console.error(err instanceof EnvError ? err.message : "Failed to load configuration");
  process.exit(1);
}

const logger = createLogger(env.LOG_LEVEL);
const app = createApp(env, logger);

const server = app.listen(env.PORT, () => {
  logger.info({ port: env.PORT, env: env.NODE_ENV }, "server listening");
});

function shutdown(signal: string) {
  logger.info({ signal }, "shutting down");
  server.close((err) => {
    if (err) {
      logger.error({ err }, "error during shutdown");
      process.exit(1);
    }
    process.exit(0);
  });
  // Force exit if connections do not drain in time.
  setTimeout(() => process.exit(1), 10_000).unref();
}

process.on("SIGTERM", () => shutdown("SIGTERM"));
process.on("SIGINT", () => shutdown("SIGINT"));
