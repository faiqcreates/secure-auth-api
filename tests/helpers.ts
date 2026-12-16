import { createApp } from "../src/app.js";
import { loadEnv } from "../src/config/env.js";
import { createLogger } from "../src/lib/logger.js";

export const ALLOWED_ORIGIN = "http://localhost:5173";

/** Build an app with safe test defaults; override any env key per test. */
export function buildTestApp(overrides: Record<string, string> = {}) {
  const env = loadEnv({
    NODE_ENV: "test",
    LOG_LEVEL: "silent",
    CORS_ORIGINS: ALLOWED_ORIGIN,
    ...overrides,
  });
  return createApp(env, createLogger(env.LOG_LEVEL));
}
