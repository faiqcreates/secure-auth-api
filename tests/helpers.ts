import { createApp } from "../src/app.js";
import { loadEnv } from "../src/config/env.js";
import { createLogger } from "../src/lib/logger.js";

export const ALLOWED_ORIGIN = "http://localhost:5173";
/** Placeholder only: unit tests never open a DB connection. */
export const TEST_DB_URL = "postgresql://test:test@localhost:5432/test";

/** Build an app with safe test defaults; override any env key per test. */
export function buildTestApp(overrides: Record<string, string> = {}) {
  const env = loadEnv({
    NODE_ENV: "test",
    LOG_LEVEL: "silent",
    CORS_ORIGINS: ALLOWED_ORIGIN,
    DATABASE_URL: TEST_DB_URL,
    ...overrides,
  });
  return createApp(env, createLogger(env.LOG_LEVEL));
}
