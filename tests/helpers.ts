import { randomBytes } from "node:crypto";
import { createApp, type AppDeps } from "../src/app.js";
import { loadEnv } from "../src/config/env.js";
import { createLogger } from "../src/lib/logger.js";

export const ALLOWED_ORIGIN = "http://localhost:5173";
/** Placeholder only: unit tests never open a DB connection. */
export const TEST_DB_URL = "postgresql://test:test@localhost:5432/test";
/** Random per test run; never a hard-coded secret. */
export const TEST_JWT_SECRET = randomBytes(32).toString("base64url");

export function buildTestEnv(overrides: Record<string, string> = {}) {
  return loadEnv({
    NODE_ENV: "test",
    LOG_LEVEL: "silent",
    CORS_ORIGINS: ALLOWED_ORIGIN,
    DATABASE_URL: TEST_DB_URL,
    JWT_SECRET: TEST_JWT_SECRET,
    ...overrides,
  });
}

/** Build an app with safe test defaults; override any env key per test. */
export function buildTestApp(overrides: Record<string, string> = {}, deps: AppDeps = {}) {
  const env = buildTestEnv(overrides);
  return createApp(env, createLogger(env.LOG_LEVEL), deps);
}
