import { describe, expect, it } from "vitest";
import { EnvError, loadEnv as rawLoadEnv } from "../src/config/env.js";
import { TEST_DB_URL, TEST_JWT_SECRET } from "./helpers.js";

// Every case gets a valid DATABASE_URL and JWT_SECRET unless it overrides them.
const loadEnv = (source: Record<string, string | undefined>) =>
  rawLoadEnv({ DATABASE_URL: TEST_DB_URL, JWT_SECRET: TEST_JWT_SECRET, ...source });

/** A complete, valid production config (placeholders only). */
const PROD = {
  NODE_ENV: "production",
  DATABASE_URL: "postgresql://u:p@h/db?sslmode=require",
  APP_BASE_URL: "https://app.example",
  CORS_ORIGINS: "https://app.example",
  TRUST_PROXY: "1",
  MAIL_API_KEY: "placeholder-not-a-real-key",
  MAIL_FROM: "no-reply@app.example",
};

describe("production rules", () => {
  it("accepts a complete config, with Secure cookies by default", () => {
    const env = loadEnv(PROD);
    expect([env.COOKIE_SECURE, env.TRUST_PROXY, env.MAIL_DAILY_LIMIT]).toEqual([true, 1, 200]);
  });

  // One key broken at a time: the error must name that key and no other, and never show the value.
  it.each([
    ["CORS_ORIGINS", undefined],
    ["CORS_ORIGINS", "http://app.example"],
    ["CORS_ORIGINS", "https://app.example,http://b.example"],
    ["TRUST_PROXY", undefined],
    ["TRUST_PROXY", "0"],
    ["JWT_SECRET", undefined],
    ["JWT_SECRET", "x".repeat(31)],
    ["COOKIE_SECURE", "false"],
    ["APP_BASE_URL", undefined],
    ["APP_BASE_URL", "http://app.example"],
    ["DATABASE_URL", "postgresql://u:p@h/db"],
    ["MAIL_API_KEY", undefined],
    ["MAIL_API_KEY", ""],
    ["MAIL_API_KEY", "too-short"],
    ["MAIL_API_KEY", "placeholder-key-with\r\nX-Injected: 1"],
    ["MAIL_FROM", undefined],
    ["MAIL_FROM", ""],
    ["MAIL_FROM", "not-an-email"],
    ["MAIL_FROM", "a@app.example\r\nBcc: x@evil.example"],
    ["MAIL_FROM", "App <no-reply@app.example>"],
    ["MAIL_DAILY_LIMIT", "0"],
    ["MAIL_DAILY_LIMIT", "unlimited"],
  ])("refuses %s = %j", (key, value) => {
    let message = "";
    try {
      loadEnv({ ...PROD, [key]: value });
    } catch (err) {
      expect(err).toBeInstanceOf(EnvError);
      message = (err as Error).message;
    }
    const keys = message.split("\n").slice(1).map((line) => line.trim().split(/[.:]/)[0]);
    expect([...new Set(keys)]).toEqual([key]);
    if (value && value !== "false" && value !== "0") expect(message).not.toContain(value);
  });

  it("development and test need no mail settings", () => {
    for (const NODE_ENV of ["development", "test"]) {
      expect(loadEnv({ NODE_ENV, MAIL_API_KEY: "", MAIL_FROM: "" }).MAIL_API_KEY).toBeUndefined();
    }
  });
});

describe("env validation", () => {
  it("applies safe defaults", () => {
    const env = loadEnv({});
    expect(env.NODE_ENV).toBe("development");
    expect(env.TRUST_PROXY).toBe(0);
    expect(env.CORS_ORIGINS).toEqual([]);
  });

  it("parses a comma-separated origin list", () => {
    const env = loadEnv({ CORS_ORIGINS: "https://a.example, https://b.example:8443" });
    expect(env.CORS_ORIGINS).toEqual(["https://a.example", "https://b.example:8443"]);
  });

  it.each([
    ["wildcard origin", { CORS_ORIGINS: "*" }],
    ["origin with a path", { CORS_ORIGINS: "https://a.example/app" }],
    ["non-numeric port", { PORT: "abc" }],
    ["negative trust proxy", { TRUST_PROXY: "-1" }],
    ["boolean trust proxy", { TRUST_PROXY: "true" }],
    ["unknown NODE_ENV", { NODE_ENV: "staging" }],
    ["http origin in production", { NODE_ENV: "production", CORS_ORIGINS: "http://a.example" }],
    ["missing DATABASE_URL", { DATABASE_URL: undefined }],
    ["non-postgres DATABASE_URL", { DATABASE_URL: "mysql://u:p@h/db" }],
    ["DATABASE_URL with injected whitespace", { DATABASE_URL: "postgresql://u:p@h/db; DROP TABLE x" }],
    ["production DATABASE_URL without TLS", { NODE_ENV: "production", DATABASE_URL: "postgresql://u:p@h/db" }],
    ["production DATABASE_URL with sslmode=disable", { NODE_ENV: "production", DATABASE_URL: "postgresql://u:p@h/db?sslmode=disable" }],
    ["missing JWT_SECRET", { JWT_SECRET: undefined }],
    ["short JWT_SECRET", { JWT_SECRET: "x".repeat(31) }],
    ["JWT_SECRET with whitespace", { JWT_SECRET: `${"x".repeat(32)} y` }],
    ["COOKIE_SECURE=false in production", { NODE_ENV: "production", COOKIE_SECURE: "false", DATABASE_URL: "postgresql://u:p@h/db?sslmode=require" }],
    ["COOKIE_SECURE not a boolean", { COOKIE_SECURE: "yes" }],
    ["lockout threshold below 3", { LOCKOUT_THRESHOLD: "1" }],
    ["refresh TTL over 30 days", { REFRESH_TOKEN_TTL_DAYS: "90" }],
  ])("rejects %s", (_name, source) => {
    expect(() => loadEnv(source)).toThrow(EnvError);
  });

  it("COOKIE_SECURE defaults to true and may be false only outside production", () => {
    expect(loadEnv({}).COOKIE_SECURE).toBe(true);
    expect(loadEnv({ NODE_ENV: "development", COOKIE_SECURE: "false" }).COOKIE_SECURE).toBe(false);
    expect(loadEnv({ NODE_ENV: "test", COOKIE_SECURE: "false" }).COOKIE_SECURE).toBe(false);
  });

  it("never echoes the JWT secret in errors", () => {
    try {
      loadEnv({ JWT_SECRET: "short-secret-value" });
      expect.unreachable();
    } catch (err) {
      expect((err as Error).message).toContain("JWT_SECRET");
      expect((err as Error).message).not.toContain("short-secret-value");
    }
  });

  it("error messages name the key but never echo the value", () => {
    const secretish = "https://super-secret-value.example/path";
    try {
      loadEnv({ CORS_ORIGINS: secretish });
      expect.unreachable();
    } catch (err) {
      expect((err as Error).message).toContain("CORS_ORIGINS");
      expect((err as Error).message).not.toContain("super-secret-value");
    }
  });

  it("accepts a TLS DATABASE_URL in production", () => {
    const env = loadEnv({ ...PROD, DATABASE_URL: "postgresql://u:p@h.neon.tech/db?sslmode=require" });
    expect(env.DATABASE_URL).toContain("sslmode=require");
  });

  it("APP_BASE_URL: an origin only, https in production, localhost default otherwise", () => {
    expect(loadEnv({}).APP_BASE_URL).toBe("http://localhost:5173");
    expect(loadEnv({}).MAIL_RATE_LIMIT_EMAIL_MAX).toBe(3);
    const prod = { NODE_ENV: "production", DATABASE_URL: "postgresql://u:p@h/db?sslmode=require" };
    expect(() => loadEnv(prod)).toThrow(/APP_BASE_URL/); // the http default is refused in production
    expect(() => loadEnv({ ...prod, APP_BASE_URL: "http://app.example" })).toThrow(/APP_BASE_URL/);
    for (const bad of ["https://app.example/path", "javascript:alert(1)", "https://evil.example#x", "*"]) {
      expect(() => loadEnv({ APP_BASE_URL: bad })).toThrow(EnvError);
    }
    expect(() => loadEnv({ MAIL_RATE_LIMIT_EMAIL_MAX: "0" })).toThrow(EnvError);
  });

  it("never echoes the database password in errors", () => {
    try {
      loadEnv({ NODE_ENV: "production", DATABASE_URL: "postgresql://u:hunter2-db-secret@h/db" });
      expect.unreachable();
    } catch (err) {
      expect((err as Error).message).toContain("DATABASE_URL");
      expect((err as Error).message).not.toContain("hunter2-db-secret");
    }
  });
});
