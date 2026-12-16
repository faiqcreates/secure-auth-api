import { describe, expect, it } from "vitest";
import { EnvError, loadEnv as rawLoadEnv } from "../src/config/env.js";
import { TEST_DB_URL } from "./helpers.js";

// Every case gets a valid DATABASE_URL unless it overrides it.
const loadEnv = (source: Record<string, string | undefined>) => rawLoadEnv({ DATABASE_URL: TEST_DB_URL, ...source });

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
  ])("rejects %s", (_name, source) => {
    expect(() => loadEnv(source)).toThrow(EnvError);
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
    const env = loadEnv({ NODE_ENV: "production", DATABASE_URL: "postgresql://u:p@h.neon.tech/db?sslmode=require" });
    expect(env.DATABASE_URL).toContain("sslmode=require");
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
