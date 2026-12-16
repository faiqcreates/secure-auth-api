import { describe, expect, it } from "vitest";
import { EnvError, loadEnv } from "../src/config/env.js";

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
});
