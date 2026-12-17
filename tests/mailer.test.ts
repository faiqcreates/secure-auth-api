import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { fileURLToPath } from "node:url";
import { pino } from "pino";
import { describe, expect, it, vi } from "vitest";
import { createBackground, createMockMailer, MailerConfigError, maskEmail } from "../src/lib/mailer.js";

const MSG = { to: "alice@example.com", subject: "Verify your email", text: "https://app.example/verify-email#token=abc" };

describe("mock mailer", () => {
  it("refuses to exist in production", () => {
    expect(() => createMockMailer("production")).toThrow(MailerConfigError);
  });

  it("in development prints the link, with a masked recipient", async () => {
    const out = vi.fn();
    await createMockMailer("development", out).send(MSG);
    expect(out).toHaveBeenCalledTimes(1);
    const line = out.mock.calls[0]![0] as string;
    expect(line).toContain(MSG.text);
    expect(line).toContain("a***@example.com");
    expect(line).not.toContain("alice@");
  });

  it("in test prints nothing", async () => {
    const out = vi.fn();
    await createMockMailer("test", out).send(MSG);
    expect(out).not.toHaveBeenCalled();
  });

  it.each([
    ["alice@example.com", "a***@example.com"],
    ["a@b.c", "a***@b.c"],
    ["no-at-sign", "***"],
    ["@example.com", "***"],
  ])("maskEmail(%s)", (input, masked) => {
    expect(maskEmail(input)).toBe(masked);
  });
});

describe("background runner", () => {
  function capture() {
    const lines: string[] = [];
    const logger = pino({ level: "trace" }, { write: (s: string) => lines.push(s) });
    return { lines, background: createBackground(logger) };
  }

  it("returns before the task starts", async () => {
    const { background } = capture();
    const started = vi.fn();
    background(async () => started());
    expect(started).not.toHaveBeenCalled();
    await new Promise((r) => setImmediate(r));
    expect(started).toHaveBeenCalledTimes(1);
  });

  it("a failing task is logged by error name and code only, never its message", async () => {
    const { lines, background } = capture();
    const secret = randomBytes(32).toString("base64url");
    background(async () => {
      throw Object.assign(new Error(`SMTP rejected token ${secret} for alice@example.com`), { code: "EAUTH" });
    });
    await new Promise((r) => setImmediate(r));
    await new Promise((r) => setImmediate(r));
    const all = lines.join("\n");
    expect(all).toContain("background task failed");
    expect(all).toContain("EAUTH");
    expect(all).not.toContain(secret);
    expect(all).not.toContain("alice@example.com");
  });
});

describe("server start-up", () => {
  it("exits non-zero in production because only the mock mailer exists", () => {
    const server = fileURLToPath(new URL("../src/server.ts", import.meta.url));
    // A production config that is otherwise valid. The DB URL points nowhere; the mailer check runs first.
    const res = spawnSync(process.execPath, ["--import", "tsx", server], {
      env: {
        PATH: process.env.PATH,
        SystemRoot: process.env.SystemRoot,
        NODE_ENV: "production",
        DATABASE_URL: "postgresql://u:p@127.0.0.1:1/db?sslmode=require",
        JWT_SECRET: randomBytes(32).toString("base64url"),
        APP_BASE_URL: "https://app.example",
        CORS_ORIGINS: "https://app.example",
      },
      encoding: "utf8",
      timeout: 30_000,
    });
    expect(res.status).toBe(1);
    expect(res.stderr).toContain("mock mailer cannot run in production");
    expect(res.stdout).not.toContain("server listening");
  }, 40_000);
});
