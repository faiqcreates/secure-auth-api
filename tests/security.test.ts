import { Writable } from "node:stream";
import express from "express";
import { pino } from "pino";
import request from "supertest";
import { describe, expect, it } from "vitest";
import { createApp } from "../src/app.js";
import { loadEnv } from "../src/config/env.js";
import { createLogger, REDACT_PATHS } from "../src/lib/logger.js";
import { loggableError } from "../src/middleware/errorHandler.js";
import { requireRole } from "../src/middleware/requireRole.js";
import type { AuthService } from "../src/modules/auth/auth.service.js";
import { createFakeAudit } from "./fakes.js";
import { buildFullApp, GOOD_PW } from "./fullApp.js";
import { ALLOWED_ORIGIN, buildTestEnv, TEST_JWT_SECRET } from "./helpers.js";

const bearer = (token: string) => ({ Authorization: `Bearer ${token}` });
/** These sweeps send many requests per route and per email; rate limits have their own tests. */
const ROOMY_LIMITS = { AUTH_RATE_LIMIT_IP_MAX: "100", AUTH_RATE_LIMIT_EMAIL_MAX: "100", MAIL_RATE_LIMIT_EMAIL_MAX: "20" };

describe("security headers", () => {
  const t = buildFullApp();

  it.each(["/api/v1/health", "/api/v1/nope", "/api/v1/admin/users"])("%s: hardened headers on every response", async (path) => {
    const res = await request(t.app).get(path);
    expect(res.headers["content-security-policy"]).toBe("default-src 'none';base-uri 'none';form-action 'none';frame-ancestors 'none'");
    expect(res.headers["x-frame-options"]).toBe("DENY");
    expect(res.headers["strict-transport-security"]).toBe("max-age=31536000; includeSubDomains");
    expect(res.headers["x-content-type-options"]).toBe("nosniff");
    expect(res.headers["referrer-policy"]).toBe("no-referrer");
    expect(res.headers["cross-origin-resource-policy"]).toBe("same-origin");
    expect(res.headers["cache-control"]).toBe("no-store");
    expect(res.headers["x-powered-by"]).toBeUndefined();
    expect(res.headers["content-type"]).toMatch(/^application\/json/);
  });

  it("CORS preflight: an allowed origin gets only GET/POST and the two allowed headers", async () => {
    const res = await request(t.app)
      .options("/api/v1/auth/login")
      .set("Origin", ALLOWED_ORIGIN)
      .set("Access-Control-Request-Method", "POST");
    expect(res.headers["access-control-allow-origin"]).toBe(ALLOWED_ORIGIN);
    expect(res.headers["access-control-allow-methods"]).toBe("GET,POST");
    expect(res.headers["access-control-allow-headers"]).toBe("Content-Type,Authorization");
  });

  it("CORS preflight: a foreign origin gets no CORS headers at all", async () => {
    const res = await request(t.app)
      .options("/api/v1/admin/users")
      .set("Origin", "https://evil.example")
      .set("Access-Control-Request-Method", "GET")
      .set("Access-Control-Request-Headers", "authorization");
    expect(res.headers["access-control-allow-origin"]).toBeUndefined();
    expect(res.headers["access-control-allow-credentials"]).toBeUndefined();
  });

  it("form and text bodies are never parsed (only JSON is), so they cannot smuggle fields", async () => {
    const form = await request(t.app)
      .post("/api/v1/auth/login")
      .type("form")
      .send({ email: "a@example.com", password: GOOD_PW });
    expect(form.status).toBe(400);
  });
});

describe("no stack traces or internals in error responses", () => {
  const PROD = {
    NODE_ENV: "production",
    LOG_LEVEL: "silent",
    CORS_ORIGINS: "https://app.example.com",
    APP_BASE_URL: "https://app.example.com",
    DATABASE_URL: "postgresql://u:p@db.example.com:5432/app?sslmode=require",
    JWT_SECRET: TEST_JWT_SECRET,
    TRUST_PROXY: "1",
    MAIL_API_KEY: "placeholder-not-a-real-key",
    MAIL_FROM: "no-reply@example.com",
  };
  const exploding: AuthService = {
    register: async () => {
      throw new Error("db exploded at /srv/app/src/secret.ts:42 password=hunter2");
    },
    login: async () => {
      throw Object.assign(new Error("Invalid `prisma.user.findUnique()` invocation"), { code: "P1001" });
    },
    refresh: async () => ({ ok: false }),
    logout: async () => undefined,
  };

  it.each(["production", "development"])("%s: an unexpected error is a bare 500", async (mode) => {
    const env = loadEnv({ ...PROD, NODE_ENV: mode, ...(mode === "development" ? { CORS_ORIGINS: ALLOWED_ORIGIN } : {}) });
    const app = createApp(env, createLogger("silent"), { authService: exploding });
    for (const path of ["/api/v1/auth/register", "/api/v1/auth/login"]) {
      const res = await request(app).post(path).send({ email: "a@example.com", password: GOOD_PW });
      expect(res.status).toBe(500);
      expect(res.body).toEqual({ error: "Internal server error" });
      expect(res.text).not.toMatch(/stack|at \/|\.ts|prisma|P1001|hunter2|Error/);
    }
  });
});

describe("500 logging", () => {
  function capture() {
    const lines: string[] = [];
    const stream = new Writable({
      write(chunk, _enc, cb) {
        lines.push(chunk.toString());
        cb();
      },
    });
    return { log: pino({ level: "info", redact: { paths: REDACT_PATHS, censor: "[REDACTED]" } }, stream), lines };
  }

  it("a Prisma error is logged by name and code only, so query values (an email) never reach the log", async () => {
    const { log, lines } = capture();
    const leaky = Object.assign(new Error("Invalid `prisma.user.findUnique()` invocation: { where: { email: \"victim@example.com\" } }"), {
      name: "PrismaClientKnownRequestError",
      code: "P2025",
    });
    const authService: AuthService = {
      register: async () => undefined,
      login: async () => {
        throw leaky;
      },
      refresh: async () => ({ ok: false }),
      logout: async () => undefined,
    };
    const app = createApp(buildTestEnv(), log, { authService });
    const res = await request(app).post("/api/v1/auth/login").send({ email: "victim@example.com", password: GOOD_PW });
    expect(res.status).toBe(500);
    const out = lines.join("");
    expect(out).toContain("PrismaClientKnownRequestError");
    expect(out).toContain("P2025");
    expect(out).not.toContain("victim@example.com");
  });

  it("other errors keep their message and stack in the log (never in the response)", () => {
    const e = new TypeError("boom");
    expect(loggableError(e)).toMatchObject({ name: "TypeError", message: "boom", stack: expect.stringContaining("boom") });
    expect(loggableError("a string")).toEqual({ name: "string" });
  });
});

describe("broken access control", () => {
  it("/users/me only ever returns the caller: ids in the path, query or body are ignored", async () => {
    const t = buildFullApp();
    const alice = await t.login("alice@example.com");
    const bob = await t.login("bob@example.com");

    const viaQuery = await request(t.app).get(`/api/v1/users/me?id=${bob.id}&userId=${bob.id}`).set(bearer(alice.accessToken));
    expect(viaQuery.status).toBe(200);
    expect(viaQuery.body.user.id).toBe(alice.id);
    expect(viaQuery.text).not.toContain("bob@example.com");

    // There is no /users/:id route at all, so another user's id is just an unknown path.
    const viaPath = await request(t.app).get(`/api/v1/users/${bob.id}`).set(bearer(alice.accessToken));
    expect(viaPath.status).toBe(404);
    expect(viaPath.text).not.toContain("bob@example.com");
  });

  it("a USER cannot list users through the admin route", async () => {
    const t = buildFullApp();
    const alice = await t.login("alice@example.com");
    await t.login("bob@example.com");
    const res = await request(t.app).get("/api/v1/admin/users").set(bearer(alice.accessToken));
    expect(res.status).toBe(403);
    expect(res.text).not.toContain("bob@example.com");
  });

  it("change-password cannot be pointed at another account (strict body, id from the token only)", async () => {
    const t = buildFullApp();
    const alice = await t.login("alice@example.com");
    const bob = await t.login("bob@example.com");
    const bobHash = t.users.get("bob@example.com")!.passwordHash;
    const res = await request(t.app)
      .post("/api/v1/auth/change-password")
      .set("Origin", ALLOWED_ORIGIN)
      .set(bearer(alice.accessToken))
      .send({ currentPassword: GOOD_PW, newPassword: "copper-lantern-river-93", userId: bob.id });
    expect(res.status).toBe(400);
    expect(t.users.get("bob@example.com")!.passwordHash).toBe(bobHash);
  });

  it("requireRole fails closed when authenticate did not run", async () => {
    const { audit, entries } = createFakeAudit();
    const app = express();
    app.get("/x", requireRole("ADMIN", audit), (_req, res) => void res.json({ reached: true }));
    const res = await request(app).get("/x").set("X-Role", "ADMIN");
    expect(res.status).toBe(401);
    expect(res.body).toEqual({ error: "Unauthorized" });
    expect(entries).toEqual([]);
  });
});

describe("mass assignment: every write route rejects extra fields", () => {
  const EXTRAS = [
    { role: "ADMIN" },
    { id: "00000000-0000-4000-8000-000000000000" },
    { userId: "00000000-0000-4000-8000-000000000000" },
    { emailVerifiedAt: "2020-01-01T00:00:00Z" },
    { passwordHash: "$argon2id$v=19$m=1,t=1,p=1$x$y" },
    { failedLoginCount: 0, lockedUntil: null },
  ];
  const TOKEN = "A".repeat(43);
  const routes: [string, Record<string, unknown>][] = [
    ["/api/v1/auth/register", { email: "new@example.com", password: GOOD_PW }],
    ["/api/v1/auth/login", { email: "alice@example.com", password: GOOD_PW }],
    ["/api/v1/auth/verify-email", { token: TOKEN }],
    ["/api/v1/auth/resend-verification", { email: "alice@example.com" }],
    ["/api/v1/auth/forgot-password", { email: "alice@example.com" }],
    ["/api/v1/auth/reset-password", { token: TOKEN, newPassword: "copper-lantern-river-93" }],
    ["/api/v1/auth/change-password", { currentPassword: GOOD_PW, newPassword: "copper-lantern-river-93" }],
    ["/api/v1/auth/refresh", {}],
    ["/api/v1/auth/logout", {}],
  ];

  it.each(routes)("%s", async (path, valid) => {
    const t = buildFullApp(ROOMY_LIMITS);
    const alice = await t.login("alice@example.com");
    const before = JSON.stringify([...t.users.values()]);
    for (const extra of EXTRAS) {
      const res = await request(t.app)
        .post(path)
        .set("Origin", ALLOWED_ORIGIN)
        .set(bearer(alice.accessToken))
        .send({ ...valid, ...extra });
      expect(res.status).toBe(400);
      expect(res.text).not.toMatch(/ADMIN|argon2|lockedUntil|emailVerifiedAt/);
    }
    expect(JSON.stringify([...t.users.values()])).toBe(before);
    expect(t.users.get("alice@example.com")!.role).toBe("USER");
  });

  it("a __proto__ payload neither passes validation nor pollutes Object.prototype", async () => {
    const t = buildFullApp();
    const res = await request(t.app)
      .post("/api/v1/auth/register")
      .set("Content-Type", "application/json")
      .send('{"email":"p@example.com","password":"tidal-marble-fig-orchard-47","__proto__":{"role":"ADMIN","isAdmin":true}}');
    expect(res.status).toBe(400);
    expect(({} as Record<string, unknown>).role).toBeUndefined();
    expect(({} as Record<string, unknown>).isAdmin).toBeUndefined();
    expect(t.users.has("p@example.com")).toBe(false);
  });
});

describe("injection payloads never cause a 500 or reach the data layer as operators", () => {
  const PAYLOADS: unknown[] = [
    "' OR '1'='1",
    "admin@example.com'; DROP TABLE \"User\";--",
    "\" OR \"\"=\"",
    { $ne: null },
    { $gt: "" },
    ["alice@example.com"],
    "alice@example.com\r\nBcc: victim@example.com",
    "${7*7}{{7*7}}",
    "<script>alert(1)</script>@example.com",
    "\u0000alice@example.com",
    "x".repeat(5000),
  ];
  const fields: [string, string][] = [
    ["/api/v1/auth/login", "email"],
    ["/api/v1/auth/login", "password"],
    ["/api/v1/auth/register", "email"],
    ["/api/v1/auth/forgot-password", "email"],
    ["/api/v1/auth/verify-email", "token"],
    ["/api/v1/auth/reset-password", "token"],
  ];

  it.each(fields)("%s (%s)", async (path, field) => {
    const t = buildFullApp(ROOMY_LIMITS);
    await t.login("alice@example.com");
    const base: Record<string, unknown> = { email: "alice@example.com", password: GOOD_PW, token: "A".repeat(43), newPassword: "copper-lantern-river-93" };
    const shape: Record<string, string[]> = {
      "/api/v1/auth/login": ["email", "password"],
      "/api/v1/auth/register": ["email", "password"],
      "/api/v1/auth/forgot-password": ["email"],
      "/api/v1/auth/verify-email": ["token"],
      "/api/v1/auth/reset-password": ["token", "newPassword"],
    };
    for (const payload of PAYLOADS) {
      const body = Object.fromEntries(shape[path]!.map((k) => [k, k === field ? payload : base[k]]));
      const res = await request(t.app).post(path).send(body);
      expect([400, 401, 202]).toContain(res.status);
      expect(res.text).not.toMatch(/<script>|DROP TABLE|\$ne|49|Bcc:/);
    }
    // Operator objects and arrays were stopped by Zod: the fake DB only ever saw strings.
    for (const call of t.db.user.findUnique.mock.calls) expect(typeof call[0].where.email).toBe("string");
  });
});
