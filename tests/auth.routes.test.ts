import { pino } from "pino";
import request from "supertest";
import { describe, expect, it, vi } from "vitest";
import { createApp } from "../src/app.js";
import { createAccessTokenService } from "../src/lib/jwt.js";
import { REDACT_PATHS } from "../src/lib/logger.js";
import { sha256Hex } from "../src/lib/tokens.js";
import { createAuthService } from "../src/modules/auth/auth.service.js";
import { createFakeAudit, createFakeDb } from "./fakes.js";
import { buildTestApp, buildTestEnv, TEST_JWT_SECRET } from "./helpers.js";

const GOOD_PW = "tidal-marble-fig-orchard-47";
const REGISTER = "/api/v1/auth/register";
const LOGIN = "/api/v1/auth/login";

function setup(envOverrides: Record<string, string> = {}) {
  const env = buildTestEnv(envOverrides);
  const { db, users, refreshTokens } = createFakeDb();
  const { audit, entries } = createFakeAudit();
  const tokens = createAccessTokenService({ secret: TEST_JWT_SECRET, issuer: env.JWT_ISSUER, audience: env.JWT_AUDIENCE });
  const authService = createAuthService({
    db,
    audit,
    tokens,
    dummyHash: "dummy",
    lockoutThreshold: env.LOCKOUT_THRESHOLD,
    lockoutMinutes: env.LOCKOUT_MINUTES,
    refreshTtlDays: env.REFRESH_TOKEN_TTL_DAYS,
    hashPassword: async (pw) => `hash(${pw})`,
    verifyPassword: async (h, pw) => h === `hash(${pw})`,
  });
  const register = vi.spyOn(authService, "register");
  const login = vi.spyOn(authService, "login");
  const app = buildTestApp(envOverrides, { authService });
  return { app, users, refreshTokens, entries, tokens, register, login };
}

describe("POST /auth/register", () => {
  it("returns 202 with a generic body", async () => {
    const t = setup();
    const res = await request(t.app).post(REGISTER).send({ email: "  Alice@Example.COM ", password: GOOD_PW });
    expect(res.status).toBe(202);
    expect(res.body).toEqual({ message: "Registration received" });
    expect(t.users.has("alice@example.com")).toBe(true); // normalized
    expect(res.headers["set-cookie"]).toBeUndefined(); // no session on register
  });

  it("a duplicate email gets the identical status and body", async () => {
    const t = setup();
    const a = await request(t.app).post(REGISTER).send({ email: "bob@example.com", password: GOOD_PW });
    const b = await request(t.app).post(REGISTER).send({ email: "BOB@example.com", password: "different-strong-pass-77" });
    expect([b.status, b.body]).toEqual([a.status, a.body]);
  });

  it.each([
    ["too short", "short-pw-1", "at least 12"],
    ["too long", "k9#vT2!q".repeat(16) + "x", "at most 128"],
    ["common", "Password1234", "too common"],
  ])("rejects a %s password with a policy message", async (_n, password, msg) => {
    const t = setup();
    const res = await request(t.app).post(REGISTER).send({ email: "c@example.com", password });
    expect(res.status).toBe(400);
    expect(res.body.issues).toEqual([{ field: "password", message: expect.stringContaining(msg) }]);
    expect(JSON.stringify(res.body)).not.toContain(password);
    expect(t.register).not.toHaveBeenCalled();
  });
});

describe("malicious input (both routes)", () => {
  const cases: [string, unknown][] = [
    ["role escalation", { email: "m@example.com", password: GOOD_PW, role: "ADMIN" }],
    ["client-chosen id", { email: "m@example.com", password: GOOD_PW, id: "00000000-0000-4000-8000-000000000000" }],
    ["NoSQL operator as email", { email: { $ne: "" }, password: GOOD_PW }],
    ["NoSQL operator as password", { email: "m@example.com", password: { $gt: "" } }],
    ["array email", { email: ["m@example.com"], password: GOOD_PW }],
    ["number password", { email: "m@example.com", password: 123456789012 }],
    ["null fields", { email: null, password: null }],
    ["SQL injection in email", { email: "' OR 1=1 --", password: GOOD_PW }],
    ["CRLF in email", { email: "m@example.com\r\nBcc: x@evil.test", password: GOOD_PW }],
    ["oversized email", { email: `${"a".repeat(400)}@example.com`, password: GOOD_PW }],
    ["oversized password", { email: "m@example.com", password: "a".repeat(1025) }],
    ["missing fields", {}],
    ["array body", [{ email: "m@example.com", password: GOOD_PW }]],
  ];

  for (const route of [REGISTER, LOGIN]) {
    it.each(cases)(`${route}: rejects %s with 400 and never reaches the service`, async (_n, body) => {
      const t = setup();
      const res = await request(t.app).post(route).send(body as object);
      expect(res.status).toBe(400);
      expect(res.body.error).toBe("Invalid request");
      expect(t.register).not.toHaveBeenCalled();
      expect(t.login).not.toHaveBeenCalled();
      expect(t.users.size).toBe(0);
    });
  }

  it("rejects a __proto__ key (prototype pollution) and does not echo unknown keys", async () => {
    const t = setup();
    const res = await request(t.app)
      .post(REGISTER)
      .set("Content-Type", "application/json")
      .send(`{"email":"p@example.com","password":"${GOOD_PW}","__proto__":{"role":"ADMIN"},"isAdmin":true}`);
    expect(res.status).toBe(400);
    expect(JSON.stringify(res.body)).not.toMatch(/__proto__|isAdmin/);
    expect(({} as Record<string, unknown>).role).toBeUndefined();
    expect(t.register).not.toHaveBeenCalled();
  });

  it("rejects a non-JSON content type", async () => {
    const t = setup();
    const res = await request(t.app).post(LOGIN).set("Content-Type", "text/plain").send("email=a@b.c&password=x");
    expect(res.status).toBe(400);
    expect(t.login).not.toHaveBeenCalled();
  });

  it("rejects a body over 10 kb", async () => {
    const t = setup();
    const res = await request(t.app).post(LOGIN).send({ email: "a@example.com", password: "x".repeat(11_000) });
    expect(res.status).toBe(413);
  });
});

describe("POST /auth/login", () => {
  async function registered(overrides: Record<string, string> = {}) {
    const t = setup(overrides);
    await request(t.app).post(REGISTER).send({ email: "alice@example.com", password: GOOD_PW });
    return t;
  }

  it("success: access token in the body, refresh token only in a hardened cookie", async () => {
    const t = await registered();
    const res = await request(t.app).post(LOGIN).send({ email: "ALICE@example.com ", password: GOOD_PW });
    expect(res.status).toBe(200);
    expect(res.headers["cache-control"]).toBe("no-store");
    expect(res.body).toEqual({ accessToken: expect.any(String), tokenType: "Bearer", expiresIn: 600 });
    await expect(t.tokens.verify(res.body.accessToken)).resolves.toMatchObject({ sub: expect.any(String) });

    const cookie = (res.headers["set-cookie"] as unknown as string[])[0]!;
    expect(cookie).toMatch(/^refresh_token=[A-Za-z0-9_-]{43};/);
    expect(cookie).toContain("HttpOnly");
    expect(cookie).toContain("Secure");
    expect(cookie).toContain("SameSite=Strict");
    expect(cookie).toContain("Path=/api/v1/auth");
    expect(cookie).toMatch(/Max-Age=604800/);
    const raw = cookie.split(";")[0]!.split("=")[1]!;
    expect(t.refreshTokens[0]!.tokenHash).toBe(sha256Hex(raw));
    expect(JSON.stringify(t.refreshTokens)).not.toContain(raw);
    expect(JSON.stringify(res.body)).not.toContain(raw);
  });

  it("omits the Secure flag only when COOKIE_SECURE=false outside production", async () => {
    const t = await registered({ COOKIE_SECURE: "false" });
    const res = await request(t.app).post(LOGIN).send({ email: "alice@example.com", password: GOOD_PW });
    const cookie = (res.headers["set-cookie"] as unknown as string[])[0]!;
    expect(cookie).not.toContain("Secure");
    expect(cookie).toContain("HttpOnly");
  });

  it("unknown email, wrong password and locked account are indistinguishable on the wire", async () => {
    const t = await registered({ LOCKOUT_THRESHOLD: "3" });
    await request(t.app).post(REGISTER).send({ email: "carol@example.com", password: GOOD_PW });
    for (let i = 0; i < 3; i++) await request(t.app).post(LOGIN).send({ email: "carol@example.com", password: "wrong-password-1" });

    const unknown = await request(t.app).post(LOGIN).send({ email: "nobody@example.com", password: GOOD_PW });
    const wrong = await request(t.app).post(LOGIN).send({ email: "alice@example.com", password: "wrong-password-1" });
    const locked = await request(t.app).post(LOGIN).send({ email: "carol@example.com", password: GOOD_PW }); // correct pw!

    const shape = (r: request.Response) => ({
      status: r.status,
      body: r.body,
      text: r.text,
      contentType: r.headers["content-type"],
      cacheControl: r.headers["cache-control"],
      setCookie: r.headers["set-cookie"],
      headerNames: Object.keys(r.headers).sort(),
    });
    expect(shape(unknown)).toEqual(shape(wrong));
    expect(shape(locked)).toEqual(shape(wrong));
    expect(wrong.status).toBe(401);
    expect(wrong.body).toEqual({ error: "Invalid email or password" });
  });
});

describe("auth rate limiting", () => {
  it("per-IP limit on login returns 429", async () => {
    const t = setup({ AUTH_RATE_LIMIT_IP_MAX: "3", AUTH_RATE_LIMIT_EMAIL_MAX: "100" });
    for (let i = 0; i < 3; i++) {
      expect((await request(t.app).post(LOGIN).send({ email: `u${i}@example.com`, password: "x-password-12" })).status).toBe(401);
    }
    const res = await request(t.app).post(LOGIN).send({ email: "u9@example.com", password: "x-password-12" });
    expect(res.status).toBe(429);
    expect(res.body).toEqual({ error: "Too many requests" });
  });

  it("per-IP limit on register returns 429", async () => {
    const t = setup({ AUTH_RATE_LIMIT_IP_MAX: "2", AUTH_RATE_LIMIT_EMAIL_MAX: "100" });
    await request(t.app).post(REGISTER).send({ email: "a@example.com", password: GOOD_PW });
    await request(t.app).post(REGISTER).send({ email: "b@example.com", password: GOOD_PW });
    expect((await request(t.app).post(REGISTER).send({ email: "c@example.com", password: GOOD_PW })).status).toBe(429);
  });

  it("per-email limit keys on the normalized email, the same for existing and unknown accounts", async () => {
    const t = setup({ AUTH_RATE_LIMIT_IP_MAX: "100", AUTH_RATE_LIMIT_EMAIL_MAX: "2" });
    await request(t.app).post(REGISTER).send({ email: "alice@example.com", password: GOOD_PW });

    const statuses = async (variants: string[]) => {
      const out: number[] = [];
      for (const email of variants) out.push((await request(t.app).post(LOGIN).send({ email, password: "wrong-password-1" })).status);
      return out;
    };
    // Case and whitespace variants share one bucket, so they cannot dodge the limit.
    expect(await statuses(["alice@example.com", " ALICE@example.com", "Alice@Example.com "])).toEqual([401, 401, 429]);
    expect(await statuses(["ghost@example.com", "GHOST@example.com ", "ghost@example.com"])).toEqual([401, 401, 429]);
    // A different email is unaffected.
    expect(await statuses(["dave@example.com"])).toEqual([401]);
  });
});

describe("logs never contain secrets", () => {
  it("passwords, emails and tokens do not reach the request log", async () => {
    const lines: string[] = [];
    const logger = pino({ level: "trace", redact: { paths: REDACT_PATHS, censor: "[REDACTED]" } }, { write: (s: string) => lines.push(s) });
    const env = buildTestEnv();
    const t = setup();
    // Same service and fake DB, but an app whose logger we can read.
    const authService = createAuthService({
      db: createFakeDb().db,
      audit: createFakeAudit().audit,
      tokens: t.tokens,
      dummyHash: "dummy",
      lockoutThreshold: 5,
      lockoutMinutes: 15,
      refreshTtlDays: 7,
      hashPassword: async (pw) => `hash(${pw})`,
      verifyPassword: async (h, pw) => h === `hash(${pw})`,
    });
    const app = createApp(env, logger, { authService });
    await request(app).post(REGISTER).send({ email: "secret.person@example.com", password: GOOD_PW });
    const res = await request(app).post(LOGIN).send({ email: "secret.person@example.com", password: GOOD_PW });
    const all = lines.join("\n");
    expect(lines.length).toBeGreaterThan(0);
    expect(all).not.toContain(GOOD_PW);
    expect(all).not.toContain("secret.person@example.com");
    expect(all).not.toContain(res.body.accessToken);
    const raw = (res.headers["set-cookie"] as unknown as string[])[0]!.split(";")[0]!.split("=")[1]!;
    expect(all).not.toContain(raw);
  });
});
