import { pino, type Logger } from "pino";
import request from "supertest";
import { describe, expect, it, vi } from "vitest";
import { createApp } from "../src/app.js";
import { createAccessTokenService } from "../src/lib/jwt.js";
import { createLogger, REDACT_PATHS } from "../src/lib/logger.js";
import { MailSendError } from "../src/lib/mailer.js";
import { generateOpaqueToken, readRefreshCookie } from "../src/lib/tokens.js";
import { createAuthenticate } from "../src/middleware/authenticate.js";
import {
  BAD_CURRENT_PASSWORD_RESPONSE,
  FORGOT_RESPONSE,
  INVALID_TOKEN_RESPONSE,
  RESEND_RESPONSE,
  RESET_OK_RESPONSE,
  VERIFY_OK_RESPONSE,
} from "../src/modules/account/account.routes.js";
import { createAccountService } from "../src/modules/account/account.service.js";
import { LOGIN_FAILED_RESPONSE } from "../src/modules/auth/auth.routes.js";
import { createAuthService } from "../src/modules/auth/auth.service.js";
import { createUsersService } from "../src/modules/users/users.service.js";
import { createFakeAudit, createFakeBackground, createFakeDb, createFakeMailer } from "./fakes.js";
import { ALLOWED_ORIGIN, buildTestEnv, TEST_JWT_SECRET } from "./helpers.js";

const EMAIL = "alice@example.com";
const PW = "tidal-marble-fig-orchard-47";
const NEW_PW = "copper-lantern-river-93";
const A = "/api/v1/auth";

function setup(envOverrides: Record<string, string> = {}, logger: Logger = createLogger("silent")) {
  const env = buildTestEnv(envOverrides);
  const fake = createFakeDb({ autoVerify: false });
  const { audit, entries } = createFakeAudit();
  const mail = createFakeMailer();
  const bg = createFakeBackground();
  const tokens = createAccessTokenService({ secret: TEST_JWT_SECRET, issuer: env.JWT_ISSUER, audience: env.JWT_AUDIENCE });
  const hashPassword = async (pw: string) => `hash(${pw})`;
  const verifyPassword = async (h: string, pw: string) => h === `hash(${pw})`;
  const accountService = createAccountService({
    db: fake.accountDb,
    audit,
    tokens,
    mailer: mail.mailer,
    background: bg.background,
    appBaseUrl: env.APP_BASE_URL,
    mailDailyLimit: env.MAIL_DAILY_LIMIT,
    logger,
    hashPassword,
    verifyPassword,
  });
  const authService = createAuthService({
    db: fake.db,
    audit,
    tokens,
    dummyHash: "dummy",
    lockoutThreshold: env.LOCKOUT_THRESHOLD,
    lockoutMinutes: env.LOCKOUT_MINUTES,
    refreshTtlDays: env.REFRESH_TOKEN_TTL_DAYS,
    hashPassword,
    verifyPassword,
    onRegistered: (u, c) => accountService.sendVerification(u, c),
  });
  const spy = {
    verifyEmail: vi.spyOn(accountService, "verifyEmail"),
    resend: vi.spyOn(accountService, "resendVerification"),
    forgot: vi.spyOn(accountService, "requestPasswordReset"),
    reset: vi.spyOn(accountService, "resetPassword"),
    change: vi.spyOn(accountService, "changePassword"),
  };
  const app = createApp(env, logger, {
    authService,
    accountService,
    authenticate: createAuthenticate(tokens, fake.usersById),
    usersService: createUsersService(fake.usersById),
  });
  const post = (path: string, body?: unknown) => request(app).post(`${A}${path}`).send(body as object);
  return { ...fake, ...mail, ...bg, app, env, entries, spy, post };
}
type T = ReturnType<typeof setup>;

function cookieOf(res: request.Response): string | null {
  const set = res.headers["set-cookie"] as unknown as string[] | undefined;
  return set ? readRefreshCookie(set[0]!.split(";")[0]) : null;
}

async function registerAndVerify(t: T, email = EMAIL) {
  await t.post("/register", { email, password: PW });
  await t.flush();
  const res = await t.post("/verify-email", { token: t.lastToken() });
  expect(res.status).toBe(200);
}

async function login(t: T, password = PW) {
  const res = await t.post("/login", { email: EMAIL, password });
  expect(res.status).toBe(200);
  return { cookie: cookieOf(res)!, access: res.body.accessToken as string };
}

async function mailedResetToken(t: T) {
  await t.post("/forgot-password", { email: EMAIL });
  await t.flush();
  return t.lastToken()!;
}

const me = (t: T, access: string) => request(t.app).get("/api/v1/users/me").set("Authorization", `Bearer ${access}`);
const refresh = (t: T, cookie: string) => request(t.app).post(`${A}/refresh`).set("Origin", ALLOWED_ORIGIN).set("Cookie", `refresh_token=${cookie}`);
const change = (t: T, access: string | null, body: unknown, opts: { cookie?: string; origin?: string | null } = {}) => {
  let r = request(t.app).post(`${A}/change-password`);
  const origin = opts.origin === undefined ? ALLOWED_ORIGIN : opts.origin;
  if (origin !== null) r = r.set("Origin", origin);
  if (access) r = r.set("Authorization", `Bearer ${access}`);
  if (opts.cookie) r = r.set("Cookie", `refresh_token=${opts.cookie}`);
  return r.send(body as object);
};

/** Bodies that must never reach the service. Each is [name, raw JSON]. */
const VALID_LOOKING = generateOpaqueToken();
const BAD_TOKEN_BODIES: [string, string][] = [
  ["empty object", "{}"],
  ["token as number", '{"token":123}'],
  ["token as array", `{"token":["${VALID_LOOKING}"]}`],
  ["operator object", '{"token":{"$ne":null}}'],
  ["42 chars", `{"token":"${"a".repeat(42)}"}`],
  ["44 chars", `{"token":"${"a".repeat(44)}"}`],
  ["padding char", `{"token":"${"a".repeat(42)}="}`],
  ["CRLF", `{"token":"${"a".repeat(41)}\\r\\n"}`],
  ["SQL-ish", `{"token":"' OR 1=1 --${"x".repeat(32)}"}`],
  ["extra userId", `{"token":"${VALID_LOOKING}","userId":"8f14e45f-ceea-467f-a0e6-1a3b2c4d5e6f"}`],
  ["proto pollution", `{"token":"${VALID_LOOKING}","__proto__":{"admin":true}}`],
  ["array body", `["${VALID_LOOKING}"]`],
];

const sendRaw = (t: T, path: string, raw: string) => request(t.app).post(`${A}${path}`).set("Content-Type", "application/json").send(raw);

describe("POST /auth/verify-email", () => {
  it("login is refused (generic 401) until the mailed link is used, then works", async () => {
    const t = setup();
    await t.post("/register", { email: EMAIL, password: PW });
    const blocked = await t.post("/login", { email: EMAIL, password: PW });
    expect(blocked.status).toBe(401);
    expect(blocked.body).toEqual(LOGIN_FAILED_RESPONSE);
    expect(blocked.headers["set-cookie"]).toBeUndefined();

    await t.flush();
    const res = await t.post("/verify-email", { token: t.lastToken() });
    expect(res.status).toBe(200);
    expect(res.body).toEqual(VERIFY_OK_RESPONSE);
    expect(res.headers["cache-control"]).toBe("no-store");
    expect((await t.post("/login", { email: EMAIL, password: PW })).status).toBe(200);
  });

  it("unverified looks exactly like a wrong password and an unknown email", async () => {
    const t = setup();
    await t.post("/register", { email: EMAIL, password: PW });
    const a = await t.post("/login", { email: EMAIL, password: PW });
    const b = await t.post("/login", { email: EMAIL, password: "wrong-password-123" });
    const c = await t.post("/login", { email: "nobody@example.com", password: PW });
    for (const r of [b, c]) {
      expect([r.status, r.text]).toEqual([a.status, a.text]);
    }
  });

  it("a reused, tampered or unknown token gets one generic 400", async () => {
    const t = setup();
    await registerAndVerify(t);
    const used = t.lastToken()!;
    for (const token of [used, (used[0] === "A" ? "B" : "A") + used.slice(1), generateOpaqueToken()]) {
      const res = await t.post("/verify-email", { token });
      expect(res.status).toBe(400);
      expect(res.body).toEqual(INVALID_TOKEN_RESPONSE);
    }
  });

  it.each(BAD_TOKEN_BODIES)("rejects malicious input (%s) before the service, without echoing it", async (_n, raw) => {
    const t = setup();
    const res = await sendRaw(t, "/verify-email", raw);
    expect(res.status).toBe(400);
    expect(t.spy.verifyEmail).not.toHaveBeenCalled();
    expect(res.text).not.toMatch(/OR 1=1|userId|__proto__|admin|\$ne/);
  });

  it("per-IP rate limit", async () => {
    const t = setup({ AUTH_RATE_LIMIT_IP_MAX: "2" });
    const codes = [];
    for (let i = 0; i < 3; i++) codes.push((await t.post("/verify-email", { token: generateOpaqueToken() })).status);
    expect(codes).toEqual([400, 400, 429]);
  });
});

describe("mail problems never change the response", () => {
  const shape = (r: request.Response) => ({ status: r.status, text: r.text, headers: Object.keys(r.headers).sort() });
  const ROUTES = ["/register", "/resend-verification", "/forgot-password"] as const;
  const bodyFor = (path: string) => (path === "/register" ? { email: "new@example.com", password: PW } : { email: EMAIL });

  /** An app with one unverified account, so every route below has real mail to send. */
  async function ready(env: Record<string, string> = {}) {
    const t = setup(env);
    await t.post("/register", { email: EMAIL, password: PW });
    await t.flush();
    vi.mocked(t.mailer.send).mockClear();
    return t;
  }

  it.each(ROUTES)("%s: a provider failure, a hung provider and the daily cap all look like success", async (path) => {
    const ok = await ready();
    const expected = shape(await ok.post(path, bodyFor(path)));
    expect(expected.status).toBe(202);
    await ok.flush();
    expect(ok.mailer.send).toHaveBeenCalledTimes(1);

    const failing = await ready();
    vi.mocked(failing.mailer.send).mockRejectedValue(new MailSendError("MAIL_HTTP_500"));
    expect(shape(await failing.post(path, bodyFor(path)))).toEqual(expected);
    await failing.flush();
    expect(failing.errors).toHaveLength(1);

    // send() never settles: getting a response at all proves the route does not wait for it.
    const hung = await ready();
    vi.mocked(hung.mailer.send).mockReturnValue(new Promise<void>(() => undefined));
    expect(shape(await hung.post(path, bodyFor(path)))).toEqual(expected);

    const capped = await ready({ MAIL_DAILY_LIMIT: "1" }); // used up by the first registration
    expect(shape(await capped.post(path, bodyFor(path)))).toEqual(expected);
    await capped.flush();
    expect(capped.mailer.send).not.toHaveBeenCalled();
    expect(capped.errors).toEqual([]);
  });

  it.each(ROUTES)("%s: does not wait for the cap check", async (path) => {
    const t = await ready();
    t.accountTx.verificationToken.count.mockReturnValue(new Promise<number>(() => undefined));
    expect((await t.post(path, bodyFor(path))).status).toBe(202);
  });
});

describe("POST /auth/forgot-password", () => {
  it("known and unknown emails get the same status, body and header names; only the known one gets mail", async () => {
    const t = setup();
    await registerAndVerify(t);
    const sentBefore = t.sent.length;
    const known = await t.post("/forgot-password", { email: EMAIL });
    const unknown = await t.post("/forgot-password", { email: "nobody@example.com" });
    expect(known.status).toBe(202);
    expect(known.body).toEqual(FORGOT_RESPONSE);
    expect([unknown.status, unknown.text]).toEqual([known.status, known.text]);
    expect(Object.keys(unknown.headers).sort()).toEqual(Object.keys(known.headers).sort());
    expect(known.headers["cache-control"]).toBe("no-store");
    await t.flush();
    expect(t.sent.length).toBe(sentBefore + 1);
    expect(t.sent.at(-1)!.to).toBe(EMAIL);
  });

  it("per-email limit applies to every email, existing or not, across case and spacing variants", async () => {
    const t = setup({ MAIL_RATE_LIMIT_EMAIL_MAX: "2", AUTH_RATE_LIMIT_IP_MAX: "100" });
    await registerAndVerify(t);
    const statuses = async (emails: string[]) => {
      const out = [];
      for (const email of emails) out.push((await t.post("/forgot-password", { email })).status);
      return out;
    };
    expect(await statuses([EMAIL, " ALICE@example.com ", "Alice@Example.COM"])).toEqual([202, 202, 429]);
    expect(await statuses(["ghost@example.com", "GHOST@example.com", "ghost@example.com"])).toEqual([202, 202, 429]);
    expect(await statuses(["other@example.com"])).toEqual([202]);
  });

  it("per-IP rate limit", async () => {
    const t = setup({ AUTH_RATE_LIMIT_IP_MAX: "2" });
    const codes = [];
    for (let i = 0; i < 3; i++) codes.push((await t.post("/forgot-password", { email: `u${i}@example.com` })).status);
    expect(codes).toEqual([202, 202, 429]);
  });

  it.each([
    ["email as array", '{"email":["alice@example.com"]}'],
    ["operator object", '{"email":{"$ne":null}}'],
    ["CRLF header injection", '{"email":"alice@example.com\\r\\nBcc: evil@example.com"}'],
    ["extra role key", '{"email":"alice@example.com","role":"ADMIN"}'],
    ["oversized", `{"email":"${"a".repeat(400)}@example.com"}`],
    ["proto pollution", '{"email":"alice@example.com","__proto__":{"x":1}}'],
  ])("rejects malicious input (%s) before the service", async (_n, raw) => {
    const t = setup();
    const res = await sendRaw(t, "/forgot-password", raw);
    expect(res.status).toBe(400);
    expect(t.spy.forgot).not.toHaveBeenCalled();
    expect(res.text).not.toMatch(/evil|ADMIN|\$ne|alice/);
  });
});

describe("POST /auth/resend-verification", () => {
  it("unverified, verified and unknown emails get the identical 202; only the unverified one gets mail", async () => {
    const t = setup();
    await registerAndVerify(t, "done@example.com");
    await t.post("/register", { email: EMAIL, password: PW });
    await t.flush();
    const before = t.sent.length;
    const responses = [];
    for (const email of [EMAIL, "done@example.com", "nobody@example.com"]) responses.push(await t.post("/resend-verification", { email }));
    for (const r of responses) {
      expect([r.status, r.body]).toEqual([202, RESEND_RESPONSE]);
      expect(r.headers["cache-control"]).toBe("no-store");
    }
    await t.flush();
    expect(t.sent.length).toBe(before + 1);
    expect(t.sent.at(-1)!.to).toBe(EMAIL);
  });

  it("per-email limit for unknown emails too", async () => {
    const t = setup({ MAIL_RATE_LIMIT_EMAIL_MAX: "1" });
    const a = await t.post("/resend-verification", { email: "ghost@example.com" });
    const b = await t.post("/resend-verification", { email: "Ghost@Example.com" });
    expect([a.status, b.status]).toEqual([202, 429]);
  });

  it("rejects an extra key", async () => {
    const t = setup();
    expect((await t.post("/resend-verification", { email: EMAIL, userId: "x" })).status).toBe(400);
    expect(t.spy.resend).not.toHaveBeenCalled();
  });
});

describe("POST /auth/reset-password", () => {
  it("resets, logs out every session, refuses old tokens and the old password", async () => {
    const t = setup();
    await registerAndVerify(t);
    const s1 = await login(t);
    const s2 = await login(t);
    expect((await me(t, s1.access)).status).toBe(200);

    const token = await mailedResetToken(t);
    const res = await t.post("/reset-password", { token, newPassword: NEW_PW });
    expect(res.status).toBe(200);
    expect(res.body).toEqual(RESET_OK_RESPONSE);
    expect(res.headers["cache-control"]).toBe("no-store");
    expect((res.headers["set-cookie"] as unknown as string[])[0]).toMatch(/^refresh_token=;.*Expires=Thu, 01 Jan 1970/);

    expect((await me(t, s1.access)).status).toBe(401);
    expect((await me(t, s2.access)).status).toBe(401);
    expect((await refresh(t, s1.cookie)).status).toBe(401);
    expect((await refresh(t, s2.cookie)).status).toBe(401);
    expect((await t.post("/login", { email: EMAIL, password: PW })).status).toBe(401);
    expect((await t.post("/login", { email: EMAIL, password: NEW_PW })).status).toBe(200);

    const reuse = await t.post("/reset-password", { token, newPassword: "third-strong-pass-55" });
    expect([reuse.status, reuse.body]).toEqual([400, INVALID_TOKEN_RESPONSE]);
  });

  it("clears an active lockout", async () => {
    const t = setup({ LOCKOUT_THRESHOLD: "3" });
    await registerAndVerify(t);
    for (let i = 0; i < 3; i++) await t.post("/login", { email: EMAIL, password: "wrong-password-123" });
    expect(t.users.get(EMAIL)!.lockedUntil).not.toBeNull();
    await t.post("/reset-password", { token: await mailedResetToken(t), newPassword: NEW_PW });
    expect((await t.post("/login", { email: EMAIL, password: NEW_PW })).status).toBe(200);
  });

  it.each([
    ["too short", "short-pw-1", "at least 12"],
    ["too long", "k9#vT2!q".repeat(16) + "x", "at most 128"],
    ["common", "Password1234", "too common"],
  ])("enforces the password policy (%s) and does not burn the token", async (_n, newPassword, msg) => {
    const t = setup();
    await registerAndVerify(t);
    const token = await mailedResetToken(t);
    const res = await t.post("/reset-password", { token, newPassword });
    expect(res.status).toBe(400);
    expect(JSON.stringify(res.body)).toContain(msg);
    expect(res.text).not.toContain(newPassword);
    expect(t.spy.reset).not.toHaveBeenCalled();
    expect((await t.post("/reset-password", { token, newPassword: NEW_PW })).status).toBe(200);
  });

  it.each(BAD_TOKEN_BODIES.map(([n, raw]) => [n, raw.replace(/}$/, `,"newPassword":"${NEW_PW}"}`)] as [string, string]))(
    "rejects malicious input (%s) before the service",
    async (_n, raw) => {
      const t = setup();
      const res = await sendRaw(t, "/reset-password", raw);
      expect(res.status).toBe(400);
      expect(t.spy.reset).not.toHaveBeenCalled();
    },
  );

  it("an email or userId in the body cannot pick the account", async () => {
    const t = setup();
    await registerAndVerify(t);
    const token = await mailedResetToken(t);
    for (const extra of [{ email: "mallory@example.com" }, { userId: "8f14e45f-ceea-467f-a0e6-1a3b2c4d5e6f" }]) {
      expect((await t.post("/reset-password", { token, newPassword: NEW_PW, ...extra })).status).toBe(400);
    }
    expect(t.spy.reset).not.toHaveBeenCalled();
  });

  it("per-IP rate limit", async () => {
    const t = setup({ AUTH_RATE_LIMIT_IP_MAX: "2" });
    const codes = [];
    for (let i = 0; i < 3; i++) codes.push((await t.post("/reset-password", { token: generateOpaqueToken(), newPassword: NEW_PW })).status);
    expect(codes).toEqual([400, 400, 429]);
  });
});

describe("POST /auth/change-password", () => {
  async function twoSessions(env: Record<string, string> = {}) {
    const t = setup(env);
    await registerAndVerify(t);
    return { t, current: await login(t), other: await login(t) };
  }
  const body = { currentPassword: PW, newPassword: NEW_PW };

  it("returns a fresh access token that works; the old one fails; this session stays, the other ends", async () => {
    const { t, current, other } = await twoSessions();
    const res = await change(t, current.access, body, { cookie: current.cookie });
    expect(res.status).toBe(200);
    expect(res.headers["cache-control"]).toBe("no-store");
    expect(res.body).toEqual({ accessToken: expect.any(String), tokenType: "Bearer", expiresIn: 600 });
    expect(res.headers["set-cookie"]).toBeUndefined(); // the current cookie is kept as is

    expect((await me(t, res.body.accessToken)).status).toBe(200);
    expect((await me(t, current.access)).status).toBe(401);
    expect((await me(t, other.access)).status).toBe(401);
    expect((await refresh(t, current.cookie)).status).toBe(200);
    expect((await refresh(t, other.cookie)).status).toBe(401);
    expect((await t.post("/login", { email: EMAIL, password: NEW_PW })).status).toBe(200);
  });

  it.each([
    ["no cookie", () => undefined],
    ["an unknown cookie", () => generateOpaqueToken()],
  ])("with %s, every session is revoked and the cookie is cleared", async (_n, cookie) => {
    const { t, current, other } = await twoSessions();
    const res = await change(t, current.access, body, { cookie: cookie() });
    expect(res.status).toBe(200);
    expect((res.headers["set-cookie"] as unknown as string[])[0]).toMatch(/^refresh_token=;/);
    expect((await refresh(t, current.cookie)).status).toBe(401);
    expect((await refresh(t, other.cookie)).status).toBe(401);
    expect((await me(t, res.body.accessToken)).status).toBe(200);
  });

  it("a wrong current password gets 400 and changes nothing", async () => {
    const { t, current } = await twoSessions();
    const res = await change(t, current.access, { currentPassword: "not-my-password-1", newPassword: NEW_PW }, { cookie: current.cookie });
    expect([res.status, res.body]).toEqual([400, BAD_CURRENT_PASSWORD_RESPONSE]);
    expect((await me(t, current.access)).status).toBe(200);
    expect((await t.post("/login", { email: EMAIL, password: PW })).status).toBe(200);
  });

  it("requires a valid bearer token", async () => {
    const { t, current } = await twoSessions();
    expect((await change(t, null, body, { cookie: current.cookie })).status).toBe(401);
    expect((await change(t, "a.b.c", body)).status).toBe(401);
    expect(t.spy.change).not.toHaveBeenCalled();
  });

  it.each([
    ["a foreign origin", "https://evil.example"],
    ["a look-alike origin", `${ALLOWED_ORIGIN}.evil.example`],
    ["a null origin", "null"],
    ["no origin", null],
  ])("refuses %s with 403", async (_n, origin) => {
    const { t, current } = await twoSessions();
    const res = await change(t, current.access, body, { cookie: current.cookie, origin });
    expect(res.status).toBe(403);
    expect(t.spy.change).not.toHaveBeenCalled();
  });

  it.each([
    ["short new password", { currentPassword: PW, newPassword: "short-pw-1" }],
    ["common new password", { currentPassword: PW, newPassword: "Password1234" }],
    ["userId injection", { ...body, userId: "8f14e45f-ceea-467f-a0e6-1a3b2c4d5e6f" }],
    ["role injection", { ...body, role: "ADMIN" }],
    ["array password", { currentPassword: [PW], newPassword: NEW_PW }],
    ["operator object", { currentPassword: { $ne: null }, newPassword: NEW_PW }],
    ["missing current password", { newPassword: NEW_PW }],
  ])("rejects %s with 400 before the service", async (_n, b) => {
    const { t, current } = await twoSessions();
    const res = await change(t, current.access, b, { cookie: current.cookie });
    expect(res.status).toBe(400);
    expect(t.spy.change).not.toHaveBeenCalled();
    expect(res.text).not.toContain(PW);
  });

  it("per-user rate limit caps current-password guessing", async () => {
    const { t, current } = await twoSessions({ AUTH_RATE_LIMIT_EMAIL_MAX: "2" });
    const wrong = { currentPassword: "guess-password-1", newPassword: NEW_PW };
    const codes = [];
    for (let i = 0; i < 3; i++) codes.push((await change(t, current.access, wrong)).status);
    expect(codes).toEqual([400, 400, 429]);
  });
});

describe("no secrets in logs, audit or responses", () => {
  it("tokens, passwords and emails never reach the request log or the audit trail", async () => {
    const lines: string[] = [];
    const logger = pino({ level: "trace", redact: { paths: REDACT_PATHS, censor: "[REDACTED]" } }, { write: (s: string) => lines.push(s) });
    const t = setup({}, logger);
    const email = "secret.person@example.com";
    await t.post("/register", { email, password: PW });
    await t.flush();
    const verifyToken = t.lastToken()!;
    await t.post("/verify-email", { token: verifyToken });
    await t.post("/forgot-password", { email });
    await t.flush();
    const resetToken = t.lastToken()!;
    await t.post("/reset-password", { token: resetToken, newPassword: NEW_PW });
    const l = await t.post("/login", { email, password: NEW_PW });
    const cookie = cookieOf(l)!;
    const c = await change(t, l.body.accessToken, { currentPassword: NEW_PW, newPassword: "fourth-strong-pass-44" }, { cookie });
    expect(c.status).toBe(200);

    const logs = lines.join("\n");
    const audit = JSON.stringify(t.entries);
    expect(lines.length).toBeGreaterThan(0);
    for (const secret of [PW, NEW_PW, "fourth-strong-pass-44", verifyToken, resetToken, cookie, l.body.accessToken, c.body.accessToken, email]) {
      expect(logs).not.toContain(secret);
      expect(audit).not.toContain(secret);
    }
  });
});
