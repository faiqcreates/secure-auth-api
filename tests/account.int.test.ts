/**
 * Account flows on a real Postgres (Neon TEST branch). Skipped unless TEST_DATABASE_URL is set.
 * Proves what the fakes cannot: real single-use claims, real cascades and real audit rows.
 * Only touches users under @account-int-test.invalid and cleans them up. Mail is captured, never sent.
 */
import request from "supertest";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createAccessTokenService } from "../src/lib/jwt.js";
import { createLogger } from "../src/lib/logger.js";
import { createDummyHash } from "../src/lib/password.js";
import { createPrismaClient, type PrismaClient } from "../src/lib/prisma.js";
import { readRefreshCookie, sha256Hex } from "../src/lib/tokens.js";
import { createAuthenticate } from "../src/middleware/authenticate.js";
import { createAccountService, type AccountService } from "../src/modules/account/account.service.js";
import { createAuditService } from "../src/modules/audit/audit.service.js";
import { createAuthService } from "../src/modules/auth/auth.service.js";
import { createUsersService } from "../src/modules/users/users.service.js";
import { createFakeBackground, createFakeMailer } from "./fakes.js";
import { ALLOWED_ORIGIN, buildTestApp, buildTestEnv } from "./helpers.js";

const TEST_DB = process.env.TEST_DATABASE_URL;
// Unique to this file: integration files run in parallel, and cleanup deletes every user under this domain.
const DOMAIN = "@account-int-test.invalid";
const PW = "tidal-marble-fig-orchard-47";
const NEW_PW = "copper-lantern-river-93";
const run = `a${Date.now()}`;
const email = (name: string) => `${name}-${run}${DOMAIN}`;
const CTX = { ip: "203.0.113.9", userAgent: "vitest-int" };
const A = "/api/v1/auth";

describe.skipIf(!TEST_DB)("account flows against a real database", () => {
  let prisma: PrismaClient;
  let app: ReturnType<typeof buildTestApp>;
  let account: AccountService;
  const mail = createFakeMailer();
  const bg = createFakeBackground();
  const secrets: string[] = [PW, NEW_PW];

  async function cleanup() {
    const users = await prisma.user.findMany({ where: { email: { endsWith: DOMAIN } }, select: { id: true } });
    const ids = users.map((u) => u.id);
    await prisma.auditLog.deleteMany({ where: { userId: { in: ids } } });
    await prisma.user.deleteMany({ where: { id: { in: ids } } }); // refresh and verification tokens cascade
  }

  const post = (path: string, body: object) => request(app).post(`${A}${path}`).send(body);
  const cookieOf = (res: request.Response) => readRefreshCookie((res.headers["set-cookie"] as unknown as string[])[0]!.split(";")[0])!;
  const me = (access: string) => request(app).get("/api/v1/users/me").set("Authorization", `Bearer ${access}`);

  async function registerVerified(e: string) {
    await post("/register", { email: e, password: PW });
    await bg.flush();
    const token = mail.lastToken()!;
    secrets.push(token);
    expect((await post("/verify-email", { token })).status).toBe(200);
    return prisma.user.findUniqueOrThrow({ where: { email: e } });
  }

  async function login(e: string, password = PW) {
    const res = await post("/login", { email: e, password });
    expect(res.status).toBe(200);
    const s = { cookie: cookieOf(res), access: res.body.accessToken as string };
    secrets.push(s.cookie, s.access);
    return s;
  }

  async function resetTokenFor(e: string) {
    await post("/forgot-password", { email: e });
    await bg.flush();
    const token = mail.lastToken()!;
    secrets.push(token);
    return token;
  }

  beforeAll(async () => {
    if (process.env.DATABASE_URL && process.env.DATABASE_URL === TEST_DB) throw new Error("TEST_DATABASE_URL must differ from DATABASE_URL");
    const overrides = { DATABASE_URL: TEST_DB!, AUTH_RATE_LIMIT_IP_MAX: "500", MAIL_RATE_LIMIT_EMAIL_MAX: "20" };
    const env = buildTestEnv(overrides);
    prisma = createPrismaClient(TEST_DB!);
    await cleanup();
    const audit = createAuditService(prisma, createLogger("silent"));
    const tokens = createAccessTokenService({ secret: env.JWT_SECRET, issuer: env.JWT_ISSUER, audience: env.JWT_AUDIENCE });
    account = createAccountService({ db: prisma, audit, tokens, mailer: mail.mailer, background: bg.background, appBaseUrl: env.APP_BASE_URL, mailDailyLimit: 100_000, logger: createLogger("silent") });
    const auth = createAuthService({
      db: prisma,
      audit,
      tokens,
      dummyHash: await createDummyHash(),
      lockoutThreshold: env.LOCKOUT_THRESHOLD,
      lockoutMinutes: env.LOCKOUT_MINUTES,
      refreshTtlDays: env.REFRESH_TOKEN_TTL_DAYS,
      onRegistered: (u, c) => account.sendVerification(u, c),
    });
    app = buildTestApp(overrides, {
      authService: auth,
      accountService: account,
      authenticate: createAuthenticate(tokens, prisma),
      usersService: createUsersService(prisma),
    });
  }, 30_000);

  afterAll(async () => {
    if (!prisma) return;
    await cleanup();
    await prisma.$disconnect();
  });

  it("verification: hashed single-use token, login blocked until verified", async () => {
    const e = email("verify");
    await post("/register", { email: e, password: PW });
    await bg.flush();
    const token = mail.lastToken()!;
    secrets.push(token);
    const user = await prisma.user.findUniqueOrThrow({ where: { email: e } });
    const rows = await prisma.verificationToken.findMany({ where: { userId: user.id } });
    expect(rows).toHaveLength(1);
    expect(rows[0]!.tokenHash).toBe(sha256Hex(token));
    expect(rows[0]!.purpose).toBe("EMAIL_VERIFICATION");

    expect((await post("/login", { email: e, password: PW })).status).toBe(401);
    expect((await post("/verify-email", { token })).status).toBe(200);
    expect((await post("/verify-email", { token })).status).toBe(400);
    expect((await prisma.user.findUniqueOrThrow({ where: { id: user.id } })).emailVerifiedAt).not.toBeNull();
    await login(e);
    expect(await prisma.auditLog.count({ where: { userId: user.id, event: "EMAIL_VERIFIED" } })).toBe(1);
  }, 30_000);

  it("reset: a new request voids the old link; success revokes every session and old access tokens", async () => {
    const e = email("reset");
    const user = await registerVerified(e);
    const s1 = await login(e);
    const s2 = await login(e);
    const first = await resetTokenFor(e);
    const second = await resetTokenFor(e);
    expect((await post("/reset-password", { token: first, newPassword: NEW_PW })).status).toBe(400);

    expect((await post("/reset-password", { token: second, newPassword: NEW_PW })).status).toBe(200);
    expect(await prisma.refreshToken.count({ where: { userId: user.id, revokedAt: null } })).toBe(0);
    expect(await prisma.verificationToken.count({ where: { userId: user.id, purpose: "PASSWORD_RESET", usedAt: null } })).toBe(0);
    expect((await me(s1.access)).status).toBe(401);
    expect((await me(s2.access)).status).toBe(401);
    expect((await request(app).post(`${A}/refresh`).set("Origin", ALLOWED_ORIGIN).set("Cookie", `refresh_token=${s1.cookie}`)).status).toBe(401);
    expect((await post("/login", { email: e, password: PW })).status).toBe(401);
    await login(e, NEW_PW);
    expect(await prisma.auditLog.count({ where: { userId: user.id, event: "PASSWORD_RESET_COMPLETED" } })).toBe(1);
  }, 30_000);

  it("real concurrent resets with one token: exactly one wins", async () => {
    const e = email("race");
    await registerVerified(e);
    const token = await resetTokenFor(e);
    const results = await Promise.all(
      ["race-strong-pass-111", "race-strong-pass-222", "race-strong-pass-333"].map((p) => account.resetPassword(token, p, CTX)),
    );
    expect(results.filter(Boolean)).toHaveLength(1);
  }, 30_000);

  it("change password keeps this session, ends the others, and returns a working token", async () => {
    const e = email("change");
    const user = await registerVerified(e);
    const current = await login(e);
    const other = await login(e);
    const res = await request(app)
      .post(`${A}/change-password`)
      .set("Origin", ALLOWED_ORIGIN)
      .set("Authorization", `Bearer ${current.access}`)
      .set("Cookie", `refresh_token=${current.cookie}`)
      .send({ currentPassword: PW, newPassword: NEW_PW });
    expect(res.status).toBe(200);
    secrets.push(res.body.accessToken);
    expect((await me(res.body.accessToken)).status).toBe(200);
    expect((await me(current.access)).status).toBe(401);
    const live = await prisma.refreshToken.findMany({ where: { userId: user.id, revokedAt: null } });
    const currentRow = await prisma.refreshToken.findUniqueOrThrow({ where: { tokenHash: sha256Hex(current.cookie) } });
    const otherRow = await prisma.refreshToken.findUniqueOrThrow({ where: { tokenHash: sha256Hex(other.cookie) } });
    expect(live.map((r) => r.familyId)).toEqual([currentRow.familyId]);
    expect(otherRow.revokedAt).not.toBeNull();
  }, 30_000);

  it("audit rows never contain emails, passwords or tokens", async () => {
    const rows = await prisma.auditLog.findMany({ where: { createdAt: { gte: new Date(Number(run.slice(1))) } } });
    const json = JSON.stringify(rows);
    expect(json).not.toContain(DOMAIN);
    for (const s of secrets) {
      expect(json).not.toContain(s);
      expect(json).not.toContain(sha256Hex(s));
    }
  });
});
