/**
 * Real-database flows on a Neon TEST branch. Skipped unless TEST_DATABASE_URL is set
 * (in the shell, or in .env: `npm test` loads it with node --env-file-if-exists). Only touches users under @auth-int-test.invalid and cleans them up.
 */
import request from "supertest";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createAccessTokenService } from "../src/lib/jwt.js";
import { createLogger } from "../src/lib/logger.js";
import { createDummyHash } from "../src/lib/password.js";
import { createPrismaClient, type PrismaClient } from "../src/lib/prisma.js";
import { sha256Hex } from "../src/lib/tokens.js";
import { createAuditService } from "../src/modules/audit/audit.service.js";
import { createAuthService } from "../src/modules/auth/auth.service.js";
import { buildTestApp, buildTestEnv } from "./helpers.js";

const TEST_DB = process.env.TEST_DATABASE_URL;
// Unique to this file: integration files run in parallel, and cleanup deletes every user under this domain.
const DOMAIN = "@auth-int-test.invalid";
const GOOD_PW = "tidal-marble-fig-orchard-47";
const run = `${Date.now()}`;
const email = (name: string) => `${name}-${run}${DOMAIN}`;

describe.skipIf(!TEST_DB)("auth flows against a real database", () => {
  let prisma: PrismaClient;
  let app: ReturnType<typeof buildTestApp>;

  async function cleanup() {
    const users = await prisma.user.findMany({ where: { email: { endsWith: DOMAIN } }, select: { id: true } });
    const ids = users.map((u) => u.id);
    await prisma.auditLog.deleteMany({ where: { userId: { in: ids } } });
    await prisma.user.deleteMany({ where: { id: { in: ids } } }); // refresh tokens cascade
  }

  beforeAll(async () => {
    // Safety: never run destructive cleanup against the app's main database.
    if (process.env.DATABASE_URL && process.env.DATABASE_URL === TEST_DB) throw new Error("TEST_DATABASE_URL must differ from DATABASE_URL");
    const env = buildTestEnv({ DATABASE_URL: TEST_DB!, LOCKOUT_THRESHOLD: "3" });
    prisma = createPrismaClient(TEST_DB!);
    await cleanup();
    const authService = createAuthService({
      db: prisma,
      audit: createAuditService(prisma, createLogger("silent")),
      tokens: createAccessTokenService({ secret: env.JWT_SECRET, issuer: env.JWT_ISSUER, audience: env.JWT_AUDIENCE }),
      dummyHash: await createDummyHash(),
      lockoutThreshold: env.LOCKOUT_THRESHOLD,
      lockoutMinutes: env.LOCKOUT_MINUTES,
      refreshTtlDays: env.REFRESH_TOKEN_TTL_DAYS,
    });
    app = buildTestApp({ DATABASE_URL: TEST_DB!, LOCKOUT_THRESHOLD: "3", AUTH_RATE_LIMIT_IP_MAX: "100" }, { authService });
  }, 30_000);

  afterAll(async () => {
    if (!prisma) return;
    await cleanup();
    await prisma.$disconnect();
  });

  it("register stores an argon2id hash; a duplicate is accepted silently and changes nothing", async () => {
    const e = email("reg");
    expect((await request(app).post("/api/v1/auth/register").send({ email: e, password: GOOD_PW })).status).toBe(202);
    const before = await prisma.user.findUniqueOrThrow({ where: { email: e } });
    expect(before.passwordHash).toMatch(/^\$argon2id\$v=19\$m=19456,t=2,p=1\$/);
    expect(before.role).toBe("USER");
    expect((await request(app).post("/api/v1/auth/register").send({ email: e.toUpperCase(), password: "another-strong-pass-77" })).status).toBe(202);
    const after = await prisma.user.findUniqueOrThrow({ where: { email: e } });
    expect(after.passwordHash).toBe(before.passwordHash);
    const audits = await prisma.auditLog.findMany({ where: { event: "REGISTER", userId: before.id } });
    expect(audits).toHaveLength(1);
  });

  it("login stores only the SHA-256 of the refresh cookie", async () => {
    const e = email("login");
    await request(app).post("/api/v1/auth/register").send({ email: e, password: GOOD_PW });
    // Unverified: the same generic 401 as a wrong password.
    const blocked = await request(app).post("/api/v1/auth/login").send({ email: e, password: GOOD_PW });
    expect(blocked.status).toBe(401);
    expect(blocked.body).toEqual({ error: "Invalid email or password" });
    expect(blocked.headers["set-cookie"]).toBeUndefined();
    await prisma.user.update({ where: { email: e }, data: { emailVerifiedAt: new Date() } });
    const res = await request(app).post("/api/v1/auth/login").send({ email: e, password: GOOD_PW });
    expect(res.status).toBe(200);
    const raw = (res.headers["set-cookie"] as unknown as string[])[0]!.split(";")[0]!.split("=")[1]!;
    const user = await prisma.user.findUniqueOrThrow({ where: { email: e } });
    const rows = await prisma.refreshToken.findMany({ where: { userId: user.id } });
    expect(rows).toHaveLength(1);
    expect(rows[0]!.tokenHash).toBe(sha256Hex(raw));
  });

  it("lockout: locks at the threshold, does not extend while locked, and looks like a normal failure", async () => {
    const e = email("lock");
    await request(app).post("/api/v1/auth/register").send({ email: e, password: GOOD_PW });
    for (let i = 0; i < 3; i++) await request(app).post("/api/v1/auth/login").send({ email: e, password: "wrong-password-1" });
    const locked = await prisma.user.findUniqueOrThrow({ where: { email: e } });
    expect(locked.lockedUntil).not.toBeNull();

    const res = await request(app).post("/api/v1/auth/login").send({ email: e, password: GOOD_PW });
    expect(res.status).toBe(401);
    expect(res.body).toEqual({ error: "Invalid email or password" });
    const still = await prisma.user.findUniqueOrThrow({ where: { email: e } });
    expect(still.lockedUntil).toEqual(locked.lockedUntil);
    expect(await prisma.auditLog.count({ where: { userId: locked.id, event: "ACCOUNT_LOCKED" } })).toBe(1);
  });

  it("audit rows never contain the email or password", async () => {
    const rows = await prisma.auditLog.findMany({ where: { createdAt: { gte: new Date(Number(run)) } } });
    const json = JSON.stringify(rows);
    expect(json).not.toContain(DOMAIN);
    expect(json).not.toContain(GOOD_PW);
  });
});
