/**
 * Session flows on a real Postgres (Neon TEST branch). Skipped unless TEST_DATABASE_URL is set.
 * Proves what the fakes cannot: the row-level race in a real transaction.
 * Only touches users under @sessions-int-test.invalid and cleans them up.
 */
import request from "supertest";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createAccessTokenService } from "../src/lib/jwt.js";
import { createLogger } from "../src/lib/logger.js";
import { createDummyHash } from "../src/lib/password.js";
import { createPrismaClient, type PrismaClient } from "../src/lib/prisma.js";
import { readRefreshCookie, sha256Hex } from "../src/lib/tokens.js";
import { createAuthenticate } from "../src/middleware/authenticate.js";
import { createAuditService } from "../src/modules/audit/audit.service.js";
import { createAuthService, type AuthService } from "../src/modules/auth/auth.service.js";
import { createUsersService } from "../src/modules/users/users.service.js";
import { ALLOWED_ORIGIN, buildTestApp, buildTestEnv } from "./helpers.js";

const TEST_DB = process.env.TEST_DATABASE_URL;
// Unique to this file: integration files run in parallel, and cleanup deletes every user under this domain.
const DOMAIN = "@sessions-int-test.invalid";
const GOOD_PW = "tidal-marble-fig-orchard-47";
const run = `s${Date.now()}`;
const email = (name: string) => `${name}-${run}${DOMAIN}`;
const CTX = { ip: "203.0.113.9", userAgent: "vitest-int" };

describe.skipIf(!TEST_DB)("sessions against a real database", () => {
  let prisma: PrismaClient;
  let app: ReturnType<typeof buildTestApp>;
  let auth: AuthService;

  async function cleanup() {
    const users = await prisma.user.findMany({ where: { email: { endsWith: DOMAIN } }, select: { id: true } });
    const ids = users.map((u) => u.id);
    await prisma.auditLog.deleteMany({ where: { userId: { in: ids } } });
    await prisma.user.deleteMany({ where: { id: { in: ids } } });
  }

  async function login(name: string): Promise<{ userId: string; cookie: string; access: string }> {
    const e = email(name);
    await request(app).post("/api/v1/auth/register").send({ email: e, password: GOOD_PW });
    // Since step 5 only verified accounts can log in (the verify flow itself is in account.int.test.ts).
    await prisma.user.update({ where: { email: e }, data: { emailVerifiedAt: new Date() } });
    const res = await request(app).post("/api/v1/auth/login").send({ email: e, password: GOOD_PW });
    const cookie = readRefreshCookie((res.headers["set-cookie"] as unknown as string[])[0]!.split(";")[0])!;
    const user = await prisma.user.findUniqueOrThrow({ where: { email: e }, select: { id: true } });
    return { userId: user.id, cookie, access: res.body.accessToken };
  }

  beforeAll(async () => {
    if (process.env.DATABASE_URL && process.env.DATABASE_URL === TEST_DB) throw new Error("TEST_DATABASE_URL must differ from DATABASE_URL");
    const overrides = { DATABASE_URL: TEST_DB!, AUTH_RATE_LIMIT_IP_MAX: "500" };
    const env = buildTestEnv(overrides);
    prisma = createPrismaClient(TEST_DB!);
    await cleanup();
    const tokens = createAccessTokenService({ secret: env.JWT_SECRET, issuer: env.JWT_ISSUER, audience: env.JWT_AUDIENCE });
    auth = createAuthService({
      db: prisma,
      audit: createAuditService(prisma, createLogger("silent")),
      tokens,
      dummyHash: await createDummyHash(),
      lockoutThreshold: env.LOCKOUT_THRESHOLD,
      lockoutMinutes: env.LOCKOUT_MINUTES,
      refreshTtlDays: env.REFRESH_TOKEN_TTL_DAYS,
    });
    app = buildTestApp(overrides, {
      authService: auth,
      authenticate: createAuthenticate(tokens, prisma),
      usersService: createUsersService(prisma),
    });
  }, 30_000);

  afterAll(async () => {
    if (!prisma) return;
    await cleanup();
    await prisma.$disconnect();
  });

  it("rotation links parent to child in one family and stores only hashes", async () => {
    const s = await login("rotate");
    const res = await request(app).post("/api/v1/auth/refresh").set("Origin", ALLOWED_ORIGIN).set("Cookie", `refresh_token=${s.cookie}`);
    expect(res.status).toBe(200);
    const next = readRefreshCookie((res.headers["set-cookie"] as unknown as string[])[0]!.split(";")[0])!;
    const parent = await prisma.refreshToken.findUniqueOrThrow({ where: { tokenHash: sha256Hex(s.cookie) } });
    const child = await prisma.refreshToken.findUniqueOrThrow({ where: { tokenHash: sha256Hex(next) } });
    expect(parent.replacedById).toBe(child.id);
    expect(parent.revokedAt).not.toBeNull();
    expect(child.familyId).toBe(parent.familyId);
    expect(await prisma.auditLog.count({ where: { userId: s.userId, event: "TOKEN_REFRESH" } })).toBe(1);
  });

  it("real concurrent refreshes: exactly one wins, and the family ends up revoked", async () => {
    const s = await login("race");
    const results = await Promise.all(Array.from({ length: 5 }, () => auth.refresh(s.cookie, CTX)));
    expect(results.filter((r) => r.ok)).toHaveLength(1);
    const family = await prisma.refreshToken.findMany({ where: { userId: s.userId } });
    expect(family.filter((r) => r.revokedAt === null)).toHaveLength(0);
    expect(family.length).toBe(2); // the original plus exactly one child: losers rolled back
    expect(await prisma.auditLog.count({ where: { userId: s.userId, event: "REFRESH_TOKEN_REUSE" } })).toBeGreaterThanOrEqual(1);
  }, 30_000);

  it("replaying a rotated token revokes the family and writes a REUSE audit without secrets", async () => {
    const s = await login("reuse");
    const ok = await auth.refresh(s.cookie, CTX);
    expect(ok.ok).toBe(true);
    expect((await auth.refresh(s.cookie, CTX)).ok).toBe(false);
    expect(await prisma.refreshToken.count({ where: { userId: s.userId, revokedAt: null } })).toBe(0);
    const audits = await prisma.auditLog.findMany({ where: { userId: s.userId, event: "REFRESH_TOKEN_REUSE" } });
    expect(audits).toHaveLength(1);
    expect(JSON.stringify(audits)).not.toContain(s.cookie);
    expect(JSON.stringify(audits)).not.toContain(sha256Hex(s.cookie));
  });

  it("logout revokes the family, /me works before and fails after a password change", async () => {
    const s = await login("logout");
    const me = await request(app).get("/api/v1/users/me").set("Authorization", `Bearer ${s.access}`);
    expect(me.status).toBe(200);
    expect(me.text).not.toMatch(/passwordHash|argon2|tokenHash/);

    const out = await request(app).post("/api/v1/auth/logout").set("Origin", ALLOWED_ORIGIN).set("Cookie", `refresh_token=${s.cookie}`);
    expect(out.status).toBe(204);
    expect(await prisma.refreshToken.count({ where: { userId: s.userId, revokedAt: null } })).toBe(0);

    await prisma.user.update({ where: { id: s.userId }, data: { passwordChangedAt: new Date(Date.now() + 5_000) } });
    expect((await request(app).get("/api/v1/users/me").set("Authorization", `Bearer ${s.access}`)).status).toBe(401);
  });
});
