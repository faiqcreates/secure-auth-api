/**
 * Real-database RBAC checks on a Neon TEST branch. Skipped unless TEST_DATABASE_URL is set.
 * Needs the ROLE_DENIED migration applied to that branch. Only touches users under
 * @admin-int-test.invalid and cleans them up.
 */
import request from "supertest";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createAccessTokenService } from "../src/lib/jwt.js";
import { createLogger } from "../src/lib/logger.js";
import { createDummyHash } from "../src/lib/password.js";
import { createPrismaClient, type PrismaClient } from "../src/lib/prisma.js";
import { createAuthenticate } from "../src/middleware/authenticate.js";
import { createAdminService } from "../src/modules/admin/admin.service.js";
import { createAuditService } from "../src/modules/audit/audit.service.js";
import { createAuthService } from "../src/modules/auth/auth.service.js";
import { buildTestApp, buildTestEnv } from "./helpers.js";

const TEST_DB = process.env.TEST_DATABASE_URL;
// Its own domain, so the other integration files' cleanup (which matches "@int-test.invalid") never deletes these rows.
const DOMAIN = "@admin-int-test.invalid";
const GOOD_PW = "tidal-marble-fig-orchard-47";
const run = `${Date.now()}`;
const email = (name: string) => `${name}-${run}${DOMAIN}`;

describe.skipIf(!TEST_DB)("admin RBAC against a real database", () => {
  let prisma: PrismaClient;
  let app: ReturnType<typeof buildTestApp>;

  async function cleanup() {
    const users = await prisma.user.findMany({ where: { email: { endsWith: DOMAIN } }, select: { id: true } });
    const ids = users.map((u) => u.id);
    await prisma.auditLog.deleteMany({ where: { userId: { in: ids } } });
    await prisma.user.deleteMany({ where: { id: { in: ids } } });
  }

  async function loginAs(name: string, role: "USER" | "ADMIN") {
    const e = email(name);
    await request(app).post("/api/v1/auth/register").send({ email: e, password: GOOD_PW });
    // Roles and verification are set in the database only, never through the API.
    const user = await prisma.user.update({ where: { email: e }, data: { role, emailVerifiedAt: new Date() } });
    const res = await request(app).post("/api/v1/auth/login").send({ email: e, password: GOOD_PW });
    return { id: user.id, token: res.body.accessToken as string };
  }

  beforeAll(async () => {
    if (process.env.DATABASE_URL && process.env.DATABASE_URL === TEST_DB) throw new Error("TEST_DATABASE_URL must differ from DATABASE_URL");
    const overrides = { DATABASE_URL: TEST_DB!, AUTH_RATE_LIMIT_IP_MAX: "100", AUTH_RATE_LIMIT_EMAIL_MAX: "100" };
    const env = buildTestEnv(overrides);
    prisma = createPrismaClient(TEST_DB!);
    await cleanup();
    const audit = createAuditService(prisma, createLogger("silent"));
    const tokens = createAccessTokenService({ secret: env.JWT_SECRET, issuer: env.JWT_ISSUER, audience: env.JWT_AUDIENCE });
    const authService = createAuthService({
      db: prisma,
      audit,
      tokens,
      dummyHash: await createDummyHash(),
      lockoutThreshold: env.LOCKOUT_THRESHOLD,
      lockoutMinutes: env.LOCKOUT_MINUTES,
      refreshTtlDays: env.REFRESH_TOKEN_TTL_DAYS,
    });
    app = buildTestApp(overrides, {
      authService,
      authenticate: createAuthenticate(tokens, prisma),
      adminService: createAdminService(prisma),
      audit,
    });
  }, 30_000);

  afterAll(async () => {
    if (!prisma) return;
    await cleanup();
    await prisma.$disconnect();
  });

  it("a USER gets 403 and a ROLE_DENIED row is stored without secrets", async () => {
    const user = await loginAs("user", "USER");
    const res = await request(app).get("/api/v1/admin/users").set("Authorization", `Bearer ${user.token}`);
    expect(res.status).toBe(403);
    const rows = await prisma.auditLog.findMany({ where: { userId: user.id, event: "ROLE_DENIED" } });
    expect(rows).toHaveLength(1);
    expect(rows[0]!.metadata).toEqual({ requiredRole: "ADMIN", area: "/api/v1/admin", method: "GET" });
    const json = JSON.stringify(rows);
    expect(json).not.toContain(user.token);
    expect(json).not.toContain(DOMAIN);
  });

  it("an ADMIN pages through real rows with only safe fields", async () => {
    const admin = await loginAs("admin", "ADMIN");
    const mine = [admin.id];
    for (let i = 0; i < 3; i++) mine.push((await loginAs(`page${i}`, "USER")).id);
    // Other test files may add rows to the same branch at the same time, so check only
    // that every user created here shows up exactly once (page size 100, under the per-user limit).
    const seen = new Set<string>();
    let cursor: string | null = null;
    let pages = 0;
    do {
      const url: string = `/api/v1/admin/users?limit=100${cursor ? `&cursor=${cursor}` : ""}`;
      const res = await request(app).get(url).set("Authorization", `Bearer ${admin.token}`);
      expect(res.status).toBe(200);
      expect(res.text).not.toMatch(/passwordHash|argon2|tokenHash|failedLoginCount|lockedUntil/);
      for (const u of res.body.users as { id: string }[]) {
        expect(seen.has(u.id)).toBe(false);
        seen.add(u.id);
      }
      cursor = res.body.nextCursor;
      pages++;
    } while (cursor && pages < 50);
    for (const id of mine) expect(seen.has(id)).toBe(true);
  });

  it("demoting an ADMIN in the DB takes effect on the next request", async () => {
    const admin = await loginAs("demoted", "ADMIN");
    const auth = `Bearer ${admin.token}`;
    expect((await request(app).get("/api/v1/admin/users").set("Authorization", auth)).status).toBe(200);
    await prisma.user.update({ where: { id: admin.id }, data: { role: "USER" } });
    expect((await request(app).get("/api/v1/admin/users").set("Authorization", auth)).status).toBe(403);
  });
});
