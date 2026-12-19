import { randomUUID } from "node:crypto";
import { SignJWT } from "jose";
import type { Logger } from "pino";
import request from "supertest";
import { vi } from "vitest";
import { createApp } from "../src/app.js";
import { createAccessTokenService } from "../src/lib/jwt.js";
import { createLogger } from "../src/lib/logger.js";
import { createAuthenticate } from "../src/middleware/authenticate.js";
import { createAccountService } from "../src/modules/account/account.service.js";
import { createAdminService, type AdminDb } from "../src/modules/admin/admin.service.js";
import { createAuthService } from "../src/modules/auth/auth.service.js";
import { createUsersService, type PublicUser } from "../src/modules/users/users.service.js";
import { createFakeAudit, createFakeBackground, createFakeDb, createFakeMailer, type FakeUser } from "./fakes.js";
import { buildTestEnv, TEST_JWT_SECRET } from "./helpers.js";

export const GOOD_PW = "tidal-marble-fig-orchard-47";

/**
 * In-memory findMany with Prisma's semantics for what admin.service uses: select (only the
 * chosen keys come back), orderBy createdAt then id, take, and cursor + skip.
 */
export function createFakeAdminDb(users: Map<string, FakeUser>) {
  const findMany = vi.fn(async (args: Parameters<AdminDb["user"]["findMany"]>[0]) => {
    const sorted = [...users.values()].sort(
      (a, b) => a.createdAt.getTime() - b.createdAt.getTime() || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0),
    );
    let start = 0;
    if (args.cursor) {
      const at = sorted.findIndex((u) => u.id === args.cursor!.id);
      if (at === -1) return [];
      start = at + (args.skip ?? 0);
    }
    const keys = Object.keys(args.select).filter((k) => args.select[k as keyof typeof args.select]);
    return sorted
      .slice(start, start + args.take)
      .map((u) => Object.fromEntries(keys.map((k) => [k, u[k as keyof FakeUser]])) as unknown as PublicUser);
  });
  return { user: { findMany } } satisfies AdminDb;
}

/** The whole API over fakes: every router mounted, as in server.ts. */
export function buildFullApp(envOverrides: Record<string, string> = {}, logger: Logger = createLogger("silent")) {
  const env = buildTestEnv(envOverrides);
  const fake = createFakeDb();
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
  });
  const adminDb = createFakeAdminDb(fake.users);
  const adminService = createAdminService(adminDb);
  const listUsers = vi.spyOn(adminService, "listUsers");
  const app = createApp(env, logger, {
    authService,
    accountService,
    authenticate: createAuthenticate(tokens, fake.usersById),
    usersService: createUsersService(fake.usersById),
    adminService,
    audit,
  });

  /** Registers (auto-verified) and logs in; returns the user's id and access token. */
  async function login(email: string, role: "USER" | "ADMIN" = "USER") {
    await request(app).post("/api/v1/auth/register").send({ email, password: GOOD_PW });
    // Roles are only ever set in the database (as the seed does), never through the API.
    fake.users.get(email)!.role = role;
    const res = await request(app).post("/api/v1/auth/login").send({ email, password: GOOD_PW });
    return { id: fake.users.get(email)!.id, accessToken: res.body.accessToken as string };
  }

  /** A correctly signed token carrying extra, attacker-chosen claims (e.g. role: "ADMIN"). */
  function signWithClaims(sub: string, extra: Record<string, unknown>) {
    const ms = Date.now();
    const iat = Math.floor(ms / 1000);
    return new SignJWT({ iat_ms: ms, ...extra })
      .setProtectedHeader({ alg: "HS256", typ: "JWT" })
      .setSubject(sub)
      .setIssuer(env.JWT_ISSUER)
      .setAudience(env.JWT_AUDIENCE)
      .setIssuedAt(iat)
      .setExpirationTime(iat + 600)
      .setJti(randomUUID())
      .sign(new TextEncoder().encode(TEST_JWT_SECRET));
  }

  return { ...fake, app, env, entries, adminDb, listUsers, login, signWithClaims, mail, bg };
}
