import { randomUUID } from "node:crypto";
import type { AccessTokenService } from "../../lib/jwt.js";
import { ACCESS_TOKEN_TTL_SECONDS } from "../../lib/jwt.js";
import { hashPassword as realHash, verifyPassword as realVerify } from "../../lib/password.js";
import { generateOpaqueToken, sha256Hex } from "../../lib/tokens.js";
import { AuditEvent, type AuditService } from "../audit/audit.service.js";

/** The slice of Prisma this service uses: small enough to fake in unit tests. */
export interface AuthDb {
  user: {
    findUnique(args: {
      where: { email: string };
      select: { id: true; passwordHash: true; lockedUntil: true; failedLoginCount: true };
    }): Promise<{ id: string; passwordHash: string; lockedUntil: Date | null; failedLoginCount: number } | null>;
    create(args: { data: { email: string; passwordHash: string }; select: { id: true } }): Promise<{ id: string }>;
    update(args: {
      where: { id: string };
      data: { failedLoginCount: { increment: number } } | { failedLoginCount: number; lockedUntil: null };
      select: { failedLoginCount: true };
    }): Promise<{ failedLoginCount: number }>;
    updateMany(args: {
      where: { id: string; OR: [{ lockedUntil: null }, { lockedUntil: { lte: Date } }] };
      data: { lockedUntil: Date; failedLoginCount: number };
    }): Promise<{ count: number }>;
  };
  refreshToken: {
    create(args: {
      data: { tokenHash: string; familyId: string; userId: string; expiresAt: Date };
      select: { id: true };
    }): Promise<{ id: string }>;
  };
}

export interface RequestContext {
  ip?: string | null;
  userAgent?: string | null;
}

export interface AuthServiceDeps {
  db: AuthDb;
  audit: AuditService;
  tokens: AccessTokenService;
  /** Built once at startup with createDummyHash(). */
  dummyHash: string;
  lockoutThreshold: number;
  lockoutMinutes: number;
  refreshTtlDays: number;
  /** Injectable for tests. */
  hashPassword?: (plain: string) => Promise<string>;
  verifyPassword?: (hash: string, plain: string) => Promise<boolean>;
  now?: () => Date;
}

export type LoginResult =
  | { ok: true; accessToken: string; expiresIn: number; refreshToken: string }
  | { ok: false };

export interface AuthService {
  /** Always resolves the same way for new and already-registered emails. */
  register(email: string, password: string, ctx: RequestContext): Promise<void>;
  login(email: string, password: string, ctx: RequestContext): Promise<LoginResult>;
}

function isUniqueViolation(err: unknown): boolean {
  return typeof err === "object" && err !== null && "code" in err && (err as { code: unknown }).code === "P2002";
}

export function createAuthService(deps: AuthServiceDeps): AuthService {
  const hash = deps.hashPassword ?? realHash;
  const verify = deps.verifyPassword ?? realVerify;
  const now = deps.now ?? (() => new Date());
  const { db, audit } = deps;
  const FAIL: LoginResult = { ok: false };

  return {
    async register(email, password, ctx) {
      // Hash first, always: a duplicate email costs the same work as a new one.
      const passwordHash = await hash(password);
      try {
        const user = await db.user.create({ data: { email, passwordHash }, select: { id: true } });
        await audit.record({ event: AuditEvent.REGISTER, userId: user.id, ...ctx, metadata: { result: "created" } });
      } catch (err) {
        if (!isUniqueViolation(err)) throw err;
        // Same response as success; the audit trail records what really happened.
        await audit.record({ event: AuditEvent.REGISTER, userId: null, ...ctx, metadata: { result: "duplicate" } });
      }
    },

    async login(email, password, ctx) {
      const user = await db.user.findUnique({
        where: { email },
        select: { id: true, passwordHash: true, lockedUntil: true, failedLoginCount: true },
      });

      if (!user) {
        // Same argon2 work as a real account, so timing does not reveal whether the email exists.
        await verify(deps.dummyHash, password);
        await audit.record({ event: AuditEvent.LOGIN_FAILURE, userId: null, ...ctx, metadata: { reason: "unknown_user" } });
        return FAIL;
      }

      const at = now();
      const locked = user.lockedUntil !== null && user.lockedUntil > at;
      // Verify even when locked: a locked account must cost and look the same as a wrong password.
      const passwordOk = await verify(user.passwordHash, password);

      if (locked) {
        // Do not count, do not extend lockedUntil: the lock ends when it was first set to end.
        await audit.record({ event: AuditEvent.LOGIN_FAILURE, userId: user.id, ...ctx, metadata: { reason: "locked" } });
        return FAIL;
      }

      if (!passwordOk) {
        const { failedLoginCount } = await db.user.update({
          where: { id: user.id },
          data: { failedLoginCount: { increment: 1 } }, // atomic in SQL: parallel guesses cannot skip the count
          select: { failedLoginCount: true },
        });
        await audit.record({ event: AuditEvent.LOGIN_FAILURE, userId: user.id, ...ctx, metadata: { reason: "bad_password" } });
        if (failedLoginCount >= deps.lockoutThreshold) {
          const lockedUntil = new Date(at.getTime() + deps.lockoutMinutes * 60_000);
          // Only lock if not already locked, so concurrent failures cannot push the end time out.
          const { count } = await db.user.updateMany({
            where: { id: user.id, OR: [{ lockedUntil: null }, { lockedUntil: { lte: at } }] },
            data: { lockedUntil, failedLoginCount: 0 },
          });
          if (count === 1) {
            await audit.record({ event: AuditEvent.ACCOUNT_LOCKED, userId: user.id, ...ctx, metadata: { minutes: deps.lockoutMinutes } });
          }
        }
        return FAIL;
      }

      if (user.failedLoginCount !== 0 || user.lockedUntil !== null) {
        await db.user.update({
          where: { id: user.id },
          data: { failedLoginCount: 0, lockedUntil: null },
          select: { failedLoginCount: true },
        });
      }

      const refreshToken = generateOpaqueToken();
      await db.refreshToken.create({
        data: {
          tokenHash: sha256Hex(refreshToken), // the raw token is never stored
          familyId: randomUUID(),
          userId: user.id,
          expiresAt: new Date(at.getTime() + deps.refreshTtlDays * 24 * 60 * 60 * 1000),
        },
        select: { id: true },
      });
      const accessToken = await deps.tokens.sign(user.id);
      await audit.record({ event: AuditEvent.LOGIN_SUCCESS, userId: user.id, ...ctx, metadata: { method: "password" } });
      return { ok: true, accessToken, expiresIn: ACCESS_TOKEN_TTL_SECONDS, refreshToken };
    },
  };
}
