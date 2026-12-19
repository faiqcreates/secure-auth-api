import { randomUUID } from "node:crypto";
import type { Logger } from "pino";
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
      select: { id: true; passwordHash: true; lockedUntil: true; failedLoginCount: true; emailVerifiedAt: true };
    }): Promise<{
      id: string;
      passwordHash: string;
      lockedUntil: Date | null;
      failedLoginCount: number;
      emailVerifiedAt: Date | null;
    } | null>;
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
  refreshToken: RefreshTokenDb;
  /** Interactive transaction: every refresh-token step of a rotation runs inside one. */
  $transaction<R>(
    fn: (tx: { refreshToken: RefreshTokenDb }) => Promise<R>,
    options: { maxWait: number; timeout: number },
  ): Promise<R>;
}

/** How long a refresh may wait for a database connection before its transaction starts (Prisma default: 2 s). */
export const ROTATION_TX_MAX_WAIT_MS = 10_000;
/** How long the rotation may run once started, including waiting on a concurrent claim's row lock (Prisma default: 5 s). */
export const ROTATION_TX_TIMEOUT_MS = 10_000;

export interface RefreshTokenRow {
  id: string;
  familyId: string;
  userId: string;
  expiresAt: Date;
  revokedAt: Date | null;
  replacedById: string | null;
}

const ROW_SELECT = { id: true, familyId: true, userId: true, expiresAt: true, revokedAt: true, replacedById: true } as const;

export interface RefreshTokenDb {
  findUnique(args: { where: { tokenHash: string }; select: typeof ROW_SELECT }): Promise<RefreshTokenRow | null>;
  create(args: {
    data: { tokenHash: string; familyId: string; userId: string; expiresAt: Date };
    select: { id: true };
  }): Promise<{ id: string }>;
  update(args: { where: { id: string }; data: { replacedById: string }; select: { id: true } }): Promise<{ id: string }>;
  updateMany(args: {
    where: { id: string; revokedAt: null; replacedById: null } | { familyId: string; revokedAt: null };
    data: { revokedAt: Date };
  }): Promise<{ count: number }>;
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
  /**
   * Called for a newly created account only (accountService.sendVerification). It must return
   * at once (the mail goes out in the background), so new and duplicate emails take the same time.
   */
  onRegistered?: (user: { id: string; email: string }, ctx: RequestContext) => void;
  /** Reports a failed rotation transaction, which clients only see as a generic 401. */
  logger?: Pick<Logger, "warn">;
  /** Injectable for tests. */
  hashPassword?: (plain: string) => Promise<string>;
  verifyPassword?: (hash: string, plain: string) => Promise<boolean>;
  now?: () => Date;
}

export type LoginResult =
  | { ok: true; accessToken: string; expiresIn: number; refreshToken: string }
  | { ok: false };

/** Same shape as a login: a new access token and a new refresh token in the same family. */
export type RefreshResult = LoginResult;

export interface AuthService {
  /** Always resolves the same way for new and already-registered emails. */
  register(email: string, password: string, ctx: RequestContext): Promise<void>;
  login(email: string, password: string, ctx: RequestContext): Promise<LoginResult>;
  /** Unknown, expired, revoked and reused tokens all give { ok: false }. */
  refresh(rawToken: string, ctx: RequestContext): Promise<RefreshResult>;
  /** Revokes the token's whole family. Never fails for a missing or unknown token. */
  logout(rawToken: string | null, ctx: RequestContext): Promise<void>;
}

/** What happened inside the rotation transaction (internal; callers only see ok or not). */
type Rotation =
  | { kind: "rotated"; userId: string; refreshToken: string }
  | { kind: "reuse"; userId: string; revoked: number; reason: "already_used" | "lost_race" }
  | { kind: "invalid" };

function hasCode(err: unknown, code: string): boolean {
  return typeof err === "object" && err !== null && "code" in err && (err as { code: unknown }).code === code;
}

const isUniqueViolation = (err: unknown) => hasCode(err, "P2002");
/** Prisma's transaction API error: it could not start within maxWait, or it ran past timeout. */
const isTransactionFailure = (err: unknown) => hasCode(err, "P2028");

export function createAuthService(deps: AuthServiceDeps): AuthService {
  const hash = deps.hashPassword ?? realHash;
  const verify = deps.verifyPassword ?? realVerify;
  const now = deps.now ?? (() => new Date());
  const { db, audit } = deps;
  const FAIL: LoginResult = { ok: false };
  const refreshExpiry = (from: Date) => new Date(from.getTime() + deps.refreshTtlDays * 24 * 60 * 60 * 1000);

  async function rotate(rawToken: string): Promise<Rotation> {
    const at = now();
    return db.$transaction(async (tx) => {
      const row = await tx.refreshToken.findUnique({ where: { tokenHash: sha256Hex(rawToken) }, select: ROW_SELECT });
      if (!row) return { kind: "invalid" };

      const revokeFamily = async () =>
        (await tx.refreshToken.updateMany({ where: { familyId: row.familyId, revokedAt: null }, data: { revokedAt: at } })).count;

      // A token that was already rotated or revoked is being replayed: assume theft, kill the family.
      if (row.revokedAt !== null || row.replacedById !== null) {
        return { kind: "reuse", userId: row.userId, revoked: await revokeFamily(), reason: "already_used" };
      }
      if (row.expiresAt <= at) return { kind: "invalid" };

      // Atomic claim. In Postgres a second concurrent UPDATE on this row waits for the first
      // transaction, then re-checks the WHERE and matches 0 rows: only one request can win.
      const { count } = await tx.refreshToken.updateMany({
        where: { id: row.id, revokedAt: null, replacedById: null },
        data: { revokedAt: at },
      });
      if (count !== 1) {
        return { kind: "reuse", userId: row.userId, revoked: await revokeFamily(), reason: "lost_race" };
      }

      const refreshToken = generateOpaqueToken();
      const child = await tx.refreshToken.create({
        data: { tokenHash: sha256Hex(refreshToken), familyId: row.familyId, userId: row.userId, expiresAt: refreshExpiry(at) },
        select: { id: true },
      });
      await tx.refreshToken.update({ where: { id: row.id }, data: { replacedById: child.id }, select: { id: true } });
      return { kind: "rotated", userId: row.userId, refreshToken };
    }, { maxWait: ROTATION_TX_MAX_WAIT_MS, timeout: ROTATION_TX_TIMEOUT_MS });
  }

  return {
    async register(email, password, ctx) {
      // Hash first, always: a duplicate email costs the same work as a new one.
      const passwordHash = await hash(password);
      try {
        const user = await db.user.create({ data: { email, passwordHash }, select: { id: true } });
        await audit.record({ event: AuditEvent.REGISTER, userId: user.id, ...ctx, metadata: { result: "created" } });
        deps.onRegistered?.({ id: user.id, email }, ctx);
      } catch (err) {
        if (!isUniqueViolation(err)) throw err;
        // Same response as success; the audit trail records what really happened.
        await audit.record({ event: AuditEvent.REGISTER, userId: null, ...ctx, metadata: { result: "duplicate" } });
      }
    },

    async login(email, password, ctx) {
      const user = await db.user.findUnique({
        where: { email },
        select: { id: true, passwordHash: true, lockedUntil: true, failedLoginCount: true, emailVerifiedAt: true },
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

      if (user.emailVerifiedAt === null) {
        // Right password, unproven email: the same 401 after the same single argon2 verify.
        // Not counted as a failure (the password was right), so it cannot trigger a lockout.
        await audit.record({ event: AuditEvent.LOGIN_FAILURE, userId: user.id, ...ctx, metadata: { reason: "unverified" } });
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
          expiresAt: refreshExpiry(at),
        },
        select: { id: true },
      });
      const accessToken = await deps.tokens.sign(user.id);
      await audit.record({ event: AuditEvent.LOGIN_SUCCESS, userId: user.id, ...ctx, metadata: { method: "password" } });
      return { ok: true, accessToken, expiresIn: ACCESS_TOKEN_TTL_SECONDS, refreshToken };
    },

    async refresh(rawToken, ctx) {
      let result: Rotation;
      try {
        result = await rotate(rawToken);
      } catch (err) {
        if (!isTransactionFailure(err)) throw err;
        // Fail closed: no confirmed rotation means no tokens, and the same answer as any bad token.
        // Not retried, and only the code is logged: Prisma messages can repeat query arguments.
        deps.logger?.warn({ code: "P2028" }, "refresh rotation transaction failed");
        return FAIL;
      }
      // Audit after the transaction commits, so a revoked family stays revoked even if auditing fails.
      if (result.kind === "reuse") {
        await audit.record({
          event: AuditEvent.REFRESH_TOKEN_REUSE,
          userId: result.userId,
          ...ctx,
          metadata: { reason: result.reason, revokedCount: result.revoked },
        });
        return FAIL;
      }
      if (result.kind === "invalid") return FAIL;
      const accessToken = await deps.tokens.sign(result.userId);
      await audit.record({ event: AuditEvent.TOKEN_REFRESH, userId: result.userId, ...ctx, metadata: { result: "rotated" } });
      return { ok: true, accessToken, expiresIn: ACCESS_TOKEN_TTL_SECONDS, refreshToken: result.refreshToken };
    },

    async logout(rawToken, ctx) {
      if (!rawToken) return;
      const row = await db.refreshToken.findUnique({ where: { tokenHash: sha256Hex(rawToken) }, select: ROW_SELECT });
      if (!row) return;
      // The whole family, so no rotated descendant of this session survives the logout.
      const { count } = await db.refreshToken.updateMany({
        where: { familyId: row.familyId, revokedAt: null },
        data: { revokedAt: now() },
      });
      await audit.record({ event: AuditEvent.LOGOUT, userId: row.userId, ...ctx, metadata: { revokedCount: count } });
    },
  };
}
