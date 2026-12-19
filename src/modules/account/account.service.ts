import type { Logger } from "pino";
import { TokenPurpose } from "../../generated/prisma/enums.js";
import type { AccessTokenService } from "../../lib/jwt.js";
import { ACCESS_TOKEN_TTL_SECONDS } from "../../lib/jwt.js";
import type { Background, Mailer } from "../../lib/mailer.js";
import { hashPassword as realHash, verifyPassword as realVerify } from "../../lib/password.js";
import { generateOpaqueToken, sha256Hex } from "../../lib/tokens.js";
import { AuditEvent, type AuditService } from "../audit/audit.service.js";
import type { RequestContext } from "../auth/auth.service.js";

export { TokenPurpose };

export const VERIFY_TOKEN_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours
export const RESET_TOKEN_TTL_MS = 30 * 60 * 1000; // 30 minutes
/** MAIL_DAILY_LIMIT applies to any rolling window of this length. */
export const MAIL_CAP_WINDOW_MS = 24 * 60 * 60 * 1000;
const TTL: Record<TokenPurpose, number> = {
  EMAIL_VERIFICATION: VERIFY_TOKEN_TTL_MS,
  PASSWORD_RESET: RESET_TOKEN_TTL_MS,
};

// ---- The slice of Prisma this service uses (small enough to fake in unit tests) ----

const TOKEN_SELECT = { id: true, userId: true, purpose: true, expiresAt: true, usedAt: true } as const;
export interface TokenRow {
  id: string;
  userId: string;
  purpose: TokenPurpose;
  expiresAt: Date;
  usedAt: Date | null;
}

const SESSION_SELECT = { familyId: true, userId: true, expiresAt: true, revokedAt: true, replacedById: true } as const;
export interface SessionRow {
  familyId: string;
  userId: string;
  expiresAt: Date;
  revokedAt: Date | null;
  replacedById: string | null;
}

export interface VerificationTokenDb {
  count(args: { where: { createdAt: { gt: Date } } }): Promise<number>;
  findUnique(args: { where: { tokenHash: string }; select: typeof TOKEN_SELECT }): Promise<TokenRow | null>;
  create(args: {
    data: { tokenHash: string; purpose: TokenPurpose; userId: string; expiresAt: Date };
    select: { id: true };
  }): Promise<{ id: string }>;
  updateMany(args: {
    where: { id: string; usedAt: null; expiresAt: { gt: Date } } | { userId: string; purpose: TokenPurpose; usedAt: null };
    data: { usedAt: Date };
  }): Promise<{ count: number }>;
}

export interface AccountUserDb {
  /** By email (unique index). findFirst only because Prisma's generics reject two findUnique overloads. */
  findFirst(args: {
    where: { email: string };
    select: { id: true; emailVerifiedAt: true };
  }): Promise<{ id: string; emailVerifiedAt: Date | null } | null>;
  findUnique(args: { where: { id: string }; select: { passwordHash: true } }): Promise<{ passwordHash: string } | null>;
  update(args: {
    where: { id: string };
    data: { passwordHash: string; passwordChangedAt: Date; failedLoginCount: number; lockedUntil: null };
    select: { id: true };
  }): Promise<{ id: string }>;
  updateMany(args: { where: { id: string; emailVerifiedAt: null }; data: { emailVerifiedAt: Date } }): Promise<{ count: number }>;
}

export interface AccountRefreshDb {
  findUnique(args: { where: { tokenHash: string }; select: typeof SESSION_SELECT }): Promise<SessionRow | null>;
  updateMany(args: {
    where: { userId: string; revokedAt: null } | { userId: string; revokedAt: null; familyId: { not: string } };
    data: { revokedAt: Date };
  }): Promise<{ count: number }>;
}

export interface AccountTx {
  user: AccountUserDb;
  verificationToken: VerificationTokenDb;
  refreshToken: AccountRefreshDb;
}

export interface AccountDb extends AccountTx {
  $transaction<R>(fn: (tx: AccountTx) => Promise<R>): Promise<R>;
}

// ---- Service ----

export interface AccountServiceDeps {
  db: AccountDb;
  audit: AuditService;
  tokens: AccessTokenService;
  mailer: Mailer;
  /** Runs mail work after the response is decided; see createBackground. */
  background: Background;
  /** Front-end origin for links in emails. */
  appBaseUrl: string;
  /** Most emails in any rolling 24 hours, across all users. */
  mailDailyLimit: number;
  logger: Pick<Logger, "warn">;
  hashPassword?: (plain: string) => Promise<string>;
  verifyPassword?: (hash: string, plain: string) => Promise<boolean>;
  now?: () => Date;
}

export type ChangePasswordResult =
  | { ok: true; accessToken: string; expiresIn: number; keptCurrentSession: boolean }
  | { ok: false };

export interface AccountService {
  /** Called by register for a NEW account only. Returns at once; the work runs in the background. */
  sendVerification(user: { id: string; email: string }, ctx: RequestContext): void;
  /** Returns at once for every email; an existing unverified account gets a new link in the background. */
  resendVerification(email: string, ctx: RequestContext): void;
  /** Returns at once for every email; an existing account gets a reset link in the background. */
  requestPasswordReset(email: string, ctx: RequestContext): void;
  /** false for unknown, used, expired, voided or wrong-purpose tokens (one generic answer). */
  verifyEmail(rawToken: string, ctx: RequestContext): Promise<boolean>;
  resetPassword(rawToken: string, newPassword: string, ctx: RequestContext): Promise<boolean>;
  /** rawRefreshToken: the caller's refresh cookie, if any. Its family is kept; every other one is revoked. */
  changePassword(
    userId: string,
    currentPassword: string,
    newPassword: string,
    rawRefreshToken: string | null,
    ctx: RequestContext,
  ): Promise<ChangePasswordResult>;
}

export function createAccountService(deps: AccountServiceDeps): AccountService {
  const hash = deps.hashPassword ?? realHash;
  const verify = deps.verifyPassword ?? realVerify;
  const now = deps.now ?? (() => new Date());
  const { db, audit, mailer, background } = deps;

  const usable = (row: TokenRow | null, purpose: TokenPurpose, at: Date): row is TokenRow =>
    row !== null && row.purpose === purpose && row.usedAt === null && row.expiresAt > at;

  /**
   * Single use: an atomic conditional UPDATE. Two concurrent requests with the same token
   * cannot both match "usedAt IS NULL", so at most one wins.
   */
  async function claim(tx: AccountTx, rawToken: string, purpose: TokenPurpose, at: Date): Promise<TokenRow | null> {
    const row = await tx.verificationToken.findUnique({ where: { tokenHash: sha256Hex(rawToken) }, select: TOKEN_SELECT });
    if (!usable(row, purpose, at)) return null;
    const { count } = await tx.verificationToken.updateMany({
      where: { id: row.id, usedAt: null, expiresAt: { gt: at } },
      data: { usedAt: at },
    });
    return count === 1 ? row : null;
  }

  /** Voids every unused token of this purpose for the user, then stores the hash of a new one. */
  async function issue(userId: string, purpose: TokenPurpose): Promise<string> {
    const at = now();
    await db.verificationToken.updateMany({ where: { userId, purpose, usedAt: null }, data: { usedAt: at } });
    const raw = generateOpaqueToken();
    await db.verificationToken.create({
      data: { tokenHash: sha256Hex(raw), purpose, userId, expiresAt: new Date(at.getTime() + TTL[purpose]) },
      select: { id: true },
    });
    return raw;
  }

  /**
   * The global daily mail cap. Every email carries exactly one new token row, so counting recent rows
   * counts emails, and the count survives restarts. Returns null, with the user's older link left
   * valid, when the cap is reached. Runs one at a time, so a burst in this process cannot overshoot.
   */
  let queue: Promise<unknown> = Promise.resolve();
  function issueWithinCap(userId: string, purpose: TokenPurpose): Promise<string | null> {
    const run = queue.then(async () => {
      const since = new Date(now().getTime() - MAIL_CAP_WINDOW_MS);
      if ((await db.verificationToken.count({ where: { createdAt: { gt: since } } })) >= deps.mailDailyLimit) {
        deps.logger.warn({ limit: deps.mailDailyLimit, purpose }, "daily mail limit reached, email skipped");
        return null;
      }
      return issue(userId, purpose);
    });
    queue = run.catch(() => undefined);
    return run;
  }

  // The token goes in the URL fragment: browsers never send it to a server or in a Referer header.
  const link = (path: string, raw: string) => `${deps.appBaseUrl}/${path}#token=${raw}`;
  // The bare token too: without a front end (or if a mail client breaks the link) it works against the API.
  const linkAndToken = (path: string, raw: string) => `${link(path, raw)}\n\nOr use this token:\n${raw}\n`;

  async function mailVerification(user: { id: string; email: string }, ctx: RequestContext, result: string) {
    const raw = await issueWithinCap(user.id, TokenPurpose.EMAIL_VERIFICATION);
    if (!raw) return;
    await mailer.send({
      to: user.email,
      subject: "Verify your email",
      text: `Open this link to verify your email (valid for 24 hours):\n${linkAndToken("verify-email", raw)}`,
    });
    await audit.record({ event: AuditEvent.EMAIL_VERIFICATION_SENT, userId: user.id, ...ctx, metadata: { result } });
  }

  return {
    sendVerification(user, ctx) {
      background(() => mailVerification(user, ctx, "sent"));
    },

    resendVerification(email, ctx) {
      background(async () => {
        const user = await db.user.findFirst({ where: { email }, select: { id: true, emailVerifiedAt: true } });
        if (!user || user.emailVerifiedAt !== null) return; // nothing to send; the client cannot tell
        await mailVerification({ id: user.id, email }, ctx, "resent");
      });
    },

    requestPasswordReset(email, ctx) {
      background(async () => {
        const user = await db.user.findFirst({ where: { email }, select: { id: true, emailVerifiedAt: true } });
        if (!user) {
          await audit.record({ event: AuditEvent.PASSWORD_RESET_REQUESTED, userId: null, ...ctx, metadata: { result: "unknown_user" } });
          return;
        }
        const raw = await issueWithinCap(user.id, TokenPurpose.PASSWORD_RESET);
        if (!raw) {
          await audit.record({ event: AuditEvent.PASSWORD_RESET_REQUESTED, userId: user.id, ...ctx, metadata: { result: "daily_limit" } });
          return;
        }
        await mailer.send({
          to: email,
          subject: "Reset your password",
          text: `Open this link to choose a new password (valid for 30 minutes):\n${linkAndToken("reset-password", raw)}\nIf you did not ask for this, ignore this email.`,
        });
        await audit.record({ event: AuditEvent.PASSWORD_RESET_REQUESTED, userId: user.id, ...ctx, metadata: { result: "sent" } });
      });
    },

    async verifyEmail(rawToken, ctx) {
      const at = now();
      const userId = await db.$transaction(async (tx) => {
        const row = await claim(tx, rawToken, TokenPurpose.EMAIL_VERIFICATION, at);
        if (!row) return null;
        await tx.user.updateMany({ where: { id: row.userId, emailVerifiedAt: null }, data: { emailVerifiedAt: at } });
        return row.userId;
      });
      if (!userId) return false;
      await audit.record({ event: AuditEvent.EMAIL_VERIFIED, userId, ...ctx });
      return true;
    },

    async resetPassword(rawToken, newPassword, ctx) {
      const at = now();
      // Cheap pre-check, so a bad token never costs an argon2 hash. The claim below re-checks atomically.
      const pre = await db.verificationToken.findUnique({ where: { tokenHash: sha256Hex(rawToken) }, select: TOKEN_SELECT });
      if (!usable(pre, TokenPurpose.PASSWORD_RESET, at)) return false;

      const passwordHash = await hash(newPassword);
      // Taken AFTER the slow hash: any token issued up to this instant is refused (ms precision).
      const changedAt = now();
      const done = await db.$transaction(async (tx) => {
        const row = await claim(tx, rawToken, TokenPurpose.PASSWORD_RESET, at);
        if (!row) return null;
        const id = row.userId;
        // New password, every older access token refused, lockout cleared.
        await tx.user.update({
          where: { id },
          data: { passwordHash, passwordChangedAt: changedAt, failedLoginCount: 0, lockedUntil: null },
          select: { id: true },
        });
        // The emailed link proves the user owns the address.
        await tx.user.updateMany({ where: { id, emailVerifiedAt: null }, data: { emailVerifiedAt: at } });
        // Any other outstanding reset link dies too.
        const voided = await tx.verificationToken.updateMany({
          where: { userId: id, purpose: TokenPurpose.PASSWORD_RESET, usedAt: null },
          data: { usedAt: at },
        });
        // Every session, everywhere: whoever had the old password is logged out.
        const revoked = await tx.refreshToken.updateMany({ where: { userId: id, revokedAt: null }, data: { revokedAt: at } });
        return { userId: id, revokedCount: revoked.count, voidedCount: voided.count };
      });
      if (!done) return false;
      await audit.record({
        event: AuditEvent.PASSWORD_RESET_COMPLETED,
        userId: done.userId,
        ...ctx,
        metadata: { revokedCount: done.revokedCount, voidedCount: done.voidedCount },
      });
      return true;
    },

    async changePassword(userId, currentPassword, newPassword, rawRefreshToken, ctx) {
      const user = await db.user.findUnique({ where: { id: userId }, select: { passwordHash: true } });
      if (!user || !(await verify(user.passwordHash, currentPassword))) {
        await audit.record({ event: AuditEvent.ACCESS_DENIED, userId, ...ctx, metadata: { action: "change_password", reason: "bad_current_password" } });
        return { ok: false };
      }
      const passwordHash = await hash(newPassword);
      // Taken AFTER the slow hash: any token issued up to this instant is refused (ms precision).
      const at = now();
      const changedAt = at;

      // Only a live, unrotated, unexpired refresh token of THIS user identifies the current session.
      let keepFamily: string | null = null;
      if (rawRefreshToken) {
        const s = await db.refreshToken.findUnique({ where: { tokenHash: sha256Hex(rawRefreshToken) }, select: SESSION_SELECT });
        if (s && s.userId === userId && s.revokedAt === null && s.replacedById === null && s.expiresAt > at) keepFamily = s.familyId;
      }

      const revokedCount = await db.$transaction(async (tx) => {
        await tx.user.update({
          where: { id: userId },
          data: { passwordHash, passwordChangedAt: changedAt, failedLoginCount: 0, lockedUntil: null },
          select: { id: true },
        });
        await tx.verificationToken.updateMany({
          where: { userId, purpose: TokenPurpose.PASSWORD_RESET, usedAt: null },
          data: { usedAt: at },
        });
        const where = keepFamily ? { userId, revokedAt: null, familyId: { not: keepFamily } } : { userId, revokedAt: null };
        return (await tx.refreshToken.updateMany({ where, data: { revokedAt: at } })).count;
      });

      // Signed after the commit, so its issue time is >= passwordChangedAt: it passes, every older token fails.
      const accessToken = await deps.tokens.sign(userId);
      await audit.record({
        event: AuditEvent.PASSWORD_CHANGED,
        userId,
        ...ctx,
        metadata: { revokedCount, keptCurrentSession: keepFamily !== null },
      });
      return { ok: true, accessToken, expiresIn: ACCESS_TOKEN_TTL_SECONDS, keptCurrentSession: keepFamily !== null };
    },
  };
}
