import { randomUUID } from "node:crypto";
import { vi } from "vitest";
import type { Background, MailMessage, Mailer } from "../src/lib/mailer.js";
import type { AuthenticateDb } from "../src/middleware/authenticate.js";
import type {
  AccountDb,
  AccountRefreshDb,
  AccountTx,
  AccountUserDb,
  TokenRow,
  VerificationTokenDb,
} from "../src/modules/account/account.service.js";
import type { AuditEntry, AuditService } from "../src/modules/audit/audit.service.js";
import type { AuthDb, RefreshTokenDb, RefreshTokenRow } from "../src/modules/auth/auth.service.js";
import type { UsersDb } from "../src/modules/users/users.service.js";

export interface FakeUser {
  id: string;
  email: string;
  passwordHash: string;
  role: "USER" | "ADMIN";
  failedLoginCount: number;
  lockedUntil: Date | null;
  emailVerifiedAt: Date | null;
  passwordChangedAt: Date;
  createdAt: Date;
}

export interface FakeRefreshToken extends RefreshTokenRow {
  tokenHash: string;
}

export interface FakeVerificationToken extends TokenRow {
  tokenHash: string;
  createdAt: Date;
}

/**
 * In-memory stand-in for the Prisma slices AuthDb and AccountDb, with the same semantics the services rely on.
 * autoVerify (default true) marks new users as email-verified, so the step 3/4 session tests can log in
 * straight after registering. Step 5 tests pass autoVerify: false to exercise the real verification gate.
 */
export function createFakeDb(opts: { autoVerify?: boolean } = {}) {
  const autoVerify = opts.autoVerify ?? true;
  const users = new Map<string, FakeUser>(); // by email
  const refreshTokens: FakeRefreshToken[] = [];
  const verificationTokens: FakeVerificationToken[] = [];
  const byId = (id: string) => [...users.values()].find((u) => u.id === id)!;
  const row = ({ tokenHash: _h, ...r }: FakeRefreshToken): RefreshTokenRow => ({ ...r });

  const refreshToken = {
    findUnique: vi.fn<RefreshTokenDb["findUnique"]>(async ({ where }) => {
      const t = refreshTokens.find((r) => r.tokenHash === where.tokenHash);
      return t ? row(t) : null;
    }),
    create: vi.fn<RefreshTokenDb["create"]>(async ({ data }) => {
      const id = randomUUID();
      refreshTokens.push({ id, ...data, revokedAt: null, replacedById: null });
      return { id };
    }),
    update: vi.fn<RefreshTokenDb["update"]>(async ({ where, data }) => {
      const t = refreshTokens.find((r) => r.id === where.id)!;
      t.replacedById = data.replacedById;
      return { id: t.id };
    }),
    // Atomic like SQL: the filter and the write happen with no await in between.
    updateMany: vi.fn<RefreshTokenDb["updateMany"]>(async ({ where, data }) => {
      const hits = refreshTokens.filter((r) =>
        "id" in where ? r.id === where.id && r.revokedAt === null && r.replacedById === null : r.familyId === where.familyId && r.revokedAt === null,
      );
      for (const r of hits) r.revokedAt = data.revokedAt;
      return { count: hits.length };
    }),
  } satisfies RefreshTokenDb;

  // Transactions run one at a time, like Postgres blocking the second UPDATE on a locked row.
  let chain: Promise<unknown> = Promise.resolve();

  const db = {
    user: {
      findUnique: vi.fn<AuthDb["user"]["findUnique"]>(async ({ where }) => {
        const u = users.get(where.email);
        return u
          ? { id: u.id, passwordHash: u.passwordHash, lockedUntil: u.lockedUntil, failedLoginCount: u.failedLoginCount, emailVerifiedAt: u.emailVerifiedAt }
          : null;
      }),
      create: vi.fn<AuthDb["user"]["create"]>(async ({ data }) => {
        if (users.has(data.email)) throw Object.assign(new Error("Unique constraint failed"), { code: "P2002" });
        const at = new Date();
        const user: FakeUser = {
          id: randomUUID(),
          email: data.email,
          passwordHash: data.passwordHash,
          role: "USER",
          failedLoginCount: 0,
          lockedUntil: null,
          emailVerifiedAt: autoVerify ? at : null,
          passwordChangedAt: at,
          createdAt: at,
        };
        users.set(data.email, user);
        return { id: user.id };
      }),
      update: vi.fn<AuthDb["user"]["update"]>(async ({ where, data }) => {
        const u = byId(where.id);
        if (typeof data.failedLoginCount === "number") {
          u.failedLoginCount = data.failedLoginCount;
          if ("lockedUntil" in data) u.lockedUntil = data.lockedUntil;
        } else {
          u.failedLoginCount += data.failedLoginCount.increment;
        }
        return { failedLoginCount: u.failedLoginCount };
      }),
      updateMany: vi.fn<AuthDb["user"]["updateMany"]>(async ({ where, data }) => {
        const u = byId(where.id);
        const cutoff = where.OR[1].lockedUntil.lte;
        if (u.lockedUntil !== null && u.lockedUntil > cutoff) return { count: 0 };
        u.lockedUntil = data.lockedUntil;
        u.failedLoginCount = data.failedLoginCount;
        return { count: 1 };
      }),
    },
    refreshToken,
    $transaction<R>(fn: (tx: { refreshToken: RefreshTokenDb }) => Promise<R>): Promise<R> {
      const run = chain.then(() => fn({ refreshToken }));
      chain = run.catch(() => undefined);
      return run;
    },
  } satisfies AuthDb;

  /**
   * Lookup by id for the authenticate middleware and /me. Like Prisma, it returns
   * only the selected fields, so a test can prove the select is an allowlist.
   */
  const usersById = {
    user: {
      findUnique: vi.fn(async ({ where, select }: { where: { id: string }; select: Record<string, boolean> }) => {
        const u = [...users.values()].find((x) => x.id === where.id);
        if (!u) return null;
        return Object.fromEntries(Object.keys(select).filter((k) => select[k]).map((k) => [k, u[k as keyof FakeUser]]));
      }),
    },
  } as unknown as AuthenticateDb & UsersDb;

  // ---- AccountDb: same users and refresh tokens, plus verification tokens ----
  const accountTx = {
    user: {
      findFirst: vi.fn(async ({ where }: { where: { email: string } }) => {
        const u = users.get(where.email);
        return u ? { id: u.id, emailVerifiedAt: u.emailVerifiedAt } : null;
      }),
      findUnique: vi.fn(async ({ where }: { where: { id: string } }) => {
        const u = [...users.values()].find((x) => x.id === where.id);
        return u ? { passwordHash: u.passwordHash } : null;
      }),
      update: vi.fn<AccountUserDb["update"]>(async ({ where, data }) => {
        Object.assign(byId(where.id), data);
        return { id: where.id };
      }),
      updateMany: vi.fn<AccountUserDb["updateMany"]>(async ({ where, data }) => {
        const u = byId(where.id);
        if (u.emailVerifiedAt !== null) return { count: 0 };
        u.emailVerifiedAt = data.emailVerifiedAt;
        return { count: 1 };
      }),
    },
    verificationToken: {
      count: vi.fn<VerificationTokenDb["count"]>(async ({ where }) => verificationTokens.filter((t) => t.createdAt > where.createdAt.gt).length),
      findUnique: vi.fn<VerificationTokenDb["findUnique"]>(async ({ where }) => {
        const t = verificationTokens.find((r) => r.tokenHash === where.tokenHash);
        if (!t) return null;
        const { tokenHash: _h, createdAt: _c, ...row } = t;
        return { ...row };
      }),
      create: vi.fn<VerificationTokenDb["create"]>(async ({ data }) => {
        const id = randomUUID();
        verificationTokens.push({ id, ...data, usedAt: null, createdAt: new Date() });
        return { id };
      }),
      // Atomic like SQL: filter and write with no await in between.
      updateMany: vi.fn<VerificationTokenDb["updateMany"]>(async ({ where, data }) => {
        const hits = verificationTokens.filter((t) =>
          "id" in where
            ? t.id === where.id && t.usedAt === null && t.expiresAt > where.expiresAt.gt
            : t.userId === where.userId && t.purpose === where.purpose && t.usedAt === null,
        );
        for (const t of hits) t.usedAt = data.usedAt;
        return { count: hits.length };
      }),
    },
    refreshToken: {
      findUnique: vi.fn<AccountRefreshDb["findUnique"]>(async ({ where }) => {
        const t = refreshTokens.find((r) => r.tokenHash === where.tokenHash);
        return t ? { familyId: t.familyId, userId: t.userId, expiresAt: t.expiresAt, revokedAt: t.revokedAt, replacedById: t.replacedById } : null;
      }),
      updateMany: vi.fn<AccountRefreshDb["updateMany"]>(async ({ where, data }) => {
        const keep = "familyId" in where ? where.familyId.not : null;
        const hits = refreshTokens.filter((r) => r.userId === where.userId && r.revokedAt === null && r.familyId !== keep);
        for (const r of hits) r.revokedAt = data.revokedAt;
        return { count: hits.length };
      }),
    },
  } satisfies AccountTx;

  const accountDb: AccountDb = {
    ...accountTx,
    $transaction<R>(fn: (tx: AccountTx) => Promise<R>): Promise<R> {
      const run = chain.then(() => fn(accountTx));
      chain = run.catch(() => undefined);
      return run;
    },
  };

  return { db, users, refreshTokens, usersById, accountDb, accountTx, verificationTokens };
}

/** Captures mail instead of sending it. */
export function createFakeMailer() {
  const sent: MailMessage[] = [];
  const mailer: Mailer = {
    send: vi.fn(async (m: MailMessage) => {
      sent.push(m);
    }),
  };
  /** The raw token from the most recent mail's #token= link. */
  const lastToken = () => /#token=([A-Za-z0-9_-]{43})/.exec(sent.at(-1)?.text ?? "")?.[1] ?? null;
  return { mailer, sent, lastToken };
}

/** Background runner that tests can await. Errors are swallowed like the real one, but kept for asserts. */
export function createFakeBackground() {
  const pending: Promise<void>[] = [];
  const errors: unknown[] = [];
  const background: Background = (task) => {
    // Deferred like the real one: nothing in the task runs before the caller returns.
    pending.push(Promise.resolve().then(task).catch((e: unknown) => void errors.push(e)));
  };
  const flush = async () => {
    while (pending.length) await Promise.all(pending.splice(0));
  };
  return { background, flush, errors, pending };
}

export function createFakeAudit() {
  const entries: AuditEntry[] = [];
  const audit: AuditService = {
    record: vi.fn(async (entry: AuditEntry) => {
      entries.push(entry);
      return true;
    }),
  };
  return { audit, entries };
}
