import { randomUUID } from "node:crypto";
import { vi } from "vitest";
import type { AuthenticateDb } from "../src/middleware/authenticate.js";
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

/** In-memory stand-in for the Prisma slice AuthDb, with the same semantics the service relies on. */
export function createFakeDb() {
  const users = new Map<string, FakeUser>(); // by email
  const refreshTokens: FakeRefreshToken[] = [];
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
        return u ? { id: u.id, passwordHash: u.passwordHash, lockedUntil: u.lockedUntil, failedLoginCount: u.failedLoginCount } : null;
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
          emailVerifiedAt: null,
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

  return { db, users, refreshTokens, usersById };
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
