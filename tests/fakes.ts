import { randomUUID } from "node:crypto";
import { vi } from "vitest";
import type { AuditEntry, AuditService } from "../src/modules/audit/audit.service.js";
import type { AuthDb } from "../src/modules/auth/auth.service.js";

export interface FakeUser {
  id: string;
  email: string;
  passwordHash: string;
  failedLoginCount: number;
  lockedUntil: Date | null;
}

export interface FakeRefreshToken {
  tokenHash: string;
  familyId: string;
  userId: string;
  expiresAt: Date;
}

/** In-memory stand-in for the Prisma slice AuthDb, with the same semantics the service relies on. */
export function createFakeDb() {
  const users = new Map<string, FakeUser>(); // by email
  const refreshTokens: FakeRefreshToken[] = [];
  const byId = (id: string) => [...users.values()].find((u) => u.id === id)!;

  const db = {
    user: {
      findUnique: vi.fn<AuthDb["user"]["findUnique"]>(async ({ where }) => {
        const u = users.get(where.email);
        return u ? { id: u.id, passwordHash: u.passwordHash, lockedUntil: u.lockedUntil, failedLoginCount: u.failedLoginCount } : null;
      }),
      create: vi.fn<AuthDb["user"]["create"]>(async ({ data }) => {
        if (users.has(data.email)) throw Object.assign(new Error("Unique constraint failed"), { code: "P2002" });
        const user: FakeUser = { id: randomUUID(), email: data.email, passwordHash: data.passwordHash, failedLoginCount: 0, lockedUntil: null };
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
    refreshToken: {
      create: vi.fn<AuthDb["refreshToken"]["create"]>(async ({ data }) => {
        refreshTokens.push({ ...data });
        return { id: randomUUID() };
      }),
    },
  } satisfies AuthDb;

  return { db, users, refreshTokens };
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
