import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import argon2 from "argon2";
import { describe, expect, it, vi } from "vitest";
import { assertSeedAllowed, loadSeedEnv, seedAdmin, SeedRefusedError, type SeedDb } from "../prisma/seed-lib.js";
import { createFakeAudit } from "./fakes.js";
import { TEST_DB_URL } from "./helpers.js";

const GOOD = {
  NODE_ENV: "development",
  SEED_ADMIN_EMAIL: "  Admin@Example.COM ",
  SEED_ADMIN_PASSWORD: "tidal-marble-fig-orchard-47",
  DATABASE_URL: TEST_DB_URL,
};

describe("seed guard", () => {
  it("refuses to run in production", () => {
    expect(() => assertSeedAllowed({ NODE_ENV: "production" })).toThrow(SeedRefusedError);
    expect(() => loadSeedEnv({ ...GOOD, NODE_ENV: "production" })).toThrow(/production/);
  });

  it("the real seed script exits non-zero in production before touching the DB", () => {
    const seed = fileURLToPath(new URL("../prisma/seed.ts", import.meta.url));
    // Minimal env: no .env is loaded, and the DB URL points nowhere reachable.
    const res = spawnSync(process.execPath, ["--import", "tsx", seed], {
      env: {
        PATH: process.env.PATH,
        SystemRoot: process.env.SystemRoot,
        NODE_ENV: "production",
        SEED_ADMIN_EMAIL: "admin@example.com",
        SEED_ADMIN_PASSWORD: "tidal-marble-fig-orchard-47",
        DATABASE_URL: "postgresql://nobody:nothing@127.0.0.1:1/none",
      },
      encoding: "utf8",
      timeout: 30_000,
    });
    expect(res.status).toBe(1);
    expect(res.stderr).toContain("Refusing to seed: NODE_ENV=production");
    expect(res.stderr + res.stdout).not.toContain("tidal-marble-fig-orchard-47");
  });
});

describe("seed config validation", () => {
  it("normalizes the admin email", () => {
    expect(loadSeedEnv(GOOD).SEED_ADMIN_EMAIL).toBe("admin@example.com");
  });

  it.each([
    ["missing email", { SEED_ADMIN_EMAIL: undefined }],
    ["invalid email", { SEED_ADMIN_EMAIL: "not-an-email" }],
    ["missing password", { SEED_ADMIN_PASSWORD: undefined }],
    ["password under 12 chars", { SEED_ADMIN_PASSWORD: "short-pass1" }],
    ["password over 128 chars", { SEED_ADMIN_PASSWORD: "a".repeat(129) }],
    ["missing DATABASE_URL", { DATABASE_URL: undefined }],
  ])("rejects %s", (_name, override) => {
    expect(() => loadSeedEnv({ ...GOOD, ...override })).toThrow(SeedRefusedError);
  });

  it("errors name the key but never echo the password", () => {
    const secret = "tiny-secret";
    try {
      loadSeedEnv({ ...GOOD, SEED_ADMIN_PASSWORD: secret });
      expect.unreachable();
    } catch (err) {
      expect((err as Error).message).toContain("SEED_ADMIN_PASSWORD");
      expect((err as Error).message).not.toContain(secret);
    }
  });
});

describe("seedAdmin", () => {
  type U = SeedDb["user"];
  function fakeDb(existing: { id: string; role: "USER" | "ADMIN" } | null) {
    const db = {
      user: {
        findUnique: vi.fn<U["findUnique"]>(async () => existing),
        create: vi.fn<U["create"]>(async () => ({ id: "new" })),
        update: vi.fn<U["update"]>(async () => ({ id: existing?.id ?? "" })),
      },
    } satisfies SeedDb;
    return db;
  }
  const env = loadSeedEnv(GOOD);

  it("creates an ADMIN with an argon2id hash, never the plain password", async () => {
    const db = fakeDb(null);
    expect(await seedAdmin(db, env)).toEqual({ created: true });
    const data = db.user.create.mock.calls[0]![0].data;
    expect(data.email).toBe("admin@example.com");
    expect(data.role).toBe("ADMIN");
    expect(data.passwordHash).toMatch(/^\$argon2id\$/);
    expect(data.passwordHash).not.toContain(GOOD.SEED_ADMIN_PASSWORD);
    expect(await argon2.verify(data.passwordHash, GOOD.SEED_ADMIN_PASSWORD)).toBe(true);
  });

  it("is idempotent and never overwrites an existing password", async () => {
    const db = fakeDb({ id: "existing-id", role: "USER" });
    expect(await seedAdmin(db, env)).toEqual({ created: false });
    expect(db.user.create).not.toHaveBeenCalled();
    expect(db.user.update).toHaveBeenCalledWith({ where: { id: "existing-id" }, data: { role: "ADMIN" }, select: { id: true } });
  });

  it("audits every ADMIN grant with ROLE_CHANGED, without the email or password", async () => {
    const created = createFakeAudit();
    await seedAdmin(fakeDb(null), env, created.audit);
    expect(created.entries).toEqual([
      { event: "ROLE_CHANGED", userId: "new", metadata: { from: null, to: "ADMIN", source: "seed" } },
    ]);

    const promoted = createFakeAudit();
    await seedAdmin(fakeDb({ id: "existing-id", role: "USER" }), env, promoted.audit);
    expect(promoted.entries).toEqual([
      { event: "ROLE_CHANGED", userId: "existing-id", metadata: { from: "USER", to: "ADMIN", source: "seed" } },
    ]);

    const json = JSON.stringify([created.entries, promoted.entries]);
    expect(json).not.toContain("admin@example.com");
    expect(json).not.toContain(GOOD.SEED_ADMIN_PASSWORD);
  });

  it("a re-run on an existing ADMIN changes nothing and writes no audit row", async () => {
    const db = fakeDb({ id: "existing-id", role: "ADMIN" });
    const { audit, entries } = createFakeAudit();
    expect(await seedAdmin(db, env, audit)).toEqual({ created: false });
    expect(db.user.update).not.toHaveBeenCalled();
    expect(entries).toEqual([]);
  });
});
