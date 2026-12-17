import { randomBytes } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import { createAccessTokenService } from "../src/lib/jwt.js";
import { sha256Hex } from "../src/lib/tokens.js";
import { AuditEvent } from "../src/modules/audit/audit.service.js";
import { createAuthService } from "../src/modules/auth/auth.service.js";
import { createFakeAudit, createFakeDb } from "./fakes.js";

const DUMMY = "$argon2id$v=19$m=19456,t=2,p=1$ZHVtbXk$ZHVtbXk"; // a marker: the spy, not argon2, checks it
const EMAIL = "alice@example.com";
const GOOD_PW = "tidal-marble-fig-orchard-47";
const CTX = { ip: "203.0.113.7", userAgent: "vitest" };

/** Fast fake hashing with spies: tests assert WHICH hash is verified, not how long it took. */
function setup(opts: { threshold?: number; minutes?: number } = {}) {
  const { db, users, refreshTokens } = createFakeDb();
  const { audit, entries } = createFakeAudit();
  let clock = new Date("2026-12-17T10:00:00Z");
  const hashPassword = vi.fn(async (pw: string) => `hash(${pw})`);
  const verifyPassword = vi.fn(async (hash: string, pw: string) => hash === `hash(${pw})`);
  const tokens = createAccessTokenService({ secret: randomBytes(32).toString("base64url"), issuer: "i", audience: "a" });
  const service = createAuthService({
    db,
    audit,
    tokens,
    dummyHash: DUMMY,
    lockoutThreshold: opts.threshold ?? 3,
    lockoutMinutes: opts.minutes ?? 15,
    refreshTtlDays: 7,
    hashPassword,
    verifyPassword,
    now: () => clock,
  });
  return {
    service, db, users, refreshTokens, entries, hashPassword, verifyPassword, tokens,
    advance: (ms: number) => (clock = new Date(clock.getTime() + ms)),
    now: () => clock,
  };
}

describe("register", () => {
  it("creates the user with a hash, never the plain password, and audits it", async () => {
    const t = setup();
    await t.service.register(EMAIL, GOOD_PW, CTX);
    expect(t.users.get(EMAIL)!.passwordHash).toBe(`hash(${GOOD_PW})`);
    expect(t.entries).toEqual([expect.objectContaining({ event: AuditEvent.REGISTER, metadata: { result: "created" } })]);
  });

  it("a duplicate email resolves the same way, still hashes once, and does not overwrite the account", async () => {
    const t = setup();
    await t.service.register(EMAIL, GOOD_PW, CTX);
    const before = { ...t.users.get(EMAIL)! };
    t.hashPassword.mockClear();
    await expect(t.service.register(EMAIL, "another-strong-pass-99", CTX)).resolves.toBeUndefined();
    expect(t.hashPassword).toHaveBeenCalledTimes(1); // same work as a new registration
    expect(t.users.get(EMAIL)).toEqual(before);
    expect(t.entries.at(-1)).toMatchObject({ event: AuditEvent.REGISTER, userId: null, metadata: { result: "duplicate" } });
  });

  it("rethrows unexpected DB errors (handled as a generic 500 upstream)", async () => {
    const t = setup();
    t.db.user.create.mockRejectedValueOnce(Object.assign(new Error("db down"), { code: "P1001" }));
    await expect(t.service.register(EMAIL, GOOD_PW, CTX)).rejects.toThrow("db down");
  });
});

describe("login: enumeration safety (spy-based, no wall-clock)", () => {
  it("unknown email still runs one argon2 verify, against the startup dummy hash", async () => {
    const t = setup();
    expect(await t.service.login("nobody@example.com", GOOD_PW, CTX)).toEqual({ ok: false });
    expect(t.verifyPassword).toHaveBeenCalledTimes(1);
    expect(t.verifyPassword).toHaveBeenCalledWith(DUMMY, GOOD_PW);
  });

  it("wrong password runs exactly one verify, against the real hash", async () => {
    const t = setup();
    await t.service.register(EMAIL, GOOD_PW, CTX);
    expect(await t.service.login(EMAIL, "wrong-password-123", CTX)).toEqual({ ok: false });
    expect(t.verifyPassword).toHaveBeenCalledTimes(1);
    expect(t.verifyPassword).toHaveBeenCalledWith(`hash(${GOOD_PW})`, "wrong-password-123");
  });

  it("unknown email, wrong password and locked account all return the identical result", async () => {
    const t = setup({ threshold: 3 });
    await t.service.register(EMAIL, GOOD_PW, CTX);
    const unknown = await t.service.login("nobody@example.com", GOOD_PW, CTX);
    const wrong = await t.service.login(EMAIL, "wrong-password-123", CTX);
    await t.service.login(EMAIL, "wrong-password-123", CTX);
    await t.service.login(EMAIL, "wrong-password-123", CTX); // locks
    t.verifyPassword.mockClear();
    const locked = await t.service.login(EMAIL, GOOD_PW, CTX);
    expect(t.verifyPassword).toHaveBeenCalledTimes(1); // locked path does the same work
    expect(unknown).toEqual(wrong);
    expect(locked).toEqual(wrong);
  });

  it("audits failures without the email or password", async () => {
    const t = setup();
    await t.service.login("nobody@example.com", GOOD_PW, CTX);
    const json = JSON.stringify(t.entries);
    expect(t.entries[0]).toMatchObject({ event: AuditEvent.LOGIN_FAILURE, userId: null, metadata: { reason: "unknown_user" } });
    expect(json).not.toContain("nobody@example.com");
    expect(json).not.toContain(GOOD_PW);
  });
});

describe("login: lockout", () => {
  async function lockOut(t: ReturnType<typeof setup>) {
    await t.service.register(EMAIL, GOOD_PW, CTX);
    for (let i = 0; i < 3; i++) await t.service.login(EMAIL, "wrong-password-123", CTX);
  }

  it("locks after the threshold and audits ACCOUNT_LOCKED once", async () => {
    const t = setup({ threshold: 3, minutes: 15 });
    await lockOut(t);
    const u = t.users.get(EMAIL)!;
    expect(u.lockedUntil).toEqual(new Date(t.now().getTime() + 15 * 60_000));
    expect(t.entries.filter((e) => e.event === AuditEvent.ACCOUNT_LOCKED)).toHaveLength(1);
  });

  it("attempts while locked (even the correct password) fail and do NOT extend lockedUntil or count", async () => {
    const t = setup({ threshold: 3, minutes: 15 });
    await lockOut(t);
    const { lockedUntil, failedLoginCount } = { ...t.users.get(EMAIL)! };
    t.advance(5 * 60_000);
    for (let i = 0; i < 10; i++) await t.service.login(EMAIL, "wrong-password-123", CTX);
    expect((await t.service.login(EMAIL, GOOD_PW, CTX)).ok).toBe(false);
    expect(t.users.get(EMAIL)!.lockedUntil).toEqual(lockedUntil);
    expect(t.users.get(EMAIL)!.failedLoginCount).toBe(failedLoginCount);
    expect(t.entries.filter((e) => e.event === AuditEvent.ACCOUNT_LOCKED)).toHaveLength(1);
    expect(t.entries.at(-1)).toMatchObject({ event: AuditEvent.LOGIN_FAILURE, metadata: { reason: "locked" } });
  });

  it("the lock expires on time; then a correct login succeeds and resets the counters", async () => {
    const t = setup({ threshold: 3, minutes: 15 });
    await lockOut(t);
    t.advance(15 * 60_000 + 1);
    expect((await t.service.login(EMAIL, GOOD_PW, CTX)).ok).toBe(true);
    expect(t.users.get(EMAIL)).toMatchObject({ failedLoginCount: 0, lockedUntil: null });
  });

  it("a successful login resets failedLoginCount", async () => {
    const t = setup({ threshold: 3 });
    await t.service.register(EMAIL, GOOD_PW, CTX);
    await t.service.login(EMAIL, "wrong-password-123", CTX);
    await t.service.login(EMAIL, "wrong-password-123", CTX);
    expect(t.users.get(EMAIL)!.failedLoginCount).toBe(2);
    await t.service.login(EMAIL, GOOD_PW, CTX);
    expect(t.users.get(EMAIL)!.failedLoginCount).toBe(0);
    // So two more failures do not lock.
    await t.service.login(EMAIL, "wrong-password-123", CTX);
    await t.service.login(EMAIL, "wrong-password-123", CTX);
    expect(t.users.get(EMAIL)!.lockedUntil).toBeNull();
  });
});

describe("login: success", () => {
  it("issues a verifiable access token and stores only the SHA-256 of the refresh token", async () => {
    const t = setup();
    await t.service.register(EMAIL, GOOD_PW, CTX);
    const result = await t.service.login(EMAIL, GOOD_PW, CTX);
    if (!result.ok) throw new Error("expected success");
    expect(result.expiresIn).toBe(600);
    const claims = await t.tokens.verify(result.accessToken);
    expect(claims.sub).toBe(t.users.get(EMAIL)!.id);
    expect(result.refreshToken).toMatch(/^[A-Za-z0-9_-]{43}$/); // 32 random bytes
    const stored = t.refreshTokens[0]!;
    expect(stored.tokenHash).toBe(sha256Hex(result.refreshToken));
    expect(JSON.stringify(t.refreshTokens)).not.toContain(result.refreshToken);
    expect(stored.expiresAt).toEqual(new Date(t.now().getTime() + 7 * 86_400_000));
    expect(t.entries.at(-1)).toMatchObject({ event: AuditEvent.LOGIN_SUCCESS, userId: claims.sub });
    expect(JSON.stringify(t.entries)).not.toContain(result.accessToken);
  });

  it("each login starts a new refresh token family", async () => {
    const t = setup();
    await t.service.register(EMAIL, GOOD_PW, CTX);
    await t.service.login(EMAIL, GOOD_PW, CTX);
    await t.service.login(EMAIL, GOOD_PW, CTX);
    expect(t.refreshTokens[0]!.familyId).not.toBe(t.refreshTokens[1]!.familyId);
  });
});
