import { randomBytes } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import { createAccessTokenService } from "../src/lib/jwt.js";
import { generateOpaqueToken, sha256Hex } from "../src/lib/tokens.js";
import { AuditEvent } from "../src/modules/audit/audit.service.js";
import { createAuthService, ROTATION_TX_MAX_WAIT_MS, ROTATION_TX_TIMEOUT_MS } from "../src/modules/auth/auth.service.js";
import { createFakeAudit, createFakeDb } from "./fakes.js";

const EMAIL = "alice@example.com";
const GOOD_PW = "tidal-marble-fig-orchard-47";
const CTX = { ip: "203.0.113.7", userAgent: "vitest" };
const DAY = 86_400_000;

async function setup() {
  const fake = createFakeDb();
  const { audit, entries } = createFakeAudit();
  let clock = new Date("2026-12-17T10:00:00Z");
  const tokens = createAccessTokenService({ secret: randomBytes(32).toString("base64url"), issuer: "i", audience: "a" });
  const warn = vi.fn();
  const service = createAuthService({
    db: fake.db,
    audit,
    tokens,
    logger: { warn },
    dummyHash: "dummy",
    lockoutThreshold: 3,
    lockoutMinutes: 15,
    refreshTtlDays: 7,
    hashPassword: async (pw) => `hash(${pw})`,
    verifyPassword: async (h, pw) => h === `hash(${pw})`,
    now: () => clock,
  });
  await service.register(EMAIL, GOOD_PW, CTX);
  const login = await service.login(EMAIL, GOOD_PW, CTX);
  if (!login.ok) throw new Error("login failed");
  entries.length = 0;
  const userId = fake.users.get(EMAIL)!.id;
  const live = () => fake.refreshTokens.filter((r) => r.revokedAt === null);
  return {
    ...fake, service, entries, tokens, warn, userId, live, first: login.refreshToken,
    advance: (ms: number) => (clock = new Date(clock.getTime() + ms)),
  };
}

describe("refresh: rotation", () => {
  it("returns a new access token and a new refresh token in the same family", async () => {
    const t = await setup();
    const r = await t.service.refresh(t.first, CTX);
    if (!r.ok) throw new Error("expected success");
    expect(r.refreshToken).not.toBe(t.first);
    expect(r.refreshToken).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect((await t.tokens.verify(r.accessToken)).sub).toBe(t.userId);

    const [parent, child] = t.refreshTokens;
    expect(child!.tokenHash).toBe(sha256Hex(r.refreshToken));
    expect(child!.familyId).toBe(parent!.familyId);
    expect(parent!.replacedById).toBe(child!.id);
    expect(parent!.revokedAt).not.toBeNull();
    expect(t.live()).toEqual([child]);
    expect(JSON.stringify(t.refreshTokens)).not.toContain(r.refreshToken);
  });

  it("all rotation writes happen inside one transaction", async () => {
    const t = await setup();
    const tx = vi.spyOn(t.db, "$transaction");
    await t.service.refresh(t.first, CTX);
    expect(tx).toHaveBeenCalledTimes(1);
    expect(tx).toHaveBeenCalledWith(expect.any(Function), { maxWait: ROTATION_TX_MAX_WAIT_MS, timeout: ROTATION_TX_TIMEOUT_MS });
  });

  it("the new token gets a fresh expiry and can itself be rotated", async () => {
    const t = await setup();
    t.advance(DAY);
    const a = await t.service.refresh(t.first, CTX);
    if (!a.ok) throw new Error("expected success");
    expect(t.refreshTokens[1]!.expiresAt).toEqual(new Date(Date.parse("2026-12-17T10:00:00Z") + 8 * DAY));
    const b = await t.service.refresh(a.refreshToken, CTX);
    expect(b.ok).toBe(true);
    expect(new Set(t.refreshTokens.map((r) => r.familyId)).size).toBe(1);
  });

  it("audits TOKEN_REFRESH without any token, hash or family id", async () => {
    const t = await setup();
    const r = await t.service.refresh(t.first, CTX);
    if (!r.ok) throw new Error("expected success");
    expect(t.entries).toEqual([
      expect.objectContaining({ event: AuditEvent.TOKEN_REFRESH, userId: t.userId, metadata: { result: "rotated" } }),
    ]);
    const json = JSON.stringify(t.entries);
    for (const secret of [t.first, r.refreshToken, r.accessToken, sha256Hex(t.first), t.refreshTokens[0]!.familyId]) {
      expect(json).not.toContain(secret);
    }
  });
});

describe("refresh: reuse detection", () => {
  it("the old token fails after rotation, and replaying it revokes the whole family", async () => {
    const t = await setup();
    const r = await t.service.refresh(t.first, CTX);
    if (!r.ok) throw new Error("expected success");

    expect(await t.service.refresh(t.first, CTX)).toEqual({ ok: false });
    expect(t.live()).toEqual([]);
    // The legitimate newest token is dead too: the attacker and the victim both have to log in again.
    expect(await t.service.refresh(r.refreshToken, CTX)).toEqual({ ok: false });
  });

  it("writes a REFRESH_TOKEN_REUSE audit event with no secrets", async () => {
    const t = await setup();
    const r = await t.service.refresh(t.first, CTX);
    if (!r.ok) throw new Error("expected success");
    t.entries.length = 0;
    await t.service.refresh(t.first, CTX);
    expect(t.entries).toEqual([
      expect.objectContaining({
        event: AuditEvent.REFRESH_TOKEN_REUSE,
        userId: t.userId,
        ip: CTX.ip,
        metadata: { reason: "already_used", revokedCount: 1 },
      }),
    ]);
    expect(JSON.stringify(t.entries)).not.toContain(t.first);
    expect(JSON.stringify(t.entries)).not.toContain(sha256Hex(t.first));
  });

  it("reuse revokes only that family, not the user's other sessions", async () => {
    const t = await setup();
    const other = await t.service.login(EMAIL, GOOD_PW, CTX);
    if (!other.ok) throw new Error("expected success");
    await t.service.refresh(t.first, CTX);
    await t.service.refresh(t.first, CTX); // reuse
    expect(await t.service.refresh(other.refreshToken, CTX)).toMatchObject({ ok: true });
  });

  it("a token revoked by logout counts as reuse when presented again", async () => {
    const t = await setup();
    await t.service.logout(t.first, CTX);
    t.entries.length = 0;
    expect(await t.service.refresh(t.first, CTX)).toEqual({ ok: false });
    expect(t.entries[0]).toMatchObject({ event: AuditEvent.REFRESH_TOKEN_REUSE });
  });
});

describe("refresh: concurrency", () => {
  it("two simultaneous refreshes with the same token: exactly one succeeds", async () => {
    const t = await setup();
    const results = await Promise.all([t.service.refresh(t.first, CTX), t.service.refresh(t.first, CTX)]);
    expect(results.filter((r) => r.ok)).toHaveLength(1);
    // The loser is treated as reuse (strict mode), so the family is revoked.
    expect(t.live()).toEqual([]);
    expect(t.entries.map((e) => e.event).sort()).toEqual([AuditEvent.REFRESH_TOKEN_REUSE, AuditEvent.TOKEN_REFRESH].sort());
  });

  it("a claim that matches 0 rows (lost race) never issues a token and revokes the family", async () => {
    const t = await setup();
    // Simulate the database: another transaction claimed the row between our read and our write.
    t.db.refreshToken.updateMany.mockImplementationOnce(async () => ({ count: 0 }));
    const create = t.db.refreshToken.create.mock.calls.length;
    expect(await t.service.refresh(t.first, CTX)).toEqual({ ok: false });
    expect(t.db.refreshToken.create.mock.calls.length).toBe(create);
    expect(t.live()).toEqual([]);
    expect(t.entries[0]).toMatchObject({ event: AuditEvent.REFRESH_TOKEN_REUSE, metadata: { reason: "lost_race" } });
  });

  it("ten parallel refreshes still yield at most one live token", async () => {
    const t = await setup();
    const results = await Promise.all(Array.from({ length: 10 }, () => t.service.refresh(t.first, CTX)));
    expect(results.filter((r) => r.ok).length).toBeLessThanOrEqual(1);
    expect(t.live().length).toBe(0);
  });
});

describe("refresh: transaction failure", () => {
  it("a transaction that cannot start fails closed: no tokens, no writes, no retry, only the code logged", async () => {
    const t = await setup();
    const before = structuredClone(t.refreshTokens);
    const sign = vi.spyOn(t.tokens, "sign");
    const tx = vi.spyOn(t.db, "$transaction").mockRejectedValueOnce(
      Object.assign(new Error(`Unable to start a transaction in the given time. ${t.first}`), { code: "P2028" }),
    );
    expect(await t.service.refresh(t.first, CTX)).toEqual({ ok: false });
    expect(tx).toHaveBeenCalledTimes(1);
    expect(sign).not.toHaveBeenCalled();
    expect(t.refreshTokens).toEqual(before);
    expect(t.entries).toEqual([]);
    expect(t.warn.mock.calls).toEqual([[{ code: "P2028" }, "refresh rotation transaction failed"]]);
  });

  it("any other database error is not swallowed", async () => {
    const t = await setup();
    const err = Object.assign(new Error("boom"), { code: "P1001" });
    vi.spyOn(t.db, "$transaction").mockRejectedValueOnce(err);
    await expect(t.service.refresh(t.first, CTX)).rejects.toBe(err);
  });
});

describe("refresh: invalid tokens", () => {
  it("expired, unknown and revoked tokens give the same result", async () => {
    const t = await setup();
    const unknown = await t.service.refresh(generateOpaqueToken(), CTX);

    const t2 = await setup();
    t2.advance(7 * DAY);
    const expired = await t2.service.refresh(t2.first, CTX);

    const t3 = await setup();
    await t3.service.logout(t3.first, CTX);
    const revoked = await t3.service.refresh(t3.first, CTX);

    expect(unknown).toEqual({ ok: false });
    expect(expired).toEqual(unknown);
    expect(revoked).toEqual(unknown);
  });

  it("an expired token is not rotated and not treated as reuse", async () => {
    const t = await setup();
    t.advance(7 * DAY + 1);
    await t.service.refresh(t.first, CTX);
    expect(t.refreshTokens).toHaveLength(1);
    expect(t.entries).toEqual([]);
  });

  it("an unknown token writes no audit event and touches nothing", async () => {
    const t = await setup();
    await t.service.refresh(generateOpaqueToken(), CTX);
    expect(t.entries).toEqual([]);
    expect(t.live()).toHaveLength(1);
  });
});

describe("logout", () => {
  it("revokes the entire family, including rotated descendants", async () => {
    const t = await setup();
    const r = await t.service.refresh(t.first, CTX);
    if (!r.ok) throw new Error("expected success");
    const s = await t.service.refresh(r.refreshToken, CTX);
    if (!s.ok) throw new Error("expected success");
    await t.service.logout(s.refreshToken, CTX);
    expect(t.live()).toEqual([]);
    expect(t.entries.at(-1)).toMatchObject({ event: AuditEvent.LOGOUT, userId: t.userId, metadata: { revokedCount: 1 } });
  });

  it("leaves the user's other sessions alone", async () => {
    const t = await setup();
    await t.service.login(EMAIL, GOOD_PW, CTX);
    await t.service.logout(t.first, CTX);
    expect(t.live()).toHaveLength(1);
  });

  it("is idempotent and never throws for null, unknown or repeated tokens", async () => {
    const t = await setup();
    await expect(t.service.logout(null, CTX)).resolves.toBeUndefined();
    await expect(t.service.logout(generateOpaqueToken(), CTX)).resolves.toBeUndefined();
    await t.service.logout(t.first, CTX);
    await expect(t.service.logout(t.first, CTX)).resolves.toBeUndefined();
    expect(t.live()).toEqual([]);
  });

  it("the audit event carries no token material", async () => {
    const t = await setup();
    await t.service.logout(t.first, CTX);
    const json = JSON.stringify(t.entries);
    expect(json).not.toContain(t.first);
    expect(json).not.toContain(sha256Hex(t.first));
    expect(json).not.toContain(t.refreshTokens[0]!.familyId);
  });

  it("an audit failure does not undo the revocation", async () => {
    const t = await setup();
    const failing = vi.fn(async () => false);
    const svc = createAuthService({
      db: t.db, audit: { record: failing }, tokens: t.tokens, dummyHash: "d",
      lockoutThreshold: 3, lockoutMinutes: 15, refreshTtlDays: 7,
    });
    await svc.logout(t.first, CTX);
    expect(t.live()).toEqual([]);
  });
});
