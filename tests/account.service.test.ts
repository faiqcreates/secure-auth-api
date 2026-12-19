import { randomBytes } from "node:crypto";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createAccessTokenService, issuedBeforePasswordChange } from "../src/lib/jwt.js";
import { generateOpaqueToken, sha256Hex } from "../src/lib/tokens.js";
import {
  createAccountService,
  MAIL_CAP_WINDOW_MS,
  RESET_TOKEN_TTL_MS,
  TokenPurpose,
  VERIFY_TOKEN_TTL_MS,
} from "../src/modules/account/account.service.js";
import { AuditEvent } from "../src/modules/audit/audit.service.js";
import { createAuthService } from "../src/modules/auth/auth.service.js";
import { createFakeAudit, createFakeBackground, createFakeDb, createFakeMailer } from "./fakes.js";

const EMAIL = "alice@example.com";
const PW = "tidal-marble-fig-orchard-47";
const NEW_PW = "copper-lantern-river-93";
const CTX = { ip: "203.0.113.7", userAgent: "vitest" };
const BASE = "https://app.example";

/** Both services over one fake DB, with no auto-verification: the real gate is under test. */
function setup(opts: { mailDailyLimit?: number } = {}) {
  const fake = createFakeDb({ autoVerify: false });
  const { audit, entries } = createFakeAudit();
  const mail = createFakeMailer();
  const bg = createFakeBackground();
  const warn = vi.fn();
  const hashPassword = vi.fn(async (pw: string) => `hash(${pw})`);
  const verifyPassword = vi.fn(async (h: string, pw: string) => h === `hash(${pw})`);
  const tokens = createAccessTokenService({ secret: randomBytes(32).toString("base64url"), issuer: "i", audience: "a" });
  const account = createAccountService({
    db: fake.accountDb,
    audit,
    tokens,
    mailer: mail.mailer,
    background: bg.background,
    appBaseUrl: BASE,
    mailDailyLimit: opts.mailDailyLimit ?? 1000,
    logger: { warn },
    hashPassword,
    verifyPassword,
  });
  const auth = createAuthService({
    db: fake.db,
    audit,
    tokens,
    dummyHash: "dummy",
    lockoutThreshold: 3,
    lockoutMinutes: 15,
    refreshTtlDays: 7,
    hashPassword,
    verifyPassword,
    onRegistered: (u, c) => account.sendVerification(u, c),
  });
  const t = {
    ...fake, ...mail, ...bg, warn, entries, tokens, account, auth, hashPassword, verifyPassword,
    advance: (ms: number) => vi.setSystemTime(Date.now() + ms),
    now: () => new Date(),
    user: () => fake.users.get(EMAIL)!,
    /** Registers and returns the mailed verification token. */
    async register() {
      await auth.register(EMAIL, PW, CTX);
      await bg.flush();
      return mail.lastToken()!;
    },
    /** A registered, verified user. */
    async verified() {
      const token = await t.register();
      expect(await account.verifyEmail(token, CTX)).toBe(true);
    },
    /** Requests a reset and returns the mailed token. */
    async resetToken(email = EMAIL) {
      account.requestPasswordReset(email, CTX);
      await bg.flush();
      return mail.lastToken();
    },
  };
  return t;
}

// Only Date is faked (timers and promises stay real). The services and jose read the same frozen
// clock, so "issued before / after the password change" is decided by explicit advance() calls.
beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(new Date("2026-12-17T10:00:00.500Z"));
});
afterEach(() => {
  vi.useRealTimers();
});

const tamper = (token: string) => (token[0] === "A" ? "B" : "A") + token.slice(1);

describe("email verification", () => {
  it("register mails a 24h link (token in the #fragment) and stores only the SHA-256", async () => {
    const t = setup();
    const token = await t.register();
    expect(t.sent).toHaveLength(1);
    expect(t.sent[0]!.to).toBe(EMAIL);
    expect(t.sent[0]!.text).toContain(`${BASE}/verify-email#token=${token}`);
    expect(t.sent[0]!.text.split("\n")).toContain(token); // and the bare token on its own line
    expect(t.verificationTokens).toHaveLength(1);
    const row = t.verificationTokens[0]!;
    expect(row.tokenHash).toBe(sha256Hex(token));
    expect(JSON.stringify(t.verificationTokens)).not.toContain(token);
    expect(row.purpose).toBe(TokenPurpose.EMAIL_VERIFICATION);
    expect(row.expiresAt.getTime() - t.now().getTime()).toBe(VERIFY_TOKEN_TTL_MS);
    expect(t.entries.at(-1)).toMatchObject({ event: AuditEvent.EMAIL_VERIFICATION_SENT, metadata: { result: "sent" } });
  });

  it("a duplicate registration sends no mail and creates no token", async () => {
    const t = setup();
    await t.register();
    await t.auth.register(EMAIL, "another-strong-pass-99", CTX);
    await t.flush();
    expect(t.sent).toHaveLength(1);
    expect(t.verificationTokens).toHaveLength(1);
  });

  it("register returns before any mail work runs (background)", async () => {
    const t = setup();
    await t.auth.register(EMAIL, PW, CTX);
    expect(t.pending.length).toBe(1);
    expect(t.sent).toHaveLength(0);
    await t.flush();
    expect(t.sent).toHaveLength(1);
  });

  it("a valid token verifies once; reuse fails", async () => {
    const t = setup();
    const token = await t.register();
    expect(await t.account.verifyEmail(token, CTX)).toBe(true);
    expect(t.user().emailVerifiedAt).toEqual(t.now());
    expect(t.entries.at(-1)).toMatchObject({ event: AuditEvent.EMAIL_VERIFIED, userId: t.user().id });
    expect(await t.account.verifyEmail(token, CTX)).toBe(false);
  });

  it("an expired token fails and the user stays unverified", async () => {
    const t = setup();
    const token = await t.register();
    t.advance(VERIFY_TOKEN_TTL_MS);
    expect(await t.account.verifyEmail(token, CTX)).toBe(false);
    expect(t.user().emailVerifiedAt).toBeNull();
  });

  it("tampered and unknown tokens fail", async () => {
    const t = setup();
    const token = await t.register();
    expect(await t.account.verifyEmail(tamper(token), CTX)).toBe(false);
    expect(await t.account.verifyEmail(generateOpaqueToken(), CTX)).toBe(false);
    expect(t.user().emailVerifiedAt).toBeNull();
    expect(await t.account.verifyEmail(token, CTX)).toBe(true); // the real one was not burned
  });

  it("purposes do not mix: a reset token cannot verify, a verification token cannot reset", async () => {
    const t = setup();
    const verifyToken = await t.register();
    const resetToken = (await t.resetToken())!;
    expect(await t.account.verifyEmail(resetToken, CTX)).toBe(false);
    expect(await t.account.resetPassword(verifyToken, NEW_PW, CTX)).toBe(false);
    expect(t.user().passwordHash).toBe(`hash(${PW})`);
  });

  it("concurrent use of one token: exactly one succeeds", async () => {
    const t = setup();
    const token = await t.register();
    const results = await Promise.all(Array.from({ length: 5 }, () => t.account.verifyEmail(token, CTX)));
    expect(results.filter(Boolean)).toHaveLength(1);
  });

  it("resend voids the old link and mails a new one", async () => {
    const t = setup();
    const first = await t.register();
    t.account.resendVerification(EMAIL, CTX);
    await t.flush();
    const second = t.lastToken()!;
    expect(second).not.toBe(first);
    expect(await t.account.verifyEmail(first, CTX)).toBe(false);
    expect(await t.account.verifyEmail(second, CTX)).toBe(true);
  });

  it("resend sends nothing for an unknown or already verified email, and never throws", async () => {
    const t = setup();
    await t.verified();
    const before = t.sent.length;
    expect(t.account.resendVerification(EMAIL, CTX)).toBeUndefined();
    expect(t.account.resendVerification("nobody@example.com", CTX)).toBeUndefined();
    await t.flush();
    expect(t.sent.length).toBe(before);
    expect(t.errors).toEqual([]);
  });
});

describe("login is blocked until the email is verified", () => {
  it("unverified + right password: generic failure after the same single argon2 verify, no lockout count", async () => {
    const t = setup();
    await t.register();
    t.verifyPassword.mockClear();
    expect(await t.auth.login(EMAIL, PW, CTX)).toEqual({ ok: false });
    expect(t.verifyPassword).toHaveBeenCalledTimes(1);
    expect(t.verifyPassword).toHaveBeenCalledWith(`hash(${PW})`, PW);
    expect(t.user().failedLoginCount).toBe(0);
    expect(t.refreshTokens).toHaveLength(0);
    expect(t.entries.at(-1)).toMatchObject({ event: AuditEvent.LOGIN_FAILURE, metadata: { reason: "unverified" } });
  });

  it("the unverified result is identical to unknown-email and wrong-password results", async () => {
    const t = setup();
    await t.register();
    const unverified = await t.auth.login(EMAIL, PW, CTX);
    const wrong = await t.auth.login(EMAIL, "wrong-password-123", CTX);
    const unknown = await t.auth.login("nobody@example.com", PW, CTX);
    expect(unverified).toEqual(wrong);
    expect(unverified).toEqual(unknown);
  });

  it("after verification the same login succeeds", async () => {
    const t = setup();
    await t.verified();
    expect((await t.auth.login(EMAIL, PW, CTX)).ok).toBe(true);
  });
});

describe("forgot password", () => {
  it("returns at once and does no DB work before returning, for any email", async () => {
    const t = setup();
    await t.verified();
    t.accountTx.user.findFirst.mockClear();
    expect(t.account.requestPasswordReset(EMAIL, CTX)).toBeUndefined();
    expect(t.account.requestPasswordReset("nobody@example.com", CTX)).toBeUndefined();
    expect(t.accountTx.user.findFirst).not.toHaveBeenCalled(); // the lookup happens later, in the background
    await t.flush();
    expect(t.accountTx.user.findFirst).toHaveBeenCalledTimes(2);
  });

  it("a known email gets a 30-minute reset link; an unknown one gets nothing", async () => {
    const t = setup();
    await t.verified();
    const sentBefore = t.sent.length;
    const token = (await t.resetToken())!;
    expect(t.sent.length).toBe(sentBefore + 1);
    expect(t.sent.at(-1)!.text).toContain(`${BASE}/reset-password#token=${token}`);
    expect(t.sent.at(-1)!.text.split("\n")).toContain(token);
    const row = t.verificationTokens.find((r) => r.tokenHash === sha256Hex(token))!;
    expect(row.purpose).toBe(TokenPurpose.PASSWORD_RESET);
    expect(row.expiresAt.getTime() - t.now().getTime()).toBe(RESET_TOKEN_TTL_MS);

    t.account.requestPasswordReset("nobody@example.com", CTX);
    await t.flush();
    expect(t.sent.length).toBe(sentBefore + 1);
    expect(t.entries.at(-1)).toMatchObject({ event: AuditEvent.PASSWORD_RESET_REQUESTED, userId: null, metadata: { result: "unknown_user" } });
  });

  it("a new request voids the older reset link", async () => {
    const t = setup();
    await t.verified();
    const first = (await t.resetToken())!;
    const second = (await t.resetToken())!;
    expect(await t.account.resetPassword(first, NEW_PW, CTX)).toBe(false);
    expect(await t.account.resetPassword(second, NEW_PW, CTX)).toBe(true);
  });

  it("mail failures are contained in the background (no throw to the caller)", async () => {
    const t = setup();
    await t.verified();
    vi.mocked(t.mailer.send).mockRejectedValueOnce(new Error("smtp down"));
    expect(() => t.account.requestPasswordReset(EMAIL, CTX)).not.toThrow();
    await t.flush();
    expect(t.errors).toHaveLength(1);
  });
});

describe("global daily mail cap", () => {
  it("skips mail past the cap, logs no address or id, and keeps the older link valid", async () => {
    const t = setup({ mailDailyLimit: 2 });
    await t.verified(); // email 1
    const token = (await t.resetToken())!; // email 2
    await t.resetToken(); // over the cap
    expect(t.sent).toHaveLength(2);
    expect(t.errors).toEqual([]);
    expect(t.warn.mock.calls).toEqual([[{ limit: 2, purpose: "PASSWORD_RESET" }, "daily mail limit reached, email skipped"]]);
    expect(t.entries.at(-1)).toMatchObject({ event: AuditEvent.PASSWORD_RESET_REQUESTED, metadata: { result: "daily_limit" } });
    expect(await t.account.resetPassword(token, NEW_PW, CTX)).toBe(true);
  });

  it("is shared by all users; a capped registration is still created and can resend later", async () => {
    const t = setup({ mailDailyLimit: 1 });
    await t.register();
    await t.auth.register("bob@example.com", PW, CTX);
    await t.flush();
    expect(t.users.has("bob@example.com")).toBe(true);
    expect(t.sent).toHaveLength(1);
    expect(t.entries.filter((e) => e.event === AuditEvent.EMAIL_VERIFICATION_SENT)).toHaveLength(1);

    t.advance(MAIL_CAP_WINDOW_MS - 1);
    t.account.resendVerification("bob@example.com", CTX);
    await t.flush();
    expect(t.sent).toHaveLength(1);
    t.advance(1); // the first email is now 24 h old
    t.account.resendVerification("bob@example.com", CTX);
    await t.flush();
    expect(t.sent.at(-1)!.to).toBe("bob@example.com");
  });

  it("a burst cannot overshoot, and unknown emails use up nothing", async () => {
    const t = setup({ mailDailyLimit: 3 });
    await t.verified();
    for (let i = 0; i < 5; i++) t.account.requestPasswordReset("nobody@example.com", CTX);
    for (let i = 0; i < 10; i++) t.account.requestPasswordReset(EMAIL, CTX);
    await t.flush();
    expect(t.sent).toHaveLength(3);
  });

  it("a failed count sends nothing and does not block later mail", async () => {
    const t = setup();
    await t.verified();
    t.accountTx.verificationToken.count.mockRejectedValueOnce(new Error("db down"));
    await t.resetToken();
    expect(t.sent).toHaveLength(1);
    expect(t.errors).toHaveLength(1);
    await t.resetToken();
    expect(t.sent).toHaveLength(2);
  });
});

describe("reset password", () => {
  async function withSessions() {
    const t = setup();
    await t.verified();
    const a = await t.auth.login(EMAIL, PW, CTX);
    const b = await t.auth.login(EMAIL, PW, CTX);
    expect(a.ok && b.ok).toBe(true);
    return t;
  }

  it("sets the new hash, bumps passwordChangedAt, clears lockout and revokes ALL sessions", async () => {
    const t = await withSessions();
    Object.assign(t.user(), { failedLoginCount: 2, lockedUntil: new Date(t.now().getTime() + 60_000) });
    const token = (await t.resetToken())!;
    expect(await t.account.resetPassword(token, NEW_PW, CTX)).toBe(true);
    const u = t.user();
    expect(u.passwordHash).toBe(`hash(${NEW_PW})`);
    expect(u.passwordChangedAt).toEqual(t.now());
    expect([u.failedLoginCount, u.lockedUntil]).toEqual([0, null]);
    expect(t.refreshTokens.filter((r) => r.revokedAt === null)).toHaveLength(0);
    const audit = t.entries.at(-1)!;
    expect(audit).toMatchObject({ event: AuditEvent.PASSWORD_RESET_COMPLETED, metadata: { revokedCount: 2 } });
    expect(JSON.stringify(t.entries)).not.toContain(token);
    expect(JSON.stringify(t.entries)).not.toContain(NEW_PW);
  });

  it("a token issued 1 ms before the reset (same second) is refused; one issued 1 ms after is accepted", async () => {
    const t = await withSessions();
    const token = (await t.resetToken())!;
    const old = await t.tokens.verify(await t.tokens.sign(t.user().id));
    t.advance(1);
    await t.account.resetPassword(token, NEW_PW, CTX);
    t.advance(1);
    const fresh = await t.tokens.verify(await t.tokens.sign(t.user().id));
    expect(old.iat).toBe(fresh.iat); // same whole second: iat alone could not tell them apart
    expect(issuedBeforePasswordChange(old.issuedAtMs, t.user().passwordChangedAt)).toBe(true);
    expect(issuedBeforePasswordChange(fresh.issuedAtMs, t.user().passwordChangedAt)).toBe(false);
  });

  it("the old password stops working and the new one works", async () => {
    const t = await withSessions();
    await t.account.resetPassword((await t.resetToken())!, NEW_PW, CTX);
    expect((await t.auth.login(EMAIL, PW, CTX)).ok).toBe(false);
    expect((await t.auth.login(EMAIL, NEW_PW, CTX)).ok).toBe(true);
  });

  it("is single use, and voids every other outstanding reset token for the user", async () => {
    const t = await withSessions();
    const token = (await t.resetToken())!;
    // A second outstanding token (e.g. created by a race between two requests).
    const other = generateOpaqueToken();
    await t.accountDb.verificationToken.create({
      data: { tokenHash: sha256Hex(other), purpose: TokenPurpose.PASSWORD_RESET, userId: t.user().id, expiresAt: new Date(t.now().getTime() + 60_000) },
      select: { id: true },
    });
    expect(await t.account.resetPassword(token, NEW_PW, CTX)).toBe(true);
    expect(await t.account.resetPassword(token, "third-strong-pass-55", CTX)).toBe(false);
    expect(await t.account.resetPassword(other, "third-strong-pass-55", CTX)).toBe(false);
    expect(t.user().passwordHash).toBe(`hash(${NEW_PW})`);
  });

  it("expired, tampered and unknown tokens fail without spending an argon2 hash", async () => {
    const t = await withSessions();
    const token = (await t.resetToken())!;
    t.hashPassword.mockClear();
    expect(await t.account.resetPassword(tamper(token), NEW_PW, CTX)).toBe(false);
    expect(await t.account.resetPassword(generateOpaqueToken(), NEW_PW, CTX)).toBe(false);
    t.advance(RESET_TOKEN_TTL_MS);
    expect(await t.account.resetPassword(token, NEW_PW, CTX)).toBe(false);
    expect(t.hashPassword).not.toHaveBeenCalled();
    expect(t.user().passwordHash).toBe(`hash(${PW})`);
    expect(t.refreshTokens.filter((r) => r.revokedAt === null)).toHaveLength(2);
  });

  it("concurrent resets with one token: exactly one wins", async () => {
    const t = await withSessions();
    const token = (await t.resetToken())!;
    const results = await Promise.all(["pw-one-strong-111", "pw-two-strong-222", "pw-three-strong-33"].map((p) => t.account.resetPassword(token, p, CTX)));
    expect(results.filter(Boolean)).toHaveLength(1);
  });

  it("a successful reset also proves the email, so an unverified user becomes verified", async () => {
    const t = setup();
    await t.register();
    const token = (await t.resetToken())!;
    expect(await t.account.resetPassword(token, NEW_PW, CTX)).toBe(true);
    expect(t.user().emailVerifiedAt).not.toBeNull();
  });
});

describe("change password", () => {
  async function twoSessions() {
    const t = setup();
    await t.verified();
    const current = await t.auth.login(EMAIL, PW, CTX);
    const other = await t.auth.login(EMAIL, PW, CTX);
    if (!current.ok || !other.ok) throw new Error("login failed");
    const familyOf = (raw: string) => t.refreshTokens.find((r) => r.tokenHash === sha256Hex(raw))!.familyId;
    return { ...t, current, other, familyOf, userId: t.user().id };
  }

  it("a wrong current password changes nothing and spends no hash", async () => {
    const t = await twoSessions();
    t.hashPassword.mockClear();
    expect(await t.account.changePassword(t.userId, "not-my-password-1", NEW_PW, t.current.refreshToken, CTX)).toEqual({ ok: false });
    expect(t.hashPassword).not.toHaveBeenCalled();
    expect(t.user().passwordHash).toBe(`hash(${PW})`);
    expect(t.refreshTokens.filter((r) => r.revokedAt === null)).toHaveLength(2);
    expect(t.entries.at(-1)).toMatchObject({ event: AuditEvent.ACCESS_DENIED, metadata: { reason: "bad_current_password" } });
  });

  it("keeps the current session, revokes the others, and returns a token that passes the new check", async () => {
    const t = await twoSessions();
    const oldClaims = await t.tokens.verify(t.current.accessToken);
    t.advance(1);
    const res = await t.account.changePassword(t.userId, PW, NEW_PW, t.current.refreshToken, CTX);
    if (!res.ok) throw new Error("change failed");
    expect(res.keptCurrentSession).toBe(true);
    const live = t.refreshTokens.filter((r) => r.revokedAt === null);
    expect(live.map((r) => r.familyId)).toEqual([t.familyOf(t.current.refreshToken)]);

    const u = t.user();
    expect(u.passwordHash).toBe(`hash(${NEW_PW})`);
    const fresh = await t.tokens.verify(res.accessToken);
    expect(fresh.sub).toBe(t.userId);
    expect(issuedBeforePasswordChange(fresh.issuedAtMs, u.passwordChangedAt)).toBe(false);
    expect(issuedBeforePasswordChange(oldClaims.issuedAtMs, u.passwordChangedAt)).toBe(true);
    expect(t.entries.at(-1)).toMatchObject({ event: AuditEvent.PASSWORD_CHANGED, metadata: { revokedCount: 1, keptCurrentSession: true } });
  });

  it.each([
    ["no cookie", () => null],
    ["an unknown cookie", () => generateOpaqueToken()],
  ])("with %s, every session is revoked", async (_n, cookie) => {
    const t = await twoSessions();
    const res = await t.account.changePassword(t.userId, PW, NEW_PW, cookie(), CTX);
    expect(res).toMatchObject({ ok: true, keptCurrentSession: false });
    expect(t.refreshTokens.filter((r) => r.revokedAt === null)).toHaveLength(0);
  });

  it("another user's cookie, or an already rotated one, does not keep any session", async () => {
    const t = await twoSessions();
    // Mallory's live session.
    await t.auth.register("mallory@example.com", PW, CTX);
    t.users.get("mallory@example.com")!.emailVerifiedAt = t.now();
    const mallory = await t.auth.login("mallory@example.com", PW, CTX);
    if (!mallory.ok) throw new Error("login failed");
    let res = await t.account.changePassword(t.userId, PW, NEW_PW, mallory.refreshToken, CTX);
    expect(res).toMatchObject({ ok: true, keptCurrentSession: false });
    expect(t.refreshTokens.filter((r) => r.revokedAt === null && r.userId === t.userId)).toHaveLength(0);
    expect(t.refreshTokens.filter((r) => r.revokedAt === null && r.userId !== t.userId)).toHaveLength(1); // Mallory untouched

    // A rotated (already used) token of the user's own.
    const again = await t.auth.login(EMAIL, NEW_PW, CTX);
    if (!again.ok) throw new Error("login failed");
    await t.auth.refresh(again.refreshToken, CTX);
    res = await t.account.changePassword(t.userId, NEW_PW, "fourth-strong-pass-44", again.refreshToken, CTX);
    expect(res).toMatchObject({ ok: true, keptCurrentSession: false });
  });

  it("voids an outstanding reset link", async () => {
    const t = await twoSessions();
    const resetToken = (await t.resetToken())!;
    await t.account.changePassword(t.userId, PW, NEW_PW, t.current.refreshToken, CTX);
    expect(await t.account.resetPassword(resetToken, "attacker-chosen-pw-1", CTX)).toBe(false);
  });
});
