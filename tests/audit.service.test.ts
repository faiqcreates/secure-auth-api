import { pino } from "pino";
import { describe, expect, it, vi } from "vitest";
import {
  AuditEvent,
  createAuditService,
  sanitizeMetadata,
  toAuditRecord,
  type AuditDb,
} from "../src/modules/audit/audit.service.js";

const USER_ID = "3f2b8c1e-5a4d-4e6f-9a1b-2c3d4e5f6a7b";

type CreateArgs = Parameters<AuditDb["auditLog"]["create"]>[0];

function fakeDb(impl?: () => Promise<unknown>) {
  const create = vi.fn<(args: CreateArgs) => Promise<unknown>>(impl ?? (async () => ({})));
  const db: AuditDb = { auditLog: { create } };
  return { db, create };
}

function capturingLogger() {
  const lines: string[] = [];
  const logger = pino({ level: "info" }, { write: (s: string) => lines.push(s) });
  return { logger, lines };
}

describe("audit service: writes", () => {
  it("writes a clean record", async () => {
    const { db, create } = fakeDb();
    const audit = createAuditService(db, pino({ level: "silent" }));
    const ok = await audit.record({
      event: AuditEvent.LOGIN_SUCCESS,
      userId: USER_ID,
      ip: "203.0.113.7",
      userAgent: "Mozilla/5.0",
      metadata: { method: "password" },
    });
    expect(ok).toBe(true);
    expect(create).toHaveBeenCalledWith({
      data: {
        event: "LOGIN_SUCCESS",
        userId: USER_ID,
        ip: "203.0.113.7",
        userAgent: "Mozilla/5.0",
        metadata: { method: "password" },
      },
    });
  });

  it("allows events without a user (e.g. failed login for unknown email)", async () => {
    const { db, create } = fakeDb();
    await createAuditService(db, pino({ level: "silent" })).record({ event: AuditEvent.LOGIN_FAILURE });
    expect(create.mock.calls[0]![0].data).toEqual({ event: "LOGIN_FAILURE", userId: null, ip: null, userAgent: null });
  });

  it("rejects an unknown event name (programming error, fails loudly)", () => {
    expect(() => toAuditRecord({ event: "DROP_TABLE" as AuditEvent })).toThrow(TypeError);
  });

  it("does not throw when the DB write fails, and logs no sensitive detail", async () => {
    const leaky = Object.assign(new Error('Unique constraint failed: value "victim@example.com"'), { code: "P2002" });
    const { db } = fakeDb(async () => {
      throw leaky;
    });
    const { logger, lines } = capturingLogger();
    const ok = await createAuditService(db, logger).record({ event: AuditEvent.LOGIN_FAILURE, userId: USER_ID });
    expect(ok).toBe(false);
    const out = lines.join("");
    expect(out).toContain("audit write failed");
    expect(out).toContain("P2002");
    expect(out).not.toContain("victim@example.com");
  });
});

describe("audit service: malicious and malformed input", () => {
  it("drops a userId that is not a UUID (no injection through ids)", () => {
    expect(toAuditRecord({ event: AuditEvent.LOGOUT, userId: "1' OR '1'='1" }).userId).toBeNull();
    expect(toAuditRecord({ event: AuditEvent.LOGOUT, userId: USER_ID.toUpperCase() }).userId).toBe(USER_ID);
  });

  it.each(["not-an-ip", "999.1.1.1", "1.2.3.4, 5.6.7.8", "<script>", "a".repeat(100)])("drops invalid ip %s", (ip) => {
    expect(toAuditRecord({ event: AuditEvent.LOGOUT, ip }).ip).toBeNull();
  });

  it("keeps valid IPv4 and IPv6", () => {
    expect(toAuditRecord({ event: AuditEvent.LOGOUT, ip: "::1" }).ip).toBe("::1");
    expect(toAuditRecord({ event: AuditEvent.LOGOUT, ip: "198.51.100.1" }).ip).toBe("198.51.100.1");
  });

  it("strips control characters (log forging) and truncates the user agent", () => {
    const ua = "evil\r\nFAKE LOG LINE\u0000" + "x".repeat(1000);
    const rec = toAuditRecord({ event: AuditEvent.LOGOUT, userAgent: ua });
    expect(rec.userAgent).not.toMatch(/[\r\n\u0000]/);
    expect(rec.userAgent!.length).toBe(256);
  });

  it("never stores secret-looking metadata keys", () => {
    const meta = sanitizeMetadata({
      password: "hunter2hunter2",
      newPassword: "x",
      refreshToken: "abc",
      accessToken: "abc",
      passwordHash: "$argon2id$...",
      email: "victim@example.com",
      authorization: "Bearer x",
      cookie: "rt=1",
      apiKey: "k",
      otpCode: "123456",
      reason: "bad_password",
    });
    expect(meta).toEqual({ reason: "bad_password" });
  });

  it("redacts secret-looking values under innocent keys", () => {
    const jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig";
    const hex = "a".repeat(64);
    expect(sanitizeMetadata({ note: jwt, other: hex, familyId: USER_ID })).toEqual({
      note: "[REDACTED]",
      other: "[REDACTED]",
      familyId: USER_ID,
    });
  });

  it("drops nested objects, arrays, functions and non-finite numbers", () => {
    const meta = sanitizeMetadata({
      nested: { password: "x" },
      list: ["a"],
      fn: () => 1,
      nan: Number.NaN,
      inf: Number.POSITIVE_INFINITY,
      ok: 1,
      flag: true,
      none: null,
    });
    expect(meta).toEqual({ ok: 1, flag: true, none: null });
  });

  it("ignores prototype-pollution and odd keys", () => {
    const evil = JSON.parse('{"__proto__": {"admin": true}, "constructor": "x", "a b": 1, "fine": "y"}');
    const meta = sanitizeMetadata(evil);
    expect(meta).toEqual({ constructor: "x", fine: "y" });
    expect(({} as Record<string, unknown>).admin).toBeUndefined();
  });

  it("caps metadata size (key count and string length)", () => {
    const many = Object.fromEntries(Array.from({ length: 50 }, (_, i) => [`k${i}`, "some words ".repeat(50)]));
    const meta = sanitizeMetadata(many)!;
    expect(Object.keys(meta)).toHaveLength(20);
    expect((meta.k0 as string).length).toBe(200);
  });

  it("omits metadata entirely when nothing survives sanitizing", () => {
    expect("metadata" in toAuditRecord({ event: AuditEvent.LOGOUT, metadata: { token: "x" } })).toBe(false);
    expect(sanitizeMetadata(["a"] as unknown as Record<string, unknown>)).toBeUndefined();
  });
});
