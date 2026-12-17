import argon2 from "argon2";
import { describe, expect, it } from "vitest";
import { COMMON_PASSWORDS } from "../src/lib/commonPasswords.js";
import { createDummyHash, hashPassword, verifyPassword } from "../src/lib/password.js";
import { checkPasswordPolicy, normalizePassword, passwordLength } from "../src/lib/passwordPolicy.js";

describe("password policy: length", () => {
  it.each([
    ["11 chars", "k9#vT2!qLw8", "too_short"],
    ["12 chars", "k9#vT2!qLw8z", null],
    ["128 chars", "k9#vT2!q".repeat(16), null],
    ["129 chars", `${"k9#vT2!q".repeat(16)}x`, "too_long"],
    ["empty", "", "too_short"],
  ])("%s", (_name, pw, expected) => {
    expect(checkPasswordPolicy(pw)).toBe(expected);
  });

  it("counts code points, not UTF-16 units (emoji count as one)", () => {
    const six = "🔒🌵🚀🎲🧩🦊";
    expect(passwordLength(six + six)).toBe(12);
    expect(checkPasswordPolicy(six + six)).toBeNull();
    expect(checkPasswordPolicy((six + six).slice(0, -2))).toBe("too_short"); // 11 emoji = 22 UTF-16 units
  });

  it("NFC-normalizes so composed and decomposed accents are the same password", () => {
    expect(normalizePassword("caf\u0065\u0301-Orchard-99")).toBe(normalizePassword("caf\u00e9-Orchard-99"));
  });
});

describe("password policy: common passwords", () => {
  it.each(["password1234", "PassWord1234", "QWERTYUIOP123", "1q2w3e4r5t6y", "123456789012", "iloveyou2026", "secure-auth-api"])(
    "rejects %s (any case)",
    (pw) => {
      expect(checkPasswordPolicy(pw)).toBe("too_common");
    },
  );

  it("rejects a single repeated character of any kind", () => {
    expect(checkPasswordPolicy("............")).toBe("too_common");
    expect(checkPasswordPolicy("🔒".repeat(12))).toBe("too_common");
  });

  it("accepts a long, unusual passphrase", () => {
    expect(checkPasswordPolicy("tidal-marble-fig-orchard-47")).toBeNull();
  });

  it("the list only holds lower-case entries of 12+ characters", () => {
    expect(COMMON_PASSWORDS.size).toBeGreaterThan(500); // sanity floor only; the real count is in SECURITY.md
    for (const p of COMMON_PASSWORDS) {
      expect([...p].length).toBeGreaterThanOrEqual(12);
      expect(p).toBe(p.toLowerCase());
    }
  });
});

describe("argon2id hashing", () => {
  it("does not truncate at NUL bytes (unlike some bcrypt bindings)", async () => {
    const hash = await hashPassword("k9#vT2!qLw8z\u0000suffix");
    expect(await verifyPassword(hash, "k9#vT2!qLw8z")).toBe(false);
    expect(await verifyPassword(hash, "k9#vT2!qLw8z\u0000suffix")).toBe(true);
  });

  it("verifyPassword returns false (never throws) for a malformed stored hash", async () => {
    expect(await verifyPassword("not-a-hash", "whatever-password")).toBe(false);
  });

  it("the dummy hash has exactly the same argon2id parameters as a real hash", async () => {
    const params = (h: string) => h.split("$").slice(1, 4).join("$"); // argon2id$v=19$m=..,t=..,p=..
    const dummy = await createDummyHash();
    const real = await hashPassword("tidal-marble-fig-orchard-47");
    expect(params(dummy)).toBe(params(real));
    expect(params(dummy)).toBe("argon2id$v=19$m=19456,t=2,p=1");
    expect(argon2.needsRehash(dummy, { memoryCost: 19_456, timeCost: 2, parallelism: 1 })).toBe(false);
  });
});
