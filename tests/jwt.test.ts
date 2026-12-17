import { randomBytes } from "node:crypto";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { describe, expect, it } from "vitest";
import { createAccessTokenService, InvalidTokenError, issuedBeforePasswordChange } from "../src/lib/jwt.js";

const SECRET = randomBytes(32).toString("base64url");
const CONFIG = { secret: SECRET, issuer: "secure-auth-api", audience: "secure-auth-api-client" };
const KEY = new TextEncoder().encode(SECRET);
const USER_ID = "3f2b8c1e-5a4d-4e6f-9a1b-2c3d4e5f6a7b";
const svc = createAccessTokenService(CONFIG);

const b64 = (o: object) => Buffer.from(JSON.stringify(o)).toString("base64url");
const nowS = () => Math.floor(Date.now() / 1000);

function forged(overrides: { alg?: string; iss?: string; aud?: string; exp?: number; sub?: string; jti?: string | null } = {}) {
  const jwt = new SignJWT({})
    .setProtectedHeader({ alg: overrides.alg ?? "HS256", typ: "JWT" })
    .setSubject(overrides.sub ?? USER_ID)
    .setIssuer(overrides.iss ?? CONFIG.issuer)
    .setAudience(overrides.aud ?? CONFIG.audience)
    .setIssuedAt()
    .setExpirationTime(overrides.exp ?? nowS() + 600);
  if (overrides.jti !== null) jwt.setJti(overrides.jti ?? "11111111-1111-4111-8111-111111111111");
  return jwt.sign(KEY);
}

describe("access tokens", () => {
  it("round-trips a valid token with only sub, iss, aud, iat, iat_ms, exp and jti", async () => {
    const token = await svc.sign(USER_ID);
    const claims = await svc.verify(token);
    expect(claims.sub).toBe(USER_ID);
    expect(claims.exp - claims.iat).toBe(600);
    const payload = JSON.parse(Buffer.from(token.split(".")[1]!, "base64url").toString());
    expect(Object.keys(payload).sort()).toEqual(["aud", "exp", "iat", "iat_ms", "iss", "jti", "sub"]);
  });

  it('rejects alg "none"', async () => {
    const token = `${b64({ alg: "none", typ: "JWT" })}.${b64({ sub: USER_ID, iss: CONFIG.issuer, aud: CONFIG.audience, iat: nowS(), exp: nowS() + 600, jti: "x" })}.`;
    await expect(svc.verify(token)).rejects.toBeInstanceOf(InvalidTokenError);
  });

  it("rejects HS512 even when signed with the right secret (algorithm is pinned)", async () => {
    await expect(svc.verify(await forged({ alg: "HS512" }))).rejects.toBeInstanceOf(InvalidTokenError);
  });

  it("rejects an RS256 token (no algorithm confusion)", async () => {
    const { privateKey, publicKey } = await generateKeyPair("RS256");
    const token = await new SignJWT({ jwk: await exportJWK(publicKey) })
      .setProtectedHeader({ alg: "RS256" })
      .setSubject(USER_ID)
      .setIssuer(CONFIG.issuer)
      .setAudience(CONFIG.audience)
      .setIssuedAt()
      .setExpirationTime("10m")
      .setJti("x")
      .sign(privateKey);
    await expect(svc.verify(token)).rejects.toBeInstanceOf(InvalidTokenError);
  });

  it.each([
    ["wrong issuer", { iss: "evil-issuer" }],
    ["wrong audience", { aud: "other-api" }],
    ["expired", { exp: nowS() - 1 }],
    ["non-UUID subject", { sub: "1 OR 1=1" }],
    ["missing jti", { jti: null }],
  ])("rejects a token with %s", async (_name, overrides) => {
    await expect(svc.verify(await forged(overrides))).rejects.toBeInstanceOf(InvalidTokenError);
  });

  it("rejects a token signed with another secret", async () => {
    const other = createAccessTokenService({ ...CONFIG, secret: randomBytes(32).toString("base64url") });
    await expect(svc.verify(await other.sign(USER_ID))).rejects.toBeInstanceOf(InvalidTokenError);
  });

  it("rejects a tampered payload", async () => {
    const [h, , s] = (await svc.sign(USER_ID)).split(".");
    const evil = b64({ sub: "00000000-0000-4000-8000-000000000000", iss: CONFIG.issuer, aud: CONFIG.audience, iat: nowS(), exp: nowS() + 600, jti: "x" });
    await expect(svc.verify(`${h}.${evil}.${s}`)).rejects.toBeInstanceOf(InvalidTokenError);
  });

  it.each(["", "garbage", "a.b.c", "x".repeat(5000)])("rejects junk input %#", async (junk) => {
    await expect(svc.verify(junk)).rejects.toBeInstanceOf(InvalidTokenError);
  });
});

describe("issuedBeforePasswordChange (millisecond precision)", () => {
  const changed = new Date("2026-12-17T10:00:00.500Z");
  const at = changed.getTime();
  it("rejects a token issued before the change, even earlier in the same second", () => {
    expect(issuedBeforePasswordChange(at - 1000, changed)).toBe(true);
    expect(issuedBeforePasswordChange(at - 1, changed)).toBe(true);
  });
  it("accepts tokens issued at or after the change, even in the same second", () => {
    expect(issuedBeforePasswordChange(at, changed)).toBe(false);
    expect(issuedBeforePasswordChange(at + 1, changed)).toBe(false);
  });
});

describe("iat_ms claim", () => {
  const forge = (claims: Record<string, unknown>, iat: number) =>
    new SignJWT(claims)
      .setProtectedHeader({ alg: "HS256", typ: "JWT" })
      .setSubject(USER_ID)
      .setIssuer(CONFIG.issuer)
      .setAudience(CONFIG.audience)
      .setJti("j")
      .setIssuedAt(iat)
      .setExpirationTime(iat + 600)
      .sign(KEY);

  it("sign() sets iat_ms inside the iat second, and verify() returns it", async () => {
    const before = Date.now();
    const c = await svc.verify(await svc.sign(USER_ID));
    expect(c.issuedAtMs).toBeGreaterThanOrEqual(before);
    expect(Math.floor(c.issuedAtMs / 1000)).toBe(c.iat);
  });

  it("a token without iat_ms counts as issued at the start of its iat second", async () => {
    const iat = Math.floor(Date.now() / 1000);
    expect((await svc.verify(await forge({}, iat))).issuedAtMs).toBe(iat * 1000);
  });

  it.each([
    ["later than its iat second", (iat: number) => (iat + 5) * 1000],
    ["earlier than its iat second", (iat: number) => iat * 1000 - 1],
    ["a string", () => "9999999999999"],
    ["a fraction", (iat: number) => iat * 1000 + 0.5],
  ])("rejects an iat_ms %s", async (_n, value) => {
    const iat = Math.floor(Date.now() / 1000);
    await expect(svc.verify(await forge({ iat_ms: value(iat) }, iat))).rejects.toBeInstanceOf(InvalidTokenError);
  });
});
