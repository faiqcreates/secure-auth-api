import { randomBytes } from "node:crypto";
import { SignJWT } from "jose";
import request from "supertest";
import { describe, expect, it, vi } from "vitest";
import { createAccessTokenService } from "../src/lib/jwt.js";
import { generateOpaqueToken, readRefreshCookie } from "../src/lib/tokens.js";
import { createAuthenticate } from "../src/middleware/authenticate.js";
import { createAuthService } from "../src/modules/auth/auth.service.js";
import { createUsersService } from "../src/modules/users/users.service.js";
import { createFakeAudit, createFakeDb } from "./fakes.js";
import { ALLOWED_ORIGIN, buildTestApp, buildTestEnv, TEST_JWT_SECRET } from "./helpers.js";

const GOOD_PW = "tidal-marble-fig-orchard-47";
const EMAIL = "alice@example.com";
const REFRESH = "/api/v1/auth/refresh";
const LOGOUT = "/api/v1/auth/logout";
const ME = "/api/v1/users/me";

function setup(envOverrides: Record<string, string> = {}) {
  const env = buildTestEnv(envOverrides);
  const fake = createFakeDb();
  const { audit, entries } = createFakeAudit();
  const tokens = createAccessTokenService({ secret: TEST_JWT_SECRET, issuer: env.JWT_ISSUER, audience: env.JWT_AUDIENCE });
  const authService = createAuthService({
    db: fake.db,
    audit,
    tokens,
    dummyHash: "dummy",
    lockoutThreshold: env.LOCKOUT_THRESHOLD,
    lockoutMinutes: env.LOCKOUT_MINUTES,
    refreshTtlDays: env.REFRESH_TOKEN_TTL_DAYS,
    hashPassword: async (pw) => `hash(${pw})`,
    verifyPassword: async (h, pw) => h === `hash(${pw})`,
  });
  const refresh = vi.spyOn(authService, "refresh");
  const logout = vi.spyOn(authService, "logout");
  const app = buildTestApp(envOverrides, {
    authService,
    authenticate: createAuthenticate(tokens, fake.usersById),
    usersService: createUsersService(fake.usersById),
  });
  const live = () => fake.refreshTokens.filter((r) => r.revokedAt === null);
  return { ...fake, app, env, entries, tokens, refresh, logout, live };
}

function cookieValue(res: request.Response): string | null {
  const set = res.headers["set-cookie"] as unknown as string[] | undefined;
  return set ? readRefreshCookie(set[0]!.split(";")[0]) : null;
}

async function loggedIn(envOverrides: Record<string, string> = {}) {
  const t = setup(envOverrides);
  await request(t.app).post("/api/v1/auth/register").send({ email: EMAIL, password: GOOD_PW });
  const res = await request(t.app).post("/api/v1/auth/login").send({ email: EMAIL, password: GOOD_PW });
  return { ...t, cookie: cookieValue(res)!, accessToken: res.body.accessToken as string };
}

const post = (t: { app: ReturnType<typeof buildTestApp> }, path: string, cookie?: string, origin: string | null = ALLOWED_ORIGIN) => {
  let r = request(t.app).post(path);
  if (origin !== null) r = r.set("Origin", origin);
  if (cookie !== undefined) r = r.set("Cookie", cookie);
  return r;
};

describe("POST /auth/refresh", () => {
  it("rotates: 200, a new access token, and a new hardened cookie", async () => {
    const t = await loggedIn();
    const res = await post(t, REFRESH, `refresh_token=${t.cookie}`);
    expect(res.status).toBe(200);
    expect(res.headers["cache-control"]).toBe("no-store");
    expect(res.body).toEqual({ accessToken: expect.any(String), tokenType: "Bearer", expiresIn: 600 });
    const set = (res.headers["set-cookie"] as unknown as string[])[0]!;
    expect(set).toMatch(/HttpOnly/);
    expect(set).toMatch(/Secure/);
    expect(set).toMatch(/SameSite=Strict/);
    expect(set).toMatch(/Path=\/api\/v1\/auth/);
    const next = cookieValue(res);
    expect(next).not.toBeNull();
    expect(next).not.toBe(t.cookie);
    expect(JSON.stringify(res.body)).not.toContain(next!);
  });

  it("the old cookie fails after rotation, and its replay kills the new one too", async () => {
    const t = await loggedIn();
    const first = await post(t, REFRESH, `refresh_token=${t.cookie}`);
    const replay = await post(t, REFRESH, `refresh_token=${t.cookie}`);
    expect(replay.status).toBe(401);
    expect((await post(t, REFRESH, `refresh_token=${cookieValue(first)}`)).status).toBe(401);
  });

  it("concurrent refresh with the same cookie: exactly one 200", async () => {
    const t = await loggedIn();
    const res = await Promise.all([post(t, REFRESH, `refresh_token=${t.cookie}`), post(t, REFRESH, `refresh_token=${t.cookie}`)]);
    expect(res.map((r) => r.status).sort()).toEqual([200, 401]);
  });

  it("missing, unknown, expired-format, tampered and duplicate cookies all give the same generic 401", async () => {
    const t = await loggedIn();
    const flipped = (t.cookie[0] === "A" ? "B" : "A") + t.cookie.slice(1);
    const cases: (string | undefined)[] = [
      undefined, // no cookie at all
      "",
      "refresh_token=",
      `refresh_token=${generateOpaqueToken()}`, // well-formed but unknown
      `refresh_token=${flipped}`, // one character tampered
      `refresh_token=${t.cookie}x`, // too long
      `refresh_token=${t.cookie.slice(0, 42)}`, // too short
      "refresh_token=' OR 1=1 --",
      "refresh_token=%00%0d%0aSet-Cookie:%20x=1",
      `refresh_token=${"A".repeat(5000)}`,
      `refresh_token=${t.cookie}; refresh_token=${generateOpaqueToken()}`, // cookie tossing
      `other=${t.cookie}`, // right value, wrong name
    ];
    const shapes = [];
    for (const c of cases) {
      const r = await post(t, REFRESH, c);
      shapes.push({ status: r.status, body: r.body, cache: r.headers["cache-control"] });
      expect(r.headers["set-cookie"]?.[0]).toMatch(/^refresh_token=;.*Expires=Thu, 01 Jan 1970/);
    }
    for (const s of shapes) expect(s).toEqual({ status: 401, body: { error: "Invalid session" }, cache: "no-store" });
    // The real session survived every bad attempt (no reuse was triggered).
    expect((await post(t, REFRESH, `refresh_token=${t.cookie}`)).status).toBe(200);
  });

  it("a transaction that cannot start looks exactly like an unknown token and leaks nothing", async () => {
    const t = await loggedIn();
    const shape = (r: request.Response) => ({ status: r.status, text: r.text, setCookie: r.headers["set-cookie"], cache: r.headers["cache-control"] });
    const unknown = shape(await post(t, REFRESH, `refresh_token=${generateOpaqueToken()}`));
    vi.spyOn(t.db, "$transaction").mockRejectedValueOnce(
      Object.assign(new Error("Transaction API error: Unable to start a transaction in the given time."), { code: "P2028" }),
    );
    const res = await post(t, REFRESH, `refresh_token=${t.cookie}`);
    expect(shape(res)).toEqual(unknown);
    expect(res.status).toBe(401);
    expect(res.body).toEqual({ error: "Invalid session" });
    expect(JSON.stringify([res.text, res.headers])).not.toMatch(/prisma|transaction|P2028/i);
  });

  it("malformed cookies never reach the service", async () => {
    const t = await loggedIn();
    await post(t, REFRESH, "refresh_token=not-a-token");
    await post(t, REFRESH);
    expect(t.refresh).not.toHaveBeenCalled();
  });

  it("rejects a body (no client-chosen user, family or token)", async () => {
    const t = await loggedIn();
    for (const body of [{ userId: t.users.get(EMAIL)!.id }, { refreshToken: t.cookie }, [1]]) {
      const r = await post(t, REFRESH, `refresh_token=${t.cookie}`).send(body as object);
      expect(r.status).toBe(400);
    }
    const proto = await post(t, REFRESH, `refresh_token=${t.cookie}`)
      .set("Content-Type", "application/json")
      .send('{"__proto__":{"admin":true}}');
    expect(proto.status).toBe(400);
    expect(({} as Record<string, unknown>).admin).toBeUndefined();
    expect(t.refresh).not.toHaveBeenCalled();
  });
});

describe("Origin check on cookie routes", () => {
  const bad: [string, string | null][] = [
    ["missing Origin", null],
    ["foreign origin", "https://evil.example"],
    ["look-alike origin", `${ALLOWED_ORIGIN}.evil.example`],
    ["origin with a path", `${ALLOWED_ORIGIN}/`],
    ["null origin", "null"],
    ["scheme swap", ALLOWED_ORIGIN.replace("http:", "https:")],
  ];
  for (const path of [REFRESH, LOGOUT]) {
    it.each(bad)(`${path}: %s gives 403 and never touches the session`, async (_n, origin) => {
      const t = await loggedIn();
      const r = await post(t, path, `refresh_token=${t.cookie}`, origin);
      expect(r.status).toBe(403);
      expect(r.body).toEqual({ error: "Forbidden" });
      expect(t.refresh).not.toHaveBeenCalled();
      expect(t.logout).not.toHaveBeenCalled();
      expect(t.live()).toHaveLength(1);
    });
  }
});

describe("POST /auth/logout", () => {
  it("204, clears the cookie, revokes the session family", async () => {
    const t = await loggedIn();
    const r1 = await post(t, REFRESH, `refresh_token=${t.cookie}`);
    const current = cookieValue(r1)!;
    const res = await post(t, LOGOUT, `refresh_token=${current}`);
    expect(res.status).toBe(204);
    expect(res.text).toBe("");
    expect(res.headers["cache-control"]).toBe("no-store");
    const set = (res.headers["set-cookie"] as unknown as string[])[0]!;
    expect(set).toMatch(/^refresh_token=;/);
    expect(set).toMatch(/Path=\/api\/v1\/auth/);
    expect(set).toMatch(/HttpOnly/);
    expect(t.live()).toEqual([]);
    expect((await post(t, REFRESH, `refresh_token=${current}`)).status).toBe(401);
  });

  it("is idempotent: identical responses for a valid, repeated, unknown, malformed or missing cookie", async () => {
    const t = await loggedIn();
    const shape = (r: request.Response) => ({ status: r.status, text: r.text, setCookie: r.headers["set-cookie"], names: Object.keys(r.headers).filter((h) => !["date", "etag", "ratelimit", "ratelimit-policy"].includes(h)).sort() });
    const first = shape(await post(t, LOGOUT, `refresh_token=${t.cookie}`));
    const again = shape(await post(t, LOGOUT, `refresh_token=${t.cookie}`));
    const unknown = shape(await post(t, LOGOUT, `refresh_token=${generateOpaqueToken()}`));
    const junk = shape(await post(t, LOGOUT, "refresh_token=<script>"));
    const none = shape(await post(t, LOGOUT));
    for (const s of [again, unknown, junk, none]) expect(s).toEqual(first);
    expect(first.status).toBe(204);
  });

  it("writes one LOGOUT audit event without secrets", async () => {
    const t = await loggedIn();
    await post(t, LOGOUT, `refresh_token=${t.cookie}`);
    const logouts = t.entries.filter((e) => e.event === "LOGOUT");
    expect(logouts).toHaveLength(1);
    expect(JSON.stringify(logouts)).not.toContain(t.cookie);
  });
});

describe("rate limits on refresh and logout", () => {
  for (const path of [REFRESH, LOGOUT]) {
    it(`${path}: per-IP limit returns 429`, async () => {
      const t = await loggedIn({ AUTH_RATE_LIMIT_IP_MAX: "2", AUTH_RATE_LIMIT_EMAIL_MAX: "100" });
      await post(t, path, `refresh_token=${generateOpaqueToken()}`);
      await post(t, path, `refresh_token=${generateOpaqueToken()}`);
      const res = await post(t, path, `refresh_token=${t.cookie}`);
      expect(res.status).toBe(429);
      expect(res.body).toEqual({ error: "Too many requests" });
      expect(t.live()).toHaveLength(1); // the limited request did nothing
    });
  }
});

describe("GET /users/me", () => {
  const get = (t: { app: ReturnType<typeof buildTestApp> }, auth?: string) => {
    const r = request(t.app).get(ME);
    return auth === undefined ? r : r.set("Authorization", auth);
  };

  it("returns only safe fields for a valid token", async () => {
    const t = await loggedIn();
    const res = await get(t, `Bearer ${t.accessToken}`);
    expect(res.status).toBe(200);
    expect(res.headers["cache-control"]).toBe("no-store");
    expect(Object.keys(res.body.user).sort()).toEqual(["createdAt", "email", "emailVerifiedAt", "id", "role"]);
    // Verified: since step 5 only verified accounts can log in.
    expect(res.body.user).toMatchObject({ email: EMAIL, role: "USER", emailVerifiedAt: expect.any(String) });
  });

  it("never leaks the password hash, lockout state or refresh token data", async () => {
    const t = await loggedIn();
    const res = await get(t, `Bearer ${t.accessToken}`);
    const text = res.text;
    const u = t.users.get(EMAIL)!;
    expect(text).not.toContain(u.passwordHash);
    expect(text).not.toMatch(/passwordHash|failedLoginCount|lockedUntil|passwordChangedAt|tokenHash|familyId|refresh/i);
    for (const r of t.refreshTokens) expect(text).not.toContain(r.tokenHash);
    expect(text).not.toContain(t.cookie);
  });

  const unauthorized = (res: request.Response) => {
    expect(res.status).toBe(401);
    expect(res.body).toEqual({ error: "Unauthorized" });
    expect(res.headers["www-authenticate"]).toBe("Bearer");
  };

  it("401 without a token", async () => {
    unauthorized(await get(await loggedIn()));
  });

  it.each([
    ["empty", ""],
    ["wrong scheme", "Basic dXNlcjpwYXNz"],
    ["bearer lower-case with junk", "bearer abc"],
    ["not a JWT", "Bearer not-a-jwt"],
    ["two tokens", "Bearer a.b.c d.e.f"],
    ["oversized", `Bearer ${"a".repeat(3000)}.b.c`],
    ["SQL-ish", "Bearer ' OR 1=1 --"],
  ])("401 with a malformed header (%s)", async (_n, header) => {
    unauthorized(await get(await loggedIn(), header));
  });

  it("401 with a tampered, wrongly signed, alg:none or expired token", async () => {
    const t = await loggedIn();
    const [h, p, s] = t.accessToken.split(".");
    const sub = t.users.get(EMAIL)!.id;
    const forgedPayload = Buffer.from(JSON.stringify({ ...JSON.parse(Buffer.from(p!, "base64url").toString()), sub: "00000000-0000-4000-8000-000000000000" })).toString("base64url");
    const otherKey = new TextEncoder().encode(randomBytes(32).toString("base64url"));
    const ourKey = new TextEncoder().encode(TEST_JWT_SECRET);
    const base = () => new SignJWT({}).setSubject(sub).setIssuer(t.env.JWT_ISSUER).setAudience(t.env.JWT_AUDIENCE).setJti("j");
    const none = `${Buffer.from(JSON.stringify({ alg: "none", typ: "JWT" })).toString("base64url")}.${p}.`;
    const tokens = [
      `${h}.${forgedPayload}.${s}`, // payload changed, signature kept
      `${h}.${p}.${s!.slice(0, -2)}AA`, // signature tampered
      none,
      await base().setProtectedHeader({ alg: "HS256", typ: "JWT" }).setIssuedAt().setExpirationTime("10m").sign(otherKey),
      await base().setProtectedHeader({ alg: "HS256", typ: "JWT" }).setIssuedAt(Math.floor(Date.now() / 1000) - 3600).setExpirationTime(Math.floor(Date.now() / 1000) - 60).sign(ourKey),
      await new SignJWT({}).setProtectedHeader({ alg: "HS256", typ: "JWT" }).setSubject(sub).setIssuer("evil").setAudience(t.env.JWT_AUDIENCE).setJti("j").setIssuedAt().setExpirationTime("10m").sign(ourKey),
    ];
    for (const tok of tokens) unauthorized(await get(t, `Bearer ${tok}`));
  });

  it("401 for a token issued before passwordChangedAt", async () => {
    const t = await loggedIn();
    const u = t.users.get(EMAIL)!;
    u.passwordChangedAt = new Date(Date.now() + 5_000); // the password changed after this token was issued
    unauthorized(await get(t, `Bearer ${t.accessToken}`));
  });

  it("a token issued after the password change is accepted", async () => {
    const t = await loggedIn();
    t.users.get(EMAIL)!.passwordChangedAt = new Date(Date.now() - 60_000);
    expect((await get(t, `Bearer ${t.accessToken}`)).status).toBe(200);
  });

  it("401 when the user no longer exists", async () => {
    const t = await loggedIn();
    t.users.delete(EMAIL);
    unauthorized(await get(t, `Bearer ${t.accessToken}`));
  });

  it("ignores a user id in the query string", async () => {
    const t = await loggedIn();
    await request(t.app).post("/api/v1/auth/register").send({ email: "bob@example.com", password: GOOD_PW });
    const bob = t.users.get("bob@example.com")!.id;
    const res = await request(t.app).get(`${ME}?id=${bob}&userId=${bob}`).set("Authorization", `Bearer ${t.accessToken}`);
    expect(res.body.user.email).toBe(EMAIL);
  });

  it("the refresh cookie is not accepted in place of a bearer token", async () => {
    const t = await loggedIn();
    unauthorized(await request(t.app).get(ME).set("Cookie", `refresh_token=${t.cookie}`));
  });
});

describe("readRefreshCookie", () => {
  it("only accepts exactly one well-formed refresh_token", () => {
    const tok = generateOpaqueToken();
    expect(readRefreshCookie(`a=1; refresh_token=${tok}; b=2`)).toBe(tok);
    expect(readRefreshCookie(`refresh_token=${tok}; refresh_token=${tok}`)).toBeNull();
    expect(readRefreshCookie(`refresh_token="${tok}"`)).toBeNull();
    expect(readRefreshCookie(`xrefresh_token=${tok}`)).toBeNull();
    expect(readRefreshCookie(undefined)).toBeNull();
    expect(readRefreshCookie(`a=${"x".repeat(9000)}; refresh_token=${tok}`)).toBeNull();
  });
});
