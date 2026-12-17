import request from "supertest";
import { describe, expect, it } from "vitest";
import { ADMIN_USER_RATE_LIMIT } from "../src/modules/admin/admin.routes.js";
import { PUBLIC_USER_SELECT } from "../src/modules/users/users.service.js";
import { buildFullApp } from "./fullApp.js";

const USERS = "/api/v1/admin/users";
const SAFE_KEYS = ["createdAt", "email", "emailVerifiedAt", "id", "role"];
const bearer = (token: string) => ({ Authorization: `Bearer ${token}` });

describe("GET /admin/users: authentication (401)", () => {
  it("no token: 401 + WWW-Authenticate, no audit row, the service never runs", async () => {
    const t = buildFullApp();
    const res = await request(t.app).get(USERS);
    expect(res.status).toBe(401);
    expect(res.body).toEqual({ error: "Unauthorized" });
    expect(res.headers["www-authenticate"]).toBe("Bearer");
    expect(t.entries.filter((e) => e.event === "ROLE_DENIED")).toEqual([]);
    expect(t.listUsers).not.toHaveBeenCalled();
  });

  it.each([
    ["malformed header", "Bearer not-a-jwt"],
    ["wrong scheme", "Basic YWRtaW46YWRtaW4="],
    ["forged unsigned token", "Bearer eyJhbGciOiJub25lIn0.eyJzdWIiOiJ4Iiwicm9sZSI6IkFETUlOIn0."],
  ])("%s: 401", async (_name, header) => {
    const t = buildFullApp();
    const res = await request(t.app).get(USERS).set("Authorization", header);
    expect(res.status).toBe(401);
    expect(t.listUsers).not.toHaveBeenCalled();
  });

  it("a deleted user's token: 401", async () => {
    const t = buildFullApp();
    const admin = await t.login("root@example.com", "ADMIN");
    t.users.delete("root@example.com");
    expect((await request(t.app).get(USERS).set(bearer(admin.accessToken))).status).toBe(401);
  });
});

describe("GET /admin/users: authorization (403)", () => {
  it("a USER gets a generic 403 and exactly one ROLE_DENIED audit row without secrets", async () => {
    const t = buildFullApp();
    const user = await t.login("alice@example.com");
    const res = await request(t.app).get(USERS).set(bearer(user.accessToken)).set("User-Agent", "test-agent");
    expect(res.status).toBe(403);
    expect(res.body).toEqual({ error: "Forbidden" });
    expect(res.headers["cache-control"]).toBe("no-store");
    expect(t.listUsers).not.toHaveBeenCalled();

    const denied = t.entries.filter((e) => e.event === "ROLE_DENIED");
    expect(denied).toHaveLength(1);
    expect(denied[0]).toMatchObject({
      userId: user.id,
      userAgent: "test-agent",
      metadata: { requiredRole: "ADMIN", area: "/api/v1/admin", method: "GET" },
    });
    const json = JSON.stringify(denied);
    expect(json).not.toContain(user.accessToken);
    expect(json).not.toContain("alice@example.com");
  });

  it("unknown admin paths are gated too (403, not 404), so a USER cannot map admin routes", async () => {
    const t = buildFullApp();
    const user = await t.login("alice@example.com");
    for (const path of ["/api/v1/admin", "/api/v1/admin/", "/api/v1/admin/secret", "/api/v1/admin/users/../config"]) {
      expect((await request(t.app).get(path).set(bearer(user.accessToken))).status).toBe(403);
    }
  });

  it("a USER cannot claim ADMIN through the query, headers or body", async () => {
    const t = buildFullApp();
    const user = await t.login("alice@example.com");
    const attempts = [
      request(t.app).get(`${USERS}?role=ADMIN`),
      request(t.app).get(USERS).set("X-Role", "ADMIN").set("X-User-Role", "ADMIN").set("X-Forwarded-User", "admin"),
      request(t.app).get(USERS).set("Content-Type", "application/json").send({ role: "ADMIN", isAdmin: true }),
      request(t.app).get(`${USERS}?isAdmin=true&userId=${user.id}`),
    ];
    for (const attempt of attempts) {
      expect((await attempt.set(bearer(user.accessToken))).status).toBe(403);
    }
    expect(t.listUsers).not.toHaveBeenCalled();
  });

  it("a validly signed token with a role: ADMIN claim is still refused (the role comes from the DB)", async () => {
    const t = buildFullApp();
    const user = await t.login("alice@example.com");
    const forged = await t.signWithClaims(user.id, { role: "ADMIN", roles: ["ADMIN"], admin: true });
    const res = await request(t.app).get(USERS).set(bearer(forged));
    expect(res.status).toBe(403);
    expect(t.entries.filter((e) => e.event === "ROLE_DENIED")).toHaveLength(1);
  });

  it("a demoted admin is refused on the next request with the same token", async () => {
    const t = buildFullApp();
    const admin = await t.login("root@example.com", "ADMIN");
    expect((await request(t.app).get(USERS).set(bearer(admin.accessToken))).status).toBe(200);
    t.users.get("root@example.com")!.role = "USER";
    expect((await request(t.app).get(USERS).set(bearer(admin.accessToken))).status).toBe(403);
  });

  it("a promoted user is allowed on the next request (no stale role in the token)", async () => {
    const t = buildFullApp();
    const user = await t.login("alice@example.com");
    expect((await request(t.app).get(USERS).set(bearer(user.accessToken))).status).toBe(403);
    t.users.get("alice@example.com")!.role = "ADMIN";
    expect((await request(t.app).get(USERS).set(bearer(user.accessToken))).status).toBe(200);
  });

  it("the per-user limit caps a USER's denied attempts (and so their ROLE_DENIED rows)", async () => {
    const t = buildFullApp();
    const user = await t.login("alice@example.com");
    for (let i = 0; i < ADMIN_USER_RATE_LIMIT; i++) {
      expect((await request(t.app).get(USERS).set(bearer(user.accessToken))).status).toBe(403);
    }
    const res = await request(t.app).get(USERS).set(bearer(user.accessToken));
    expect(res.status).toBe(429);
    expect(t.entries.filter((e) => e.event === "ROLE_DENIED")).toHaveLength(ADMIN_USER_RATE_LIMIT);
  });
});

describe("GET /admin/users: ADMIN access", () => {
  it("200 with only safe fields: never a hash, lockout state or token data", async () => {
    const t = buildFullApp();
    const admin = await t.login("root@example.com", "ADMIN");
    await t.login("alice@example.com");
    // Lockout state exists on the row but must not be selected.
    t.users.get("alice@example.com")!.failedLoginCount = 3;

    const res = await request(t.app).get(USERS).set(bearer(admin.accessToken));
    expect(res.status).toBe(200);
    expect(res.headers["cache-control"]).toBe("no-store");
    expect(res.body.nextCursor).toBeNull();
    expect(res.body.users).toHaveLength(2);
    for (const u of res.body.users) expect(Object.keys(u).sort()).toEqual(SAFE_KEYS);
    expect(res.text).not.toMatch(/passwordHash|hash\(|failedLoginCount|lockedUntil|passwordChangedAt|tokenHash|refresh/i);
    expect(t.adminDb.user.findMany.mock.calls[0]![0].select).toEqual(PUBLIC_USER_SELECT);
    expect(t.entries.filter((e) => e.event === "ROLE_DENIED")).toEqual([]);
  });

  it("paginates with a cursor: no gaps, no duplicates, and nextCursor null on the last page", async () => {
    const t = buildFullApp();
    const admin = await t.login("root@example.com", "ADMIN");
    for (let i = 0; i < 4; i++) await t.login(`user${i}@example.com`);

    const seen: string[] = [];
    let cursor: string | null = null;
    let pages = 0;
    do {
      const url: string = cursor ? `${USERS}?limit=2&cursor=${cursor}` : `${USERS}?limit=2`;
      const res = await request(t.app).get(url).set(bearer(admin.accessToken));
      expect(res.status).toBe(200);
      expect(res.body.users.length).toBeLessThanOrEqual(2);
      seen.push(...res.body.users.map((u: { id: string }) => u.id));
      cursor = res.body.nextCursor;
      pages++;
    } while (cursor && pages < 10);

    expect(pages).toBe(3); // 5 users, 2 per page
    expect(new Set(seen).size).toBe(5);
    expect(seen.sort()).toEqual([...t.users.values()].map((u) => u.id).sort());
  });

  it("defaults to 20 per page and accepts the cap of 100", async () => {
    const t = buildFullApp();
    const admin = await t.login("root@example.com", "ADMIN");
    await request(t.app).get(USERS).set(bearer(admin.accessToken));
    await request(t.app).get(`${USERS}?limit=100`).set(bearer(admin.accessToken));
    const takes = t.adminDb.user.findMany.mock.calls.map((c) => c[0].take);
    expect(takes).toEqual([21, 101]); // one extra row to detect the next page
  });

  it.each([
    ["limit over the cap", "limit=101"],
    ["limit zero", "limit=0"],
    ["negative limit", "limit=-1"],
    ["exponent", "limit=1e2"],
    ["hex", "limit=0x10"],
    ["padded", "limit=%2010"],
    ["decimal", "limit=2.5"],
    ["huge", "limit=99999999999999999999"],
    ["SQL in limit", "limit=10;DROP%20TABLE%20%22User%22"],
    ["repeated limit (array)", "limit=1&limit=2"],
    ["non-UUID cursor", "cursor=abc"],
    ["SQL in cursor", "cursor=%27%20OR%201%3D1--"],
    ["unknown key: role", "role=USER"],
    ["unknown key: select", "select=passwordHash"],
    ["unknown key: include", "include=refreshTokens"],
    ["bracket injection", "where[passwordHash][contains]=a"],
    ["operator injection", "cursor[$ne]=x"],
    ["prototype key", "__proto__=x"],
  ])("rejects %s with a 400 that never echoes the input", async (_name, qs) => {
    const t = buildFullApp();
    const admin = await t.login("root@example.com", "ADMIN");
    const res = await request(t.app).get(`${USERS}?${qs}`).set(bearer(admin.accessToken));
    expect(res.status).toBe(400);
    expect(res.body.error).toBe("Invalid request");
    expect(res.text).not.toMatch(/DROP|passwordHash|refreshTokens|\$ne|__proto__|OR 1=1/);
    expect(t.listUsers).not.toHaveBeenCalled();
  });

  it("an unknown but well-formed cursor gives an empty page, not an error", async () => {
    const t = buildFullApp();
    const admin = await t.login("root@example.com", "ADMIN");
    const res = await request(t.app)
      .get(`${USERS}?cursor=00000000-0000-4000-8000-000000000000`)
      .set(bearer(admin.accessToken));
    expect(res.status).toBe(200);
    expect(res.body).toEqual({ users: [], nextCursor: null });
  });

  it("only GET is routed: POST, PUT, PATCH and DELETE on /admin/users never reach a handler", async () => {
    const t = buildFullApp();
    const admin = await t.login("root@example.com", "ADMIN");
    for (const method of ["post", "put", "patch", "delete"] as const) {
      const res = await request(t.app)[method](USERS).set(bearer(admin.accessToken)).send({ role: "ADMIN" });
      expect(res.status).toBe(404);
    }
    expect(t.listUsers).not.toHaveBeenCalled();
  });
});
