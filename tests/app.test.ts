import { describe, expect, it } from "vitest";
import request from "supertest";
import { ALLOWED_ORIGIN, buildTestApp } from "./helpers.js";

const app = buildTestApp();

describe("health and routing", () => {
  it("GET /api/v1/health returns ok", async () => {
    const res = await request(app).get("/api/v1/health");
    expect(res.status).toBe(200);
    expect(res.body).toEqual({ status: "ok" });
  });

  it("unknown routes return a generic 404", async () => {
    const res = await request(app).get("/api/v1/does-not-exist");
    expect(res.status).toBe(404);
    expect(res.body).toEqual({ error: "Not found" });
  });

  it("does not reveal the framework", async () => {
    const res = await request(app).get("/api/v1/health");
    expect(res.headers["x-powered-by"]).toBeUndefined();
  });
});

describe("security headers (helmet)", () => {
  it("sets the core hardening headers", async () => {
    const res = await request(app).get("/api/v1/health");
    expect(res.headers["content-security-policy"]).toBeDefined();
    expect(res.headers["x-content-type-options"]).toBe("nosniff");
    expect(res.headers["strict-transport-security"]).toBeDefined();
    expect(res.headers["x-frame-options"]).toBe("SAMEORIGIN");
  });
});

describe("body parsing (malicious input)", () => {
  it("rejects malformed JSON with a generic 400 and no parser details", async () => {
    const res = await request(app)
      .post("/api/v1/health")
      .set("Content-Type", "application/json")
      .send('{"a":');
    expect(res.status).toBe(400);
    expect(res.body).toEqual({ error: "Malformed request body" });
    expect(JSON.stringify(res.body)).not.toMatch(/Unexpected|position|SyntaxError/i);
  });

  it("rejects bodies over 10kb with 413", async () => {
    const res = await request(app)
      .post("/api/v1/health")
      .set("Content-Type", "application/json")
      .send(JSON.stringify({ blob: "x".repeat(11 * 1024) }));
    expect(res.status).toBe(413);
    expect(res.body).toEqual({ error: "Request body too large" });
  });

  it("rejects non-object JSON roots (strict mode)", async () => {
    const res = await request(app)
      .post("/api/v1/health")
      .set("Content-Type", "application/json")
      .send('"just a string"');
    expect(res.status).toBe(400);
  });
});

describe("CORS allowlist", () => {
  it("allows a listed origin with credentials", async () => {
    const res = await request(app).get("/api/v1/health").set("Origin", ALLOWED_ORIGIN);
    expect(res.headers["access-control-allow-origin"]).toBe(ALLOWED_ORIGIN);
    expect(res.headers["access-control-allow-credentials"]).toBe("true");
  });

  it("gives an unlisted origin no CORS headers", async () => {
    const res = await request(app).get("/api/v1/health").set("Origin", "https://evil.example");
    expect(res.headers["access-control-allow-origin"]).toBeUndefined();
  });

  it("does not treat a look-alike origin as allowed", async () => {
    const res = await request(app)
      .get("/api/v1/health")
      .set("Origin", `${ALLOWED_ORIGIN}.evil.example`);
    expect(res.headers["access-control-allow-origin"]).toBeUndefined();
  });

  it("does not echo the literal 'null' origin", async () => {
    const res = await request(app).get("/api/v1/health").set("Origin", "null");
    expect(res.headers["access-control-allow-origin"]).toBeUndefined();
  });
});
