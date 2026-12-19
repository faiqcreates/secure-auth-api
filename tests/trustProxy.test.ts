import { describe, expect, it } from "vitest";
import request from "supertest";
import { buildTestApp } from "./helpers.js";

const limited = { RATE_LIMIT_MAX: "2", RATE_LIMIT_WINDOW_MS: "60000" };

describe("trust proxy and rate limiting", () => {
  it("TRUST_PROXY=0: a spoofed X-Forwarded-For cannot dodge the rate limit", async () => {
    const app = buildTestApp({ ...limited, TRUST_PROXY: "0" });
    const statuses: number[] = [];
    for (const fakeIp of ["1.1.1.1", "2.2.2.2", "3.3.3.3"]) {
      const res = await request(app).get("/api/v1/nope").set("X-Forwarded-For", fakeIp);
      statuses.push(res.status);
    }
    // All three come from the same real socket address, so the third is blocked.
    expect(statuses).toEqual([404, 404, 429]);
  });

  it("TRUST_PROXY=1: client IPs set by the proxy get separate buckets", async () => {
    const app = buildTestApp({ ...limited, TRUST_PROXY: "1" });
    for (const clientIp of ["1.1.1.1", "2.2.2.2", "3.3.3.3"]) {
      const res = await request(app).get("/api/v1/nope").set("X-Forwarded-For", clientIp);
      expect(res.status).toBe(404);
    }
  });

  it("TRUST_PROXY=1: extra spoofed hops on the left are ignored", async () => {
    const app = buildTestApp({ ...limited, TRUST_PROXY: "1" });
    // The attacker prepends fake IPs; only the right-most entry (added by our proxy) counts.
    const statuses: number[] = [];
    for (const fake of ["9.9.9.1", "9.9.9.2", "9.9.9.3"]) {
      const res = await request(app)
        .get("/api/v1/nope")
        .set("X-Forwarded-For", `${fake}, 5.5.5.5`);
      statuses.push(res.status);
    }
    expect(statuses).toEqual([404, 404, 429]);
  });

  it("the health check is never rate limited (a 429 would make the host restart the server)", async () => {
    const app = buildTestApp({ RATE_LIMIT_MAX: "1", RATE_LIMIT_WINDOW_MS: "60000" });
    for (let i = 0; i < 5; i++) expect((await request(app).get("/api/v1/health")).status).toBe(200);
    expect((await request(app).get("/api/v1/nope")).status).toBe(404);
    expect((await request(app).get("/api/v1/nope")).status).toBe(429);
  });

  it("429 response is generic and carries rate-limit headers", async () => {
    const app = buildTestApp({ RATE_LIMIT_MAX: "1", RATE_LIMIT_WINDOW_MS: "60000" });
    await request(app).get("/api/v1/nope");
    const res = await request(app).get("/api/v1/nope");
    expect(res.status).toBe(429);
    expect(res.body).toEqual({ error: "Too many requests" });
    expect(res.headers["ratelimit-policy"]).toBeDefined();
  });
});
