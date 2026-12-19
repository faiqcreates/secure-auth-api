import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { createServer, type AddressInfo, type Server } from "node:net";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const SERVER = fileURLToPath(new URL("../src/server.ts", import.meta.url));

/** Valid production config with placeholders. The DB URL points nowhere; start-up opens no connection. */
const prodEnv = (overrides: Record<string, string | undefined> = {}) => ({
  PATH: process.env.PATH,
  SystemRoot: process.env.SystemRoot,
  NODE_ENV: "production",
  DATABASE_URL: "postgresql://u:p@127.0.0.1:1/db?sslmode=require",
  JWT_SECRET: randomBytes(32).toString("base64url"),
  APP_BASE_URL: "https://app.example",
  CORS_ORIGINS: "https://app.example",
  TRUST_PROXY: "1",
  MAIL_API_KEY: "placeholder-not-a-real-key",
  MAIL_FROM: "no-reply@app.example",
  ...overrides,
});

/** Starts the real server.ts. Resolves when it logs that it is listening, or when it exits. */
async function start(env: Record<string, string | undefined>) {
  const child = spawn(process.execPath, ["--import", "tsx", SERVER], { env, stdio: ["ignore", "pipe", "pipe"] });
  let output = "";
  const exited = new Promise<number | null>((resolve) => child.once("close", resolve));
  const listening = new Promise<"listening">((resolve) => {
    const onData = (chunk: Buffer) => {
      output += chunk.toString();
      if (output.includes("server listening")) resolve("listening");
    };
    child.stdout.on("data", onData);
    child.stderr.on("data", onData);
  });
  const result = await Promise.race([listening, exited]);
  const stop = async () => {
    child.kill();
    await exited;
  };
  return { result, output: () => output, stop };
}

/** Holds a free port on every interface. */
const occupyPort = () =>
  new Promise<Server>((resolve) => {
    const s = createServer().listen(0, "0.0.0.0", () => resolve(s));
  });
const portOf = (s: Server) => String((s.address() as AddressInfo).port);
const release = (s: Server) => new Promise<void>((resolve) => s.close(() => resolve()));

describe("server start-up in production", () => {
  it("reads PORT, binds 0.0.0.0 and answers the health check", async () => {
    const probe = await occupyPort();
    const port = portOf(probe);
    await release(probe);
    const server = await start(prodEnv({ PORT: port }));
    try {
      expect(server.result, server.output()).toBe("listening");
      expect(server.output()).toContain(`"host":"0.0.0.0","port":${port}`);
      const res = await fetch(`http://127.0.0.1:${port}/api/v1/health`);
      expect(res.status).toBe(200);
      expect(await res.json()).toEqual({ status: "ok" });
    } finally {
      await server.stop();
    }
  }, 40_000);

  it.each(["MAIL_API_KEY", "MAIL_FROM", "TRUST_PROXY", "CORS_ORIGINS"])(
    "exits 1 without %s, naming the key",
    async (key) => {
      const server = await start(prodEnv({ [key]: undefined }));
      try {
        expect(server.result).toBe(1);
        expect(server.output()).toContain(`${key}: `);
      } finally {
        await server.stop();
      }
    },
    40_000,
  );

  it("exits 1 when the port is already taken", async () => {
    const taken = await occupyPort();
    const server = await start(prodEnv({ PORT: portOf(taken) }));
    try {
      expect(server.result).toBe(1);
      expect(server.output()).toContain("EADDRINUSE");
    } finally {
      await server.stop();
      await release(taken);
    }
  }, 40_000);
});
