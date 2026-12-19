import { describe, expect, it } from "vitest";
import { Writable } from "node:stream";
import { pino } from "pino";
import { REDACT_PATHS } from "../src/lib/logger.js";

function capture() {
  const lines: string[] = [];
  const stream = new Writable({
    write(chunk, _enc, cb) {
      lines.push(chunk.toString());
      cb();
    },
  });
  const log = pino({ level: "info", redact: { paths: REDACT_PATHS, censor: "[REDACTED]" } }, stream);
  return { log, lines };
}

describe("logger redaction", () => {
  it("never writes credentials or personal data", () => {
    const { log, lines } = capture();
    log.info(
      {
        req: { headers: { authorization: "Bearer abc.def.ghi", cookie: "rt=secret-refresh" } },
        body: { email: "victim@example.com", password: "hunter2hunter2", token: "reset-123" },
        mail: { apiKey: "key-in-config", headers: { "api-key": "key-in-header" } },
        env: { MAIL_API_KEY: "key-in-env" },
      },
      "test",
    );
    const out = lines.join("");
    for (const secret of ["abc.def.ghi", "secret-refresh", "victim@example.com", "hunter2hunter2", "reset-123", "key-in-config", "key-in-header", "key-in-env"]) {
      expect(out).not.toContain(secret);
    }
    expect(out).toContain("[REDACTED]");
  });
});
