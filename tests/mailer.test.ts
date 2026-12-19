import { randomBytes } from "node:crypto";
import { pino } from "pino";
import { describe, expect, it, vi } from "vitest";
import {
  createBackground,
  createBrevoMailer,
  createMailer,
  createMockMailer,
  MailerConfigError,
  MailSendError,
  maskEmail,
} from "../src/lib/mailer.js";

const MSG = { to: "alice@example.com", subject: "Verify your email", text: "https://app.example/verify-email#token=abc" };

describe("mock mailer", () => {
  it("refuses to exist in production", () => {
    expect(() => createMockMailer("production")).toThrow(MailerConfigError);
  });

  it("in development prints the link, with a masked recipient", async () => {
    const out = vi.fn();
    await createMockMailer("development", out).send(MSG);
    expect(out).toHaveBeenCalledTimes(1);
    const line = out.mock.calls[0]![0] as string;
    expect(line).toContain(MSG.text);
    expect(line).toContain("a***@example.com");
    expect(line).not.toContain("alice@");
  });

  it("in test prints nothing", async () => {
    const out = vi.fn();
    await createMockMailer("test", out).send(MSG);
    expect(out).not.toHaveBeenCalled();
  });

  it.each([
    ["alice@example.com", "a***@example.com"],
    ["a@b.c", "a***@b.c"],
    ["no-at-sign", "***"],
    ["@example.com", "***"],
  ])("maskEmail(%s)", (input, masked) => {
    expect(maskEmail(input)).toBe(masked);
  });
});

describe("Brevo mailer", () => {
  const KEY = randomBytes(24).toString("base64url");
  const FROM = "no-reply@app.example";
  const reply = (status: number, body = "{}") => vi.fn<typeof fetch>(async () => new Response(body, { status }));
  const mailerWith = (fetchFn: typeof fetch, timeoutMs?: number) => createBrevoMailer({ apiKey: KEY, from: FROM, fetch: fetchFn, timeoutMs });
  const failure = (sending: Promise<void>): Promise<MailSendError> =>
    sending.then(
      () => {
        throw new Error("expected the send to fail");
      },
      (err: MailSendError) => err,
    );

  it("POSTs one JSON message to the fixed HTTPS URL and refuses redirects", async () => {
    const f = reply(201);
    await mailerWith(f).send(MSG);
    expect(f).toHaveBeenCalledTimes(1);
    const [url, init] = f.mock.calls[0]!;
    expect(url).toBe("https://api.brevo.com/v3/smtp/email");
    expect(init).toMatchObject({ method: "POST", redirect: "error", headers: { "api-key": KEY, "content-type": "application/json" } });
    expect(init!.signal).toBeInstanceOf(AbortSignal);
    expect(JSON.parse(init!.body as string)).toEqual({
      sender: { email: FROM },
      to: [{ email: MSG.to }],
      subject: MSG.subject,
      textContent: MSG.text,
    });
  });

  it("CRLF and quotes in a field stay data: no extra recipient, key or header", async () => {
    const f = reply(201);
    const to = 'a@example.com\r\nBcc: evil@example.com","cc":[{"email":"evil@example.com"}]';
    await mailerWith(f).send({ ...MSG, to });
    const init = f.mock.calls[0]![1]!;
    const body = JSON.parse(init.body as string);
    expect(Object.keys(body).sort()).toEqual(["sender", "subject", "textContent", "to"]);
    expect(body.to).toEqual([{ email: to }]);
    expect(Object.keys(init.headers!).sort()).toEqual(["accept", "api-key", "content-type"]);
  });

  it.each([400, 401, 429, 500])("HTTP %i becomes a safe code", async (status) => {
    const err = await failure(mailerWith(reply(status, `{"message":"${MSG.to} ${KEY}"}`)).send(MSG));
    expect(err).toBeInstanceOf(MailSendError);
    expect(err.code).toBe(`MAIL_HTTP_${status}`);
    expect(err.message).toBe("Email could not be sent");
  });

  it("network errors and timeouts become safe codes", async () => {
    const down = vi.fn<typeof fetch>(async () => {
      throw new TypeError("fetch failed");
    });
    expect((await failure(mailerWith(down).send(MSG))).code).toBe("MAIL_NETWORK");
    // Like the real fetch: never answers, rejects only when the signal aborts.
    const hang = vi.fn<typeof fetch>(
      (_url, init) => new Promise((_resolve, reject) => init!.signal!.addEventListener("abort", () => reject(init!.signal!.reason))),
    );
    expect((await failure(mailerWith(hang, 5).send(MSG))).code).toBe("MAIL_TIMEOUT");
  });

  it("a failed send is logged by code only: no key, address, token or provider reply", async () => {
    const line = await new Promise<string>((resolve) => {
      const logger = pino({ level: "trace" }, { write: resolve });
      const mailer = mailerWith(async () => {
        throw new Error(`${KEY} ${MSG.to} ${MSG.text}`);
      });
      createBackground(logger)(() => mailer.send(MSG));
    });
    expect(line).toContain("MAIL_NETWORK");
    for (const secret of [KEY, "alice", "token=abc"]) expect(line).not.toContain(secret);
  });
});

describe("createMailer", () => {
  it("production calls Brevo; development and test never touch the network", async () => {
    const f = vi.fn<typeof fetch>(async () => new Response(null, { status: 201 }));
    vi.stubGlobal("fetch", f);
    vi.spyOn(console, "log").mockImplementation(() => undefined);
    try {
      const mail = { MAIL_API_KEY: "placeholder-not-a-real-key", MAIL_FROM: "no-reply@app.example" };
      await createMailer({ NODE_ENV: "development", ...mail }).send(MSG);
      await createMailer({ NODE_ENV: "test", ...mail }).send(MSG);
      expect(f).not.toHaveBeenCalled();
      await createMailer({ NODE_ENV: "production", ...mail }).send(MSG);
      expect(f).toHaveBeenCalledTimes(1);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("refuses production without a key or a sender", () => {
    expect(() => createMailer({ NODE_ENV: "production", MAIL_API_KEY: undefined, MAIL_FROM: "a@b.example" })).toThrow(MailerConfigError);
    expect(() => createMailer({ NODE_ENV: "production", MAIL_API_KEY: "placeholder-not-a-real-key", MAIL_FROM: undefined })).toThrow(MailerConfigError);
  });
});

describe("background runner", () => {
  function capture() {
    const lines: string[] = [];
    const logger = pino({ level: "trace" }, { write: (s: string) => lines.push(s) });
    return { lines, background: createBackground(logger) };
  }

  it("returns before the task starts", async () => {
    const { background } = capture();
    const started = vi.fn();
    background(async () => started());
    expect(started).not.toHaveBeenCalled();
    await new Promise((r) => setImmediate(r));
    expect(started).toHaveBeenCalledTimes(1);
  });

  it("a failing task is logged by error name and code only, never its message", async () => {
    const { lines, background } = capture();
    const secret = randomBytes(32).toString("base64url");
    background(async () => {
      throw Object.assign(new Error(`SMTP rejected token ${secret} for alice@example.com`), { code: "EAUTH" });
    });
    await new Promise((r) => setImmediate(r));
    await new Promise((r) => setImmediate(r));
    const all = lines.join("\n");
    expect(all).toContain("background task failed");
    expect(all).toContain("EAUTH");
    expect(all).not.toContain(secret);
    expect(all).not.toContain("alice@example.com");
  });
});
