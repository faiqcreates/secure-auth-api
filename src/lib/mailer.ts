import type { Logger } from "pino";
import type { Env } from "../config/env.js";

export interface MailMessage {
  to: string;
  subject: string;
  text: string;
}

export interface Mailer {
  send(message: MailMessage): Promise<void>;
}

export class MailerConfigError extends Error {}

/** "alice@example.com" -> "a***@example.com": enough to tell dev accounts apart, no full address. */
export function maskEmail(email: string): string {
  const at = email.lastIndexOf("@");
  if (at < 1) return "***";
  return `${email[0]}***${email.slice(at)}`;
}

/**
 * MOCK mailer, for development and test only (production uses createBrevoMailer).
 * - development: prints the message (with its link) to the server console, so a developer
 *   can copy the link. This bypasses the pino logger on purpose: pino redacts tokens.
 * - test: sends nothing and prints nothing.
 * - production: refuses to be created, so the server will not start with a mock that would
 *   either leak tokens to logs or silently drop every email.
 */
export function createMockMailer(nodeEnv: "development" | "test" | "production", out: (line: string) => void = console.log): Mailer {
  if (nodeEnv === "production") {
    throw new MailerConfigError("The mock mailer cannot run in production; configure a real email provider");
  }
  return {
    async send(message) {
      if (nodeEnv !== "development") return;
      out(`[dev-mailer] to=${maskEmail(message.to)} subject="${message.subject}"\n${message.text}\n`);
    },
  };
}

const BREVO_URL = "https://api.brevo.com/v3/smtp/email";
const MAIL_TIMEOUT_MS = 10_000;

/** Carries a fixed, safe code only: never the key, the recipient, the link or the provider's reply. */
export class MailSendError extends Error {
  override name = "MailSendError";
  constructor(readonly code: string) {
    super("Email could not be sent");
  }
}

export interface BrevoMailerOptions {
  apiKey: string;
  from: string;
  fetch?: typeof fetch;
  timeoutMs?: number;
}

/** Sends plain-text mail through Brevo's HTTPS API. The URL is fixed, so no input can redirect the request. */
export function createBrevoMailer({ apiKey, from, fetch: doFetch = fetch, timeoutMs = MAIL_TIMEOUT_MS }: BrevoMailerOptions): Mailer {
  return {
    async send(message) {
      let res: Response;
      try {
        res = await doFetch(BREVO_URL, {
          method: "POST",
          headers: { "api-key": apiKey, "content-type": "application/json", accept: "application/json" },
          body: JSON.stringify({
            sender: { email: from },
            to: [{ email: message.to }],
            subject: message.subject,
            textContent: message.text,
          }),
          redirect: "error", // never replay the key or the token to another host
          signal: AbortSignal.timeout(timeoutMs),
        });
      } catch (err) {
        // The original error is dropped on purpose: its message or cause could repeat request data.
        throw new MailSendError((err as Error)?.name === "TimeoutError" ? "MAIL_TIMEOUT" : "MAIL_NETWORK");
      }
      // The reply is never read (it can echo the recipient), only released.
      await res.body?.cancel().catch(() => undefined);
      if (!res.ok) throw new MailSendError(`MAIL_HTTP_${res.status}`);
    },
  };
}

/** Brevo in production, the mock everywhere else. */
export function createMailer(env: Pick<Env, "NODE_ENV" | "MAIL_API_KEY" | "MAIL_FROM">): Mailer {
  if (env.NODE_ENV !== "production") return createMockMailer(env.NODE_ENV);
  if (!env.MAIL_API_KEY || !env.MAIL_FROM) throw new MailerConfigError("MAIL_API_KEY and MAIL_FROM are required in production");
  return createBrevoMailer({ apiKey: env.MAIL_API_KEY, from: env.MAIL_FROM });
}

export type Background = (task: () => Promise<void>) => void;

/**
 * Runs work (DB lookups, token creation, mail) after the HTTP response is decided, so known and
 * unknown emails answer in the same time. Errors never reach the client; only the error name and
 * code are logged (Prisma or mail errors can echo addresses or tokens).
 */
export function createBackground(logger: Logger): Background {
  return (task) => {
    // setImmediate: not even the first DB call starts before the caller has sent its response.
    setImmediate(() => {
      task().catch((err: unknown) => {
        const code = err && typeof err === "object" && "code" in err ? String((err as { code: unknown }).code) : undefined;
        logger.error({ errorName: (err as Error)?.name, code }, "background task failed");
      });
    });
  };
}
