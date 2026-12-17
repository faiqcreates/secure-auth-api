import type { Logger } from "pino";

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
 * MOCK mailer. There is no real email provider yet.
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

export type Background = (task: () => Promise<void>) => void;

/**
 * Runs work (DB lookups, token creation, mail) after the HTTP response is decided, so known and
 * unknown emails answer in the same time. Errors never reach the client; only the error name and
 * code are logged (Prisma or SMTP messages can echo addresses or tokens).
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
