import { pino, type Logger } from "pino";

/**
 * Paths that must never reach the logs. Covers request headers carrying
 * credentials and any body/object field holding secrets or personal data.
 */
export const REDACT_PATHS = [
  "req.headers.authorization",
  "req.headers.cookie",
  'res.headers["set-cookie"]',
  "password",
  "*.password",
  "*.currentPassword",
  "*.newPassword",
  "*.passwordHash",
  "token",
  "*.token",
  "*.accessToken",
  "*.refreshToken",
  "apiKey",
  "*.apiKey",
  "MAIL_API_KEY",
  "*.MAIL_API_KEY",
  '*["api-key"]',
  '*.headers["api-key"]',
  "email",
  "*.email",
];

export function createLogger(level: string): Logger {
  return pino({
    level,
    redact: { paths: REDACT_PATHS, censor: "[REDACTED]" },
  });
}
