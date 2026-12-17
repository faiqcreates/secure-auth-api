import { isIP } from "node:net";
import type { Logger } from "pino";
import { AuditEvent } from "../../generated/prisma/enums.js";

export { AuditEvent };

/** Only the slice of Prisma the service needs: easy to fake in unit tests. */
export interface AuditDb {
  auditLog: {
    create(args: {
      data: {
        event: AuditEvent;
        userId: string | null;
        ip: string | null;
        userAgent: string | null;
        metadata?: Record<string, string | number | boolean | null>;
      };
    }): Promise<unknown>;
  };
}

export interface AuditEntry {
  event: AuditEvent;
  userId?: string | null;
  ip?: string | null;
  userAgent?: string | null;
  /** Small context only (e.g. { reason: "bad_password" }). Sensitive keys are dropped. */
  metadata?: Record<string, unknown>;
}

export type Metadata = Record<string, string | number | boolean | null>;

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const SAFE_KEY = /^[a-zA-Z][a-zA-Z0-9_]{0,39}$/;
// Keys that could carry secrets or personal data never reach the audit table.
const SENSITIVE_KEY = /pass|pwd|token|secret|cookie|auth|session|hash|otp|code|email|key/i;
// Values that look like a JWT or a long hex/base64 secret are redacted even under an innocent key.
const SECRET_VALUE = /^eyJ[\w-]+\.[\w-]+|^[A-Za-z0-9+/_-]{32,}={0,2}$/;
// eslint-disable-next-line no-control-regex
const CONTROL_CHARS = /[\u0000-\u001f\u007f-\u009f]/g;

const MAX_UA = 256;
const MAX_KEYS = 20;
const MAX_STRING = 200;
const EVENTS = new Set<string>(Object.values(AuditEvent));

function cleanString(value: string, max: number): string {
  return value.replace(CONTROL_CHARS, "").slice(0, max);
}

export function sanitizeMetadata(input: Record<string, unknown> | undefined): Metadata | undefined {
  if (!input || typeof input !== "object" || Array.isArray(input)) return undefined;
  const out: Metadata = {};
  let count = 0;
  for (const [key, value] of Object.entries(input)) {
    if (count >= MAX_KEYS) break;
    if (!SAFE_KEY.test(key) || SENSITIVE_KEY.test(key)) continue;
    if (typeof value === "string") {
      out[key] = SECRET_VALUE.test(value) && !UUID.test(value) ? "[REDACTED]" : cleanString(value, MAX_STRING);
    } else if ((typeof value === "number" && Number.isFinite(value)) || typeof value === "boolean" || value === null) {
      out[key] = value;
    } else {
      continue; // objects, arrays, functions, NaN etc. are dropped: no nested payloads
    }
    count++;
  }
  return count > 0 ? out : undefined;
}

/** Normalize an entry so only safe, bounded values are stored. Throws only on an unknown event (a programming error). */
export function toAuditRecord(entry: AuditEntry) {
  if (!EVENTS.has(entry.event)) throw new TypeError("unknown audit event");
  const userId = typeof entry.userId === "string" && UUID.test(entry.userId) ? entry.userId.toLowerCase() : null;
  const ip = typeof entry.ip === "string" && isIP(entry.ip) !== 0 ? entry.ip : null;
  const userAgent = typeof entry.userAgent === "string" ? cleanString(entry.userAgent, MAX_UA) || null : null;
  const metadata = sanitizeMetadata(entry.metadata);
  return { event: entry.event, userId, ip, userAgent, ...(metadata ? { metadata } : {}) };
}

export interface AuditService {
  /** Records a security event. Never throws for DB errors: auditing must not break the user flow. Returns false on failure. */
  record(entry: AuditEntry): Promise<boolean>;
}

export function createAuditService(db: AuditDb, logger: Logger): AuditService {
  return {
    async record(entry) {
      const data = toAuditRecord(entry);
      try {
        await db.auditLog.create({ data });
        return true;
      } catch (err) {
        // Log only the event and error class/code: Prisma messages can echo query values.
        const code = err && typeof err === "object" && "code" in err ? String((err as { code: unknown }).code) : undefined;
        logger.error({ event: data.event, errorName: (err as Error)?.name, code }, "audit write failed");
        return false;
      }
    },
  };
}
