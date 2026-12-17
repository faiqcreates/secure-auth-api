import { z } from "zod";
import { checkPasswordPolicy, normalizePassword, PASSWORD_MESSAGES } from "../../lib/passwordPolicy.js";

/** Trimmed, lower-cased, NFC. The same normalization feeds the DB lookup and the per-email rate limiter. */
export function normalizeEmail(raw: string): string {
  return raw.normalize("NFC").trim().toLowerCase();
}

export const emailField = z
  .string()
  .max(320) // cheap cap before any further work
  .transform(normalizeEmail)
  .pipe(z.email().max(254));
const email = emailField;

/** A NEW password (register, reset, change): the full shared policy. */
export const newPasswordField = z
  .string()
  .max(1024)
  .transform(normalizePassword)
  .superRefine((pw, ctx) => {
    const problem = checkPasswordPolicy(pw);
    if (problem) ctx.addIssue({ code: "custom", message: PASSWORD_MESSAGES[problem] });
  });

export const registerSchema = z
  .object({
    email,
    password: newPasswordField,
  })
  .strict();

/**
 * Login does not re-apply the full policy (an old password may predate it); it only
 * caps the size so a huge input cannot be fed to argon2.
 */
export const loginSchema = z
  .object({
    email,
    password: z.string().min(1).max(1024).transform(normalizePassword),
  })
  .strict();

/**
 * Refresh and logout take no body: the session comes only from the cookie.
 * No body, or `{}`, is accepted; anything else (a client-chosen userId, familyId or token) is a 400.
 */
export const emptyBodySchema = z.object({}).strict().optional();

export type RegisterInput = z.infer<typeof registerSchema>;
export type LoginInput = z.infer<typeof loginSchema>;

const KNOWN_FIELDS = new Set(["email", "password"]);

/**
 * Client-facing issues. Never echoes the input or unknown key names (Zod's
 * unrecognized_keys message would repeat attacker-chosen keys).
 */
export function publicIssues(error: z.ZodError): { field: string | null; message: string }[] {
  return error.issues.map((issue) => {
    const head = issue.path[0];
    const field = typeof head === "string" && KNOWN_FIELDS.has(head) ? head : null;
    if (issue.code === "unrecognized_keys" || field === null) return { field: null, message: "Unknown or invalid field" };
    if (field === "password" && issue.code === "custom") return { field, message: issue.message };
    return { field, message: field === "email" ? "Invalid email" : "Invalid password" };
  });
}
