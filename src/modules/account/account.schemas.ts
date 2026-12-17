import { z } from "zod";
import { normalizePassword } from "../../lib/passwordPolicy.js";
import { emailField, newPasswordField } from "../auth/auth.schemas.js";

/** Exactly what generateOpaqueToken produces (32 bytes, base64url). Anything else never reaches the DB. */
export const TOKEN_FORMAT = /^[A-Za-z0-9_-]{43}$/;
const token = z.string().regex(TOKEN_FORMAT);

export const verifyEmailSchema = z.object({ token }).strict();

/** forgot-password and resend-verification. */
export const emailOnlySchema = z.object({ email: emailField }).strict();

export const resetPasswordSchema = z.object({ token, newPassword: newPasswordField }).strict();

export const changePasswordSchema = z
  .object({
    // Not re-checked against the policy (it may predate it); only capped before argon2.
    currentPassword: z.string().min(1).max(1024).transform(normalizePassword),
    newPassword: newPasswordField,
  })
  .strict();

const FIELDS = new Set(["token", "email", "newPassword", "currentPassword"]);

/**
 * Client-facing issues. Never echoes input values or unknown key names; only
 * password-policy messages (which are fixed strings) are passed through.
 */
export function accountIssues(error: z.ZodError): { field: string | null; message: string }[] {
  return error.issues.map((issue) => {
    const head = issue.path[0];
    const field = typeof head === "string" && FIELDS.has(head) ? head : null;
    if (issue.code === "unrecognized_keys" || field === null) return { field: null, message: "Unknown or invalid field" };
    if (field === "newPassword" && issue.code === "custom") return { field, message: issue.message };
    return { field, message: "Invalid value" };
  });
}
