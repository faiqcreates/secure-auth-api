import { COMMON_PASSWORDS } from "./commonPasswords.js";
import { PASSWORD_MAX, PASSWORD_MIN } from "./password.js";

export type PasswordProblem = "too_short" | "too_long" | "too_common";

export const PASSWORD_MESSAGES: Record<PasswordProblem, string> = {
  too_short: `Password must be at least ${PASSWORD_MIN} characters`,
  too_long: `Password must be at most ${PASSWORD_MAX} characters`,
  too_common: "Password is too common; choose a longer, less predictable one",
};

/**
 * Passwords are NFC-normalized everywhere (register, login, seed) so the same
 * visible text always hashes to the same bytes.
 */
export function normalizePassword(plain: string): string {
  return plain.normalize("NFC");
}

/** Length is counted in Unicode code points, so emoji count as one character. */
export function passwordLength(plain: string): number {
  return [...plain].length;
}

/** Returns the first policy problem, or null when the password is acceptable. Expects a normalized password. */
export function checkPasswordPolicy(plain: string): PasswordProblem | null {
  const length = passwordLength(plain);
  if (length < PASSWORD_MIN) return "too_short";
  if (length > PASSWORD_MAX) return "too_long";
  const lower = plain.toLowerCase();
  if (COMMON_PASSWORDS.has(lower)) return "too_common";
  // One character repeated (e.g. "aaaaaaaaaaaa", "............") is never acceptable.
  if (new Set(lower).size === 1) return "too_common";
  return null;
}
