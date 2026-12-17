import { randomBytes } from "node:crypto";
import argon2 from "argon2";

/** OWASP-recommended argon2id baseline: 19 MiB memory, 2 iterations, 1 lane. */
export const ARGON2_OPTIONS = {
  type: argon2.argon2id,
  memoryCost: 19_456,
  timeCost: 2,
  parallelism: 1,
} as const;

export const PASSWORD_MIN = 12;
export const PASSWORD_MAX = 128;

export function hashPassword(plain: string): Promise<string> {
  return argon2.hash(plain, ARGON2_OPTIONS);
}

/** Never throws: a malformed stored hash counts as a mismatch. */
export async function verifyPassword(hash: string, plain: string): Promise<boolean> {
  try {
    return await argon2.verify(hash, plain);
  } catch {
    return false;
  }
}

/**
 * Made ONCE at startup through hashPassword, so it has exactly the same argon2id
 * parameters as real hashes. Verifying against it for unknown emails makes
 * "no such user" cost the same as "wrong password".
 */
export function createDummyHash(): Promise<string> {
  return hashPassword(randomBytes(32).toString("base64url"));
}
