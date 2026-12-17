import { z } from "zod";
import { hashPassword } from "../src/lib/password.js";
import { checkPasswordPolicy, normalizePassword, PASSWORD_MESSAGES } from "../src/lib/passwordPolicy.js";

export class SeedRefusedError extends Error {}

const seedSchema = z.object({
  SEED_ADMIN_EMAIL: z
    .string({ error: "is required" })
    .trim()
    .toLowerCase()
    .pipe(z.email({ error: "must be a valid email" }).max(254)),
  // Same shared policy as /register (length in code points, common-password check). Messages never echo the value.
  SEED_ADMIN_PASSWORD: z
    .string({ error: "is required" })
    .transform(normalizePassword)
    .superRefine((pw, ctx) => {
      const problem = checkPasswordPolicy(pw);
      if (problem) ctx.addIssue({ code: "custom", message: PASSWORD_MESSAGES[problem] });
    }),
  DATABASE_URL: z.string({ error: "is required" }).regex(/^postgres(ql)?:\/\/\S+$/, "must be a postgres URL"),
});

export type SeedEnv = z.infer<typeof seedSchema>;

/**
 * Checked FIRST, before credentials are read or a DB connection exists.
 * Production must never be seeded with a known admin password.
 */
export function assertSeedAllowed(source: Record<string, string | undefined>): void {
  if (source.NODE_ENV === "production") {
    throw new SeedRefusedError("Refusing to seed: NODE_ENV=production");
  }
}

/** Errors name the key only, never the value. */
export function loadSeedEnv(source: Record<string, string | undefined>): SeedEnv {
  assertSeedAllowed(source);
  const result = seedSchema.safeParse(source);
  if (!result.success) {
    const problems = result.error.issues.map((i) => `${i.path.join(".")}: ${i.message}`);
    throw new SeedRefusedError(`Invalid seed configuration:\n  ${problems.join("\n  ")}`);
  }
  return result.data;
}

/** Minimal Prisma slice for the seed, so it can be unit-tested with a fake. */
export interface SeedDb {
  user: {
    findUnique(args: { where: { email: string }; select: { id: true } }): Promise<{ id: string } | null>;
    create(args: {
      data: { email: string; passwordHash: string; role: "ADMIN"; emailVerifiedAt: Date };
      select: { id: true };
    }): Promise<{ id: string }>;
    update(args: { where: { id: string }; data: { role: "ADMIN" }; select: { id: true } }): Promise<{ id: string }>;
  };
}

/**
 * Idempotent. Creates the admin if missing; if the account exists only its role is
 * (re)asserted. An existing password is never overwritten by re-running the seed.
 */
export async function seedAdmin(db: SeedDb, env: Pick<SeedEnv, "SEED_ADMIN_EMAIL" | "SEED_ADMIN_PASSWORD">) {
  const existing = await db.user.findUnique({ where: { email: env.SEED_ADMIN_EMAIL }, select: { id: true } });
  if (existing) {
    await db.user.update({ where: { id: existing.id }, data: { role: "ADMIN" }, select: { id: true } });
    return { created: false };
  }
  const passwordHash = await hashPassword(env.SEED_ADMIN_PASSWORD);
  await db.user.create({
    data: { email: env.SEED_ADMIN_EMAIL, passwordHash, role: "ADMIN", emailVerifiedAt: new Date() },
    select: { id: true },
  });
  return { created: true };
}
