import { z } from "zod";
import { hashPassword } from "../src/lib/password.js";
import { checkPasswordPolicy, normalizePassword, PASSWORD_MESSAGES } from "../src/lib/passwordPolicy.js";
import { AuditEvent, type AuditService } from "../src/modules/audit/audit.service.js";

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
    findUnique(args: { where: { email: string }; select: { id: true; role: true } }): Promise<{ id: string; role: "USER" | "ADMIN" } | null>;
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
 * Every actual grant of ADMIN writes a ROLE_CHANGED audit row (ids and roles only, never the email).
 */
export async function seedAdmin(
  db: SeedDb,
  env: Pick<SeedEnv, "SEED_ADMIN_EMAIL" | "SEED_ADMIN_PASSWORD">,
  audit?: AuditService,
) {
  const existing = await db.user.findUnique({ where: { email: env.SEED_ADMIN_EMAIL }, select: { id: true, role: true } });
  if (existing) {
    if (existing.role !== "ADMIN") {
      await db.user.update({ where: { id: existing.id }, data: { role: "ADMIN" }, select: { id: true } });
      await audit?.record({
        event: AuditEvent.ROLE_CHANGED,
        userId: existing.id,
        metadata: { from: existing.role, to: "ADMIN", source: "seed" },
      });
    }
    return { created: false };
  }
  const passwordHash = await hashPassword(env.SEED_ADMIN_PASSWORD);
  const user = await db.user.create({
    data: { email: env.SEED_ADMIN_EMAIL, passwordHash, role: "ADMIN", emailVerifiedAt: new Date() },
    select: { id: true },
  });
  await audit?.record({ event: AuditEvent.ROLE_CHANGED, userId: user.id, metadata: { from: null, to: "ADMIN", source: "seed" } });
  return { created: true };
}
