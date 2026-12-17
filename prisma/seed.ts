// Run with: npx prisma db seed   (never in production: the guard below exits first)
import { createLogger } from "../src/lib/logger.js";
import { createPrismaClient } from "../src/lib/prisma.js";
import { createAuditService } from "../src/modules/audit/audit.service.js";
import { assertSeedAllowed, loadSeedEnv, seedAdmin, SeedRefusedError } from "./seed-lib.js";

async function main() {
  // Guard runs before any credential is read or any connection is opened.
  assertSeedAllowed(process.env);
  const env = loadSeedEnv(process.env);
  const prisma = createPrismaClient(env.DATABASE_URL);
  // Errors only: the audit service logs the event name and error code, never credentials.
  const audit = createAuditService(prisma, createLogger("error"));
  try {
    const { created } = await seedAdmin(prisma, env, audit);
    // Never print the email or password.
    console.log(created ? "seed: admin user created" : "seed: admin user already existed (role ensured, password unchanged)");
  } finally {
    await prisma.$disconnect();
  }
}

main().catch((err: unknown) => {
  console.error(err instanceof SeedRefusedError ? err.message : `seed: failed (${err instanceof Error ? err.name : "unknown error"})`);
  process.exit(1);
});
