// Run with: npx prisma db seed   (never in production: the guard below exits first)
import { createPrismaClient } from "../src/lib/prisma.js";
import { assertSeedAllowed, loadSeedEnv, seedAdmin, SeedRefusedError } from "./seed-lib.js";

async function main() {
  // Guard runs before any credential is read or any connection is opened.
  assertSeedAllowed(process.env);
  const env = loadSeedEnv(process.env);
  const prisma = createPrismaClient(env.DATABASE_URL);
  try {
    const { created } = await seedAdmin(prisma, env);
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
