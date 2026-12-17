import { defineConfig, env } from "prisma/config";

// Prisma 7 does not load .env by itself. Use Node's built-in loader (no dotenv package).
// Only a missing .env is ignored (CI/production get vars from the real environment);
// any other error (e.g. a malformed .env) is surfaced instead of silently swallowed.
// Note: variables already set in the shell take precedence over .env.
try {
  process.loadEnvFile(".env");
} catch (err) {
  if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
}

export default defineConfig({
  schema: "prisma/schema.prisma",
  migrations: {
    path: "prisma/migrations",
    seed: "tsx prisma/seed.ts",
  },
  // Migrations (migrate dev/deploy) must use the direct, non-pooled Neon URL.
  // The app's runtime client uses the pooled DATABASE_URL (src/lib/prisma.ts via src/config/env.ts).
  // env() fails fast with a clear message if DIRECT_URL is missing or empty.
  datasource: { url: env("DIRECT_URL") },
});
