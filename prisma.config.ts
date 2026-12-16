import { defineConfig } from "prisma/config";

// Prisma 7 does not load .env by itself. Use Node's built-in loader (no extra package);
// skip silently when there is no .env (CI, production: vars come from the environment).
try {
  process.loadEnvFile();
} catch {
  // no .env file
}

export default defineConfig({
  schema: "prisma/schema.prisma",
  migrations: {
    path: "prisma/migrations",
    seed: "tsx prisma/seed.ts",
  },
  // Migrations need the direct (unpooled) Neon URL. Read lazily so `prisma generate`
  // works without any database URL (e.g. in CI).
  datasource: { url: process.env.DIRECT_URL },
});
