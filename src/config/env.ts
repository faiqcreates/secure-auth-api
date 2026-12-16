import { z } from "zod";

const csvOfOrigins = z
  .string()
  .default("")
  .transform((raw) =>
    raw
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean),
  )
  .pipe(
    z.array(
      // Exact origins only (scheme + host + optional port); no wildcards, no paths.
      z
        .string()
        .regex(/^https?:\/\/[a-z0-9.-]+(:\d{1,5})?$/i, "must be an origin like https://app.example.com"),
    ),
  );

const envSchema = z
  .object({
    NODE_ENV: z.enum(["development", "test", "production"]).default("development"),
    PORT: z.coerce.number().int().min(1).max(65535).default(3000),
    LOG_LEVEL: z.enum(["fatal", "error", "warn", "info", "debug", "trace", "silent"]).default("info"),
    CORS_ORIGINS: csvOfOrigins,
    // Number of trusted reverse-proxy hops in front of the app. 0 = trust none,
    // so X-Forwarded-For is ignored and cannot be spoofed to dodge rate limits.
    TRUST_PROXY: z.coerce.number().int().min(0).max(10).default(0),
    RATE_LIMIT_WINDOW_MS: z.coerce.number().int().min(1000).default(15 * 60 * 1000),
    RATE_LIMIT_MAX: z.coerce.number().int().min(1).default(300),
    // Pooled Neon URL used by the app at runtime. (DIRECT_URL, for migrations, is read by prisma.config.ts only.)
    DATABASE_URL: z
      .string({ error: "is required" })
      .regex(/^postgres(ql)?:\/\/\S+$/, "must be a postgres:// or postgresql:// URL"),
  })
  .superRefine((env, ctx) => {
    if (env.NODE_ENV === "production" && !/[?&]sslmode=(require|verify-ca|verify-full)\b/.test(env.DATABASE_URL)) {
      ctx.addIssue({ code: "custom", path: ["DATABASE_URL"], message: "production requires sslmode=require or stricter" });
    }
    if (env.NODE_ENV === "production") {
      for (const origin of env.CORS_ORIGINS) {
        if (!origin.startsWith("https://")) {
          ctx.addIssue({ code: "custom", path: ["CORS_ORIGINS"], message: "production origins must use https" });
        }
      }
    }
  });

export type Env = z.infer<typeof envSchema>;

export class EnvError extends Error {}

/** Parse and validate config. Error messages name keys only, never values. */
export function loadEnv(source: Record<string, string | undefined>): Env {
  const result = envSchema.safeParse(source);
  if (!result.success) {
    const problems = result.error.issues.map((i) => `${i.path.join(".") || "(root)"}: ${i.message}`);
    throw new EnvError(`Invalid environment configuration:\n  ${problems.join("\n  ")}`);
  }
  return result.data;
}
