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

/** `KEY=` in an env file means "not set". */
const emptyAsUnset = (v: unknown) => (v === "" ? undefined : v);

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
    // HS256 signing key for access tokens. Generate with:
    // node -e "console.log(require('node:crypto').randomBytes(32).toString('base64url'))"
    JWT_SECRET: z
      .string({ error: "is required" })
      .min(32, "must be at least 32 characters (use 32 random bytes, base64url)")
      .regex(/^\S+$/, "must not contain whitespace"),
    JWT_ISSUER: z.string().min(1).max(100).default("secure-auth-api"),
    JWT_AUDIENCE: z.string().min(1).max(100).default("secure-auth-api-client"),
    REFRESH_TOKEN_TTL_DAYS: z.coerce.number().int().min(1).max(30).default(7),
    // Secure cookie flag. Always on in production (enforced below); may be "false" only in development/test over plain http.
    COOKIE_SECURE: z
      .enum(["true", "false"], { error: 'must be "true" or "false"' })
      .default("true")
      .transform((v) => v === "true"),
    LOCKOUT_THRESHOLD: z.coerce.number().int().min(3).max(20).default(5),
    LOCKOUT_MINUTES: z.coerce.number().int().min(1).max(1440).default(15),
    AUTH_RATE_LIMIT_WINDOW_MS: z.coerce.number().int().min(1000).default(15 * 60 * 1000),
    AUTH_RATE_LIMIT_IP_MAX: z.coerce.number().int().min(1).default(20),
    AUTH_RATE_LIMIT_EMAIL_MAX: z.coerce.number().int().min(1).default(10),
    // Routes that send mail (forgot-password, resend-verification): a tighter per-email cap, so
    // nobody can flood a victim's inbox. Applied to every email, existing or not.
    MAIL_RATE_LIMIT_EMAIL_MAX: z.coerce.number().int().min(1).max(20).default(3),
    // Front-end origin used to build the links in emails (the token goes in the #fragment).
    APP_BASE_URL: z
      .string()
      .regex(/^https?:\/\/[a-z0-9.-]+(:\d{1,5})?$/i, "must be an origin like https://app.example.com")
      .default("http://localhost:5173"),
    // Brevo HTTPS API. Both are required in production (enforced below); development and test use the mock mailer.
    MAIL_API_KEY: z.preprocess(
      emptyAsUnset,
      z.string().min(20, "looks too short to be an API key").regex(/^[\x21-\x7e]+$/, "must be printable ASCII with no spaces").optional(),
    ),
    // A sender address verified in Brevo. A plain address only, no display name.
    MAIL_FROM: z.preprocess(emptyAsUnset, z.email("must be a plain email address").max(254).optional()),
    // Most emails sent in any rolling 24 hours, across all users. Protects the provider quota and sender reputation.
    MAIL_DAILY_LIMIT: z.coerce.number().int().min(1).max(100_000).default(200),
  })
  .superRefine((env, ctx) => {
    if (env.NODE_ENV === "production" && !/[?&]sslmode=(require|verify-ca|verify-full)\b/.test(env.DATABASE_URL)) {
      ctx.addIssue({ code: "custom", path: ["DATABASE_URL"], message: "production requires sslmode=require or stricter" });
    }
    if (env.NODE_ENV === "production" && !env.COOKIE_SECURE) {
      ctx.addIssue({ code: "custom", path: ["COOKIE_SECURE"], message: "must be true in production" });
    }
    if (env.NODE_ENV === "production" && !env.APP_BASE_URL.startsWith("https://")) {
      ctx.addIssue({ code: "custom", path: ["APP_BASE_URL"], message: "must use https in production" });
    }
    if (env.NODE_ENV === "production") {
      const issue = (key: string, message: string) => ctx.addIssue({ code: "custom", path: [key], message });
      if (!env.MAIL_API_KEY) issue("MAIL_API_KEY", "is required in production");
      if (!env.MAIL_FROM) issue("MAIL_FROM", "is required in production");
      // With 0 hops, every client behind the platform's proxy would share one rate-limit bucket.
      if (env.TRUST_PROXY < 1) issue("TRUST_PROXY", "must be set to the number of proxies (1 or more) in production");
      if (env.CORS_ORIGINS.length === 0) issue("CORS_ORIGINS", "must list at least one https origin in production");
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
