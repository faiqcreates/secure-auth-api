import { z } from "zod";

export const ADMIN_PAGE_DEFAULT = 20;
/** Hard cap: no client can ask for the whole user table in one request. */
export const ADMIN_PAGE_MAX = 100;

/**
 * GET /admin/users query. Strict: unknown keys (role, select, include, where, orderBy...) are a 400.
 * Express parses repeated keys into arrays and `a[b]=c` into objects; both fail the string checks.
 * `limit` must be 1-3 plain digits (no sign, exponent, spaces or hex), then 1..ADMIN_PAGE_MAX.
 */
export const listUsersQuerySchema = z
  .object({
    limit: z
      .string()
      .regex(/^\d{1,3}$/)
      .transform(Number)
      .pipe(z.number().int().min(1).max(ADMIN_PAGE_MAX))
      .optional(),
    cursor: z.uuid().optional(),
  })
  .strict();

export type ListUsersQuery = z.infer<typeof listUsersQuerySchema>;

/** Never echoes the input or attacker-chosen key names. */
export function adminIssues(error: z.ZodError): { field: string | null; message: string }[] {
  return error.issues.map((issue) => {
    const head = issue.path[0];
    if (issue.code !== "unrecognized_keys" && (head === "limit" || head === "cursor")) {
      return { field: head, message: head === "limit" ? `Must be an integer from 1 to ${ADMIN_PAGE_MAX}` : "Invalid cursor" };
    }
    return { field: null, message: "Unknown or invalid field" };
  });
}
