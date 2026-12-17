import { PUBLIC_USER_SELECT, toPublicUser, type PublicUser } from "../users/users.service.js";
import { ADMIN_PAGE_DEFAULT, ADMIN_PAGE_MAX } from "./admin.schemas.js";

/** Stable order for keyset pagination: createdAt, then id as the tie-breaker. */
type Order = [{ createdAt: "asc" }, { id: "asc" }];
const order = (): Order => [{ createdAt: "asc" }, { id: "asc" }];

export interface AdminDb {
  user: {
    findMany(args: {
      select: typeof PUBLIC_USER_SELECT;
      orderBy: Order;
      take: number;
      cursor?: { id: string };
      skip?: number;
    }): Promise<PublicUser[]>;
  };
}

export interface UserPage {
  users: PublicUser[];
  /** Pass back as ?cursor= for the next page; null on the last page. */
  nextCursor: string | null;
}

export interface AdminService {
  listUsers(opts: { limit?: number; cursor?: string }): Promise<UserPage>;
}

export function createAdminService(db: AdminDb): AdminService {
  return {
    async listUsers({ limit, cursor }) {
      // Clamp again here: the service must stay safe even if a caller skips the route schema.
      const size = Math.min(Math.max(Math.trunc(limit ?? ADMIN_PAGE_DEFAULT), 1), ADMIN_PAGE_MAX);
      const rows = await db.user.findMany({
        // Explicit allowlist: never passwordHash, lockout state, or any token relation.
        select: PUBLIC_USER_SELECT,
        orderBy: order(),
        take: size + 1, // one extra row tells us whether another page exists
        ...(cursor ? { cursor: { id: cursor }, skip: 1 } : {}),
      });
      const page = rows.slice(0, size).map(toPublicUser);
      return { users: page, nextCursor: rows.length > size ? page.at(-1)!.id : null };
    },
  };
}
