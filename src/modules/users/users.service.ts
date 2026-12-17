/** Allowlist of fields a user may see about themselves. Never the hash, lockout state or tokens. */
export const PUBLIC_USER_SELECT ={ id: true, email: true, role: true, emailVerifiedAt: true, createdAt: true } as const;

export interface PublicUser {
  id: string;
  email: string;
  role: "USER" | "ADMIN";
  emailVerifiedAt: Date | null;
  createdAt: Date;
}

export interface UsersDb {
  user: {
    findUnique(args: { where: { id: string }; select: typeof PUBLIC_USER_SELECT }): Promise<PublicUser | null>;
  };
}

export interface UsersService {
  getMe(userId: string): Promise<PublicUser | null>;
}

export function createUsersService(db: UsersDb): UsersService {
  return {
    async getMe(userId) {
      const user = await db.user.findUnique({ where: { id: userId }, select: PUBLIC_USER_SELECT });
      if (!user) return null;
      return toPublicUser(user);
    },
  };
}

/** Rebuild the object, so even a misbehaving data layer cannot leak extra fields. */
export function toPublicUser(user: PublicUser): PublicUser {
  return { id: user.id, email: user.email, role: user.role, emailVerifiedAt: user.emailVerifiedAt, createdAt: user.createdAt };
}
