import type { RequestHandler } from "express";
import { issuedBeforePasswordChange, type AccessTokenService } from "../lib/jwt.js";

export interface AuthContext {
  userId: string;
  /** Read from the database on every request, never from the token or the client. */
  role: "USER" | "ADMIN";
}

declare global {
  namespace Express {
    interface Request {
      auth?: AuthContext;
    }
  }
}

/** The slice of Prisma this middleware uses. */
export interface AuthenticateDb {
  user: {
    findUnique(args: {
      where: { id: string };
      select: { id: true; role: true; passwordChangedAt: true };
    }): Promise<{ id: string; role: "USER" | "ADMIN"; passwordChangedAt: Date } | null>;
  };
}

export const UNAUTHORIZED_RESPONSE = { error: "Unauthorized" } as const;

/** Three base64url segments; a JWT this server signs is far below 2 KB. */
const BEARER = /^Bearer ([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)$/;
const MAX_HEADER = 2048;

/**
 * Accepts only a valid access JWT (algorithm, iss, aud and exp checked in jwt.ts) for a user
 * that still exists and whose password has not changed since the token was issued.
 * Every failure gets the same 401, so a client cannot tell which check failed.
 */
export function createAuthenticate(tokens: AccessTokenService, db: AuthenticateDb): RequestHandler {
  return async (req, res, next) => {
    const deny = () => {
      res.set("WWW-Authenticate", "Bearer");
      res.status(401).json(UNAUTHORIZED_RESPONSE);
    };

    const header = req.get("authorization");
    const match = header && header.length <= MAX_HEADER ? BEARER.exec(header) : null;
    if (!match) return deny();

    let claims;
    try {
      claims = await tokens.verify(match[1]!);
    } catch {
      return deny();
    }

    const user = await db.user.findUnique({
      where: { id: claims.sub },
      select: { id: true, role: true, passwordChangedAt: true },
    });
    if (!user || issuedBeforePasswordChange(claims.issuedAtMs, user.passwordChangedAt)) return deny();

    req.auth = { userId: user.id, role: user.role };
    next();
  };
}
