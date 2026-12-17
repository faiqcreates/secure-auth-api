import { randomUUID } from "node:crypto";
import { jwtVerify, SignJWT } from "jose";

export const ACCESS_TOKEN_TTL_SECONDS = 600; // 10 minutes
const ALG = "HS256";
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

export interface AccessTokenConfig {
  secret: string;
  issuer: string;
  audience: string;
}

export interface AccessTokenClaims {
  sub: string;
  iat: number;
  exp: number;
  jti: string;
}

export class InvalidTokenError extends Error {}

export interface AccessTokenService {
  sign(userId: string): Promise<string>;
  /** Throws InvalidTokenError for anything that is not a valid, unexpired token from this server. */
  verify(token: string): Promise<AccessTokenClaims>;
}

export function createAccessTokenService(config: AccessTokenConfig): AccessTokenService {
  const key = new TextEncoder().encode(config.secret);
  return {
    sign(userId) {
      return new SignJWT({})
        .setProtectedHeader({ alg: ALG, typ: "JWT" })
        .setSubject(userId)
        .setIssuer(config.issuer)
        .setAudience(config.audience)
        .setIssuedAt()
        .setExpirationTime(`${ACCESS_TOKEN_TTL_SECONDS}s`)
        .setJti(randomUUID())
        .sign(key);
    },
    async verify(token) {
      try {
        const { payload } = await jwtVerify(token, key, {
          algorithms: [ALG], // pinned: "none", RS256 and other algorithms are rejected
          issuer: config.issuer,
          audience: config.audience,
          requiredClaims: ["sub", "iat", "exp", "jti"],
          typ: "JWT",
        });
        const { sub, iat, exp, jti } = payload;
        if (typeof sub !== "string" || !UUID.test(sub) || typeof jti !== "string") throw new InvalidTokenError();
        return { sub, iat: iat as number, exp: exp as number, jti };
      } catch {
        throw new InvalidTokenError("invalid token");
      }
    },
  };
}

/**
 * True when the token predates the last password change and must be rejected.
 * Compared in whole seconds (JWT iat granularity): a token issued in the same
 * second as the change is still accepted.
 */
export function issuedBeforePasswordChange(iat: number, passwordChangedAt: Date): boolean {
  return iat < Math.floor(passwordChangedAt.getTime() / 1000);
}
