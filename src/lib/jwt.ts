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
  /**
   * Issue time in milliseconds, from the signed `iat_ms` claim (it must fall inside the `iat` second).
   * A token without it counts as issued at the START of its iat second (the conservative choice).
   */
  issuedAtMs: number;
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
      const ms = Date.now();
      const iat = Math.floor(ms / 1000);
      // iat_ms: JWT iat has whole-second precision, too coarse for the password-change check.
      return new SignJWT({ iat_ms: ms })
        .setProtectedHeader({ alg: ALG, typ: "JWT" })
        .setSubject(userId)
        .setIssuer(config.issuer)
        .setAudience(config.audience)
        .setIssuedAt(iat)
        .setExpirationTime(iat + ACCESS_TOKEN_TTL_SECONDS)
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
        const { sub, iat, exp, jti, iat_ms } = payload as typeof payload & { iat_ms?: unknown };
        if (typeof sub !== "string" || !UUID.test(sub) || typeof jti !== "string") throw new InvalidTokenError();
        const iatS = iat as number;
        let issuedAtMs = iatS * 1000;
        if (iat_ms !== undefined) {
          // Must agree with iat: a token cannot claim a later issue time than its own iat second.
          if (typeof iat_ms !== "number" || !Number.isInteger(iat_ms) || Math.floor(iat_ms / 1000) !== iatS) {
            throw new InvalidTokenError();
          }
          issuedAtMs = iat_ms;
        }
        return { sub, iat: iatS, exp: exp as number, jti, issuedAtMs };
      } catch {
        throw new InvalidTokenError("invalid token");
      }
    },
  };
}

/**
 * True when the token was issued before the last password change and must be rejected.
 * Millisecond precision, so a token issued just before a reset in the same second is refused,
 * and a token issued just after it (a new login, or the one change-password returns) is accepted.
 */
export function issuedBeforePasswordChange(issuedAtMs: number, passwordChangedAt: Date): boolean {
  return issuedAtMs < passwordChangedAt.getTime();
}
