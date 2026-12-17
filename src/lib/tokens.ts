import { createHash, randomBytes } from "node:crypto";
import type { CookieOptions, Response } from "express";

export const REFRESH_COOKIE_NAME = "refresh_token";
/** The browser only sends the refresh cookie to auth endpoints, never to the rest of the API. */
export const REFRESH_COOKIE_PATH = "/api/v1/auth";

/** 32 bytes from the CSPRNG, base64url (43 chars). Only the client ever sees the raw value. */
export function generateOpaqueToken(): string {
  return randomBytes(32).toString("base64url");
}

/** SHA-256 hex (64 chars). This is what the database stores. */
export function sha256Hex(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

export function refreshCookieOptions(secure: boolean, ttlDays: number): CookieOptions {
  return {
    httpOnly: true,
    secure,
    sameSite: "strict",
    path: REFRESH_COOKIE_PATH,
    maxAge: ttlDays * 24 * 60 * 60 * 1000,
  };
}

export function setRefreshCookie(res: Response, token: string, secure: boolean, ttlDays: number): void {
  res.cookie(REFRESH_COOKIE_NAME, token, refreshCookieOptions(secure, ttlDays));
}
