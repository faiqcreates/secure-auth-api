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

/** Same attributes as when set (except expiry), or the browser keeps the cookie. */
export function clearRefreshCookie(res: Response, secure: boolean): void {
  res.clearCookie(REFRESH_COOKIE_NAME, { httpOnly: true, secure, sameSite: "strict", path: REFRESH_COOKIE_PATH });
}

/** Exactly what generateOpaqueToken produces: 32 bytes as base64url. */
const REFRESH_TOKEN_FORMAT = /^[A-Za-z0-9_-]{43}$/;

/**
 * Reads the refresh token from a raw Cookie header without a parser dependency.
 * Returns null when it is missing, malformed, or present more than once
 * (a duplicate can be a cookie-tossing attempt from a sibling subdomain).
 */
export function readRefreshCookie(header: string | undefined): string | null {
  if (!header || header.length > 8192) return null;
  let found: string | null = null;
  let count = 0;
  for (const part of header.split(";")) {
    const eq = part.indexOf("=");
    if (eq === -1) continue;
    if (part.slice(0, eq).trim() !== REFRESH_COOKIE_NAME) continue;
    count++;
    found = part.slice(eq + 1).trim();
  }
  if (count !== 1 || found === null || !REFRESH_TOKEN_FORMAT.test(found)) return null;
  return found;
}
