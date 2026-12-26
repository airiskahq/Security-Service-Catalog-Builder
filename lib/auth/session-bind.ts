import { createHash, randomBytes, timingSafeEqual } from "node:crypto";

export const AUTH_BIND_COOKIE = "sscb_auth_bind";
export const PASSWORD_RECOVERY_COOKIE = "sscb_password_recovery";
export const AUTH_BIND_MAX_AGE = 60 * 60;
export const PASSWORD_RECOVERY_MAX_AGE = 15 * 60;

export function createAuthBindNonce(): string {
  return randomBytes(24).toString("base64url");
}

export function hashAuthBind(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

export function authBindMatches(cookieValue: string | null | undefined, presented: string | null | undefined): boolean {
  const left = cookieValue?.trim() ?? "";
  const right = presented?.trim() ?? "";
  if (!left || !right || left.length !== right.length) return false;
  try {
    return timingSafeEqual(Buffer.from(left), Buffer.from(right));
  } catch {
    return false;
  }
}

export function readCookie(header: string | null | undefined, name: string): string | null {
  if (!header) return null;
  for (const part of header.split(";")) {
    const [rawName, ...rest] = part.trim().split("=");
    if (rawName === name) {
      const value = rest.join("=").trim();
      return value.length > 0 ? decodeURIComponent(value) : null;
    }
  }
  return null;
}

export function appendBindQuery(redirectTo: string, nonce: string): string {
  const url = new URL(redirectTo);
  url.searchParams.set("bind", nonce);
  return url.toString();
}

export function fragmentSessionAllowed(input: {
  cookieBind: string | null;
  presentedBind: string | null;
  confirmed: boolean;
}): boolean {
  if (authBindMatches(input.cookieBind, input.presentedBind)) return true;
  return input.confirmed === true;
}

export function recoverySessionAllowed(input: {
  cookieRecovery: string | null;
  linkType?: string | null;
  nextPath?: string | null;
}): boolean {
  if (input.cookieRecovery === "1") return true;
  if (input.linkType === "recovery") return true;
  return input.nextPath === "/auth/reset";
}

export function cookieSecure(): boolean {
  return process.env.NODE_ENV === "production";
}
