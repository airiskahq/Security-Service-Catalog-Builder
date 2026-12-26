import { isDemoPath } from "@/lib/demo/paths";

const PUBLIC_PATHS = ["/login", "/auth/callback", "/auth/confirm", "/auth/reset"];

/**
 * Password sign-in, magic link, sign-up, and password reset are POSTed here
 * before a session exists. The proxy must not redirect them to /login.
 */
const PUBLIC_API_PREFIX = "/api/auth/";

export function isPublicPath(pathname: string): boolean {
  if (isDemoPath(pathname)) return true;
  if (process.env.PHASE2_SCREENSHOTS === "1" && pathname.startsWith("/preview/phase2")) return true;
  if (pathname === "/api/auth" || pathname.startsWith(PUBLIC_API_PREFIX)) return true;
  return PUBLIC_PATHS.some((path) => pathname === path || pathname.startsWith(`${path}/`));
}

/** The demo must not refresh or read an auth session. */
export function proxySkipsSupabase(pathname: string): boolean {
  return isDemoPath(pathname);
}

/** Same-origin relative path only. Rejects protocol-relative and backslash tricks. */
export function safeNextPath(value: string | null | undefined, fallback = "/catalog"): string {
  if (!value) return fallback;
  const stripped = value.replace(/[\t\r\n]/g, "");
  const next = stripped.trim();
  if (next.length === 0 || next.length > 200) return fallback;
  if (!next.startsWith("/") || next.startsWith("//") || next.startsWith("/\\")) return fallback;
  if (next.includes("\\") || next.includes("://") || next.includes("\0")) return fallback;
  if (/[\t\r\n]/.test(next)) return fallback;
  return next;
}
