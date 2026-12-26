const LOCAL_HOSTS = new Set(["localhost", "127.0.0.1", "::1", "[::1]"]);

type HeaderReader = { get(name: string): string | null };

/** Canonical public origin from NEXT_PUBLIC_SITE_URL, when that value is a usable http(s) origin. */
export function configuredSiteOrigin(raw = process.env.NEXT_PUBLIC_SITE_URL): string | null {
  const value = raw?.trim() ?? "";
  if (!value) return null;
  try {
    const url = new URL(value);
    if (url.protocol !== "http:" && url.protocol !== "https:") return null;
    if (url.username || url.password) return null;
    return url.origin;
  } catch {
    return null;
  }
}

export function originFromRequestHeaders(headers: HeaderReader): string {
  const host = firstHeader(headers.get("x-forwarded-host")) ?? firstHeader(headers.get("host")) ?? "localhost";
  const forwarded = firstHeader(headers.get("x-forwarded-proto"));
  const proto = forwarded ?? (isLocalHostname(hostnameOf(host)) ? "http" : "https");
  return `${proto}://${host}`;
}

export function isLocalDevOrigin(origin: string): boolean {
  try {
    return isLocalHostname(new URL(origin).hostname);
  } catch {
    return false;
  }
}

/**
 * Auth emails and callback redirects use the configured site origin.
 * Request Host / X-Forwarded-Host are used only for localhost development.
 */
export function publicSiteOrigin(request?: { headers: HeaderReader }): string {
  const configured = configuredSiteOrigin();
  if (configured) return configured;
  if (request) {
    const headerOrigin = originFromRequestHeaders(request.headers);
    if (isLocalDevOrigin(headerOrigin)) return headerOrigin;
  }
  throw new Error("The site origin is not configured.");
}

function isLocalHostname(hostname: string): boolean {
  return LOCAL_HOSTS.has(hostname.toLowerCase());
}

function hostnameOf(host: string): string {
  try {
    return new URL(`http://${host}`).hostname;
  } catch {
    return host.split(":")[0] ?? host;
  }
}

function firstHeader(value: string | null): string | null {
  const first = value?.split(",")[0]?.trim() ?? "";
  return first.length > 0 ? first : null;
}
