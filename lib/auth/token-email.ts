/** Display-only email from an unverified JWT payload. The callback still verifies the tokens. */
export function emailFromAccessToken(token: string): string | null {
  const parts = token.split(".");
  if (parts.length < 2) return null;
  try {
    const padded = parts[1].replace(/-/g, "+").replace(/_/g, "/");
    const json = decodeBase64(padded);
    const payload = JSON.parse(json) as { email?: unknown };
    return typeof payload.email === "string" && payload.email.includes("@") ? payload.email : null;
  } catch {
    return null;
  }
}

function decodeBase64(value: string): string {
  if (typeof atob === "function") return atob(value);
  return Buffer.from(value, "base64").toString("utf8");
}
