import { type EmailOtpType } from "@supabase/supabase-js";
import { NextResponse, type NextRequest } from "next/server";
import { accountIsDeactivated } from "@/lib/auth/account-status";
import { sameOrigin } from "@/lib/auth/attempt-gate";
import { authCallbackBootstrapHtml, callbackRoutePlan, readCallbackField } from "@/lib/auth/callback-link";
import { authCallbackDestination } from "@/lib/auth/magic-link";
import { profileIsIncomplete } from "@/lib/auth/profile";
import { safeNextPath } from "@/lib/auth/redirect";
import {
  AUTH_BIND_COOKIE,
  fragmentSessionAllowed,
  PASSWORD_RECOVERY_COOKIE,
  PASSWORD_RECOVERY_MAX_AGE,
  cookieSecure,
  recoverySessionAllowed,
} from "@/lib/auth/session-bind";
import { publicSiteOrigin } from "@/lib/auth/site-origin";
import { loadSessionProfile } from "@/lib/data/remote";
import { clientAddress, enforceRateLimits, isRateLimitedMessage, serverRateLimitCaller } from "@/lib/security/rate-limit";
import { createClient } from "@/lib/supabase/server";
import { isSupabaseConfigured } from "@/lib/supabase/env";

export async function GET(request: NextRequest) {
  const url = new URL(request.url);
  const next = safeNextPath(url.searchParams.get("next"));
  if (!isSupabaseConfigured()) {
    return NextResponse.redirect(new URL("/", callbackOrigin(request, url.origin)));
  }

  const plan = callbackRoutePlan(url.searchParams);
  const code = url.searchParams.get("code");
  const tokenHash = url.searchParams.get("token_hash");
  const type = url.searchParams.get("type");
  if (plan === "exchange-code" || plan === "verify-otp") {
    const limited = await limitCallback(request, code ?? tokenHash);
    if (limited) return limited;
  }
  const supabase = await createClient();
  let verified = false;
  if (plan === "exchange-code" && code) {
    const { error } = await supabase.auth.exchangeCodeForSession(code);
    verified = !error;
  } else if (plan === "verify-otp" && tokenHash && type) {
    const { error } = await supabase.auth.verifyOtp({
      type: type as EmailOtpType,
      token_hash: tokenHash,
    });
    verified = !error;
  }

  if (verified) {
    const path = await settleVerifiedSession(supabase, next, type);
    const response = NextResponse.redirect(new URL(path, callbackOrigin(request, url.origin)));
    stampRecoveryCookie(response, type, next);
    return response;
  }

  // No server-visible credential, or the code exchange failed. Invite links put
  // access_token in the fragment, which only the browser can read. Stay on this URL.
  const nonce = request.headers.get("x-nonce");
  const headers: Record<string, string> = {
    "content-type": "text/html; charset=utf-8",
    "cache-control": "private, no-store",
  };
  const csp = request.headers.get("content-security-policy");
  if (csp) headers["content-security-policy"] = csp;
  return new NextResponse(authCallbackBootstrapHtml(nonce), {
    status: 200,
    headers,
  });
}

export async function POST(request: NextRequest) {
  if (!sameOrigin(request)) {
    return NextResponse.json(
      { error: "That request was refused." },
      { status: 403, headers: { "cache-control": "private, no-store" } },
    );
  }
  if (!isSupabaseConfigured()) {
    return NextResponse.json({ path: "/" });
  }
  let body: unknown;
  try {
    body = await request.json();
  } catch {
    body = null;
  }
  const record = body && typeof body === "object" ? (body as Record<string, unknown>) : {};
  const next = safeNextPath(typeof record.next === "string" ? record.next : null);
  const accessToken = readCallbackField(record.accessToken);
  const refreshToken = readCallbackField(record.refreshToken);
  const linkType = readCallbackField(record.type, 32);
  const presentedBind = readCallbackField(record.bind, 128);
  const confirmed = record.confirmed === true;
  const hashError = readCallbackField(record.error, 200);
  if (hashError && !(accessToken && refreshToken)) {
    const destination = authCallbackDestination({ verified: false, deactivated: false, next, linkType });
    return NextResponse.json({ path: destination.path });
  }
  if (!accessToken || !refreshToken) {
    const destination = authCallbackDestination({ verified: false, deactivated: false, next, linkType });
    return NextResponse.json({ path: destination.path });
  }

  const cookieBind = request.cookies.get(AUTH_BIND_COOKIE)?.value ?? null;
  if (!fragmentSessionAllowed({ cookieBind, presentedBind, confirmed })) {
    return NextResponse.json(
      { confirm: true, path: `/auth/confirm?next=${encodeURIComponent(next)}` },
      { headers: { "cache-control": "private, no-store" } },
    );
  }

  const limited = await limitCallback(request, accessToken);
  if (limited) return limited;

  const supabase = await createClient();
  const { error } = await supabase.auth.setSession({ access_token: accessToken, refresh_token: refreshToken });
  if (error) {
    const destination = authCallbackDestination({ verified: false, deactivated: false, next, linkType });
    return NextResponse.json({ path: destination.path });
  }
  const path = await settleVerifiedSession(supabase, next, linkType);
  const response = NextResponse.json({ path });
  stampRecoveryCookie(response, linkType, next);
  if (cookieBind) response.cookies.set(AUTH_BIND_COOKIE, "", { path: "/", maxAge: 0 });
  return response;
}

async function limitCallback(request: NextRequest, secret: string | null): Promise<NextResponse | null> {
  try {
    await enforceRateLimits(serverRateLimitCaller(), [
      { action: "callback_ip", material: clientAddress(request.headers) },
      { action: "callback_token", material: secret },
    ]);
    return null;
  } catch (error) {
    const message = error instanceof Error ? error.message : "";
    if (isRateLimitedMessage(message)) {
      return NextResponse.json(
        { error: "Too many attempts. Try again in a few minutes.", path: "/login?error=auth" },
        { status: 429, headers: { "cache-control": "private, no-store" } },
      );
    }
    return NextResponse.json(
      { error: "That request could not be checked. Try again in a moment.", path: "/login?error=auth" },
      { status: 503, headers: { "cache-control": "private, no-store" } },
    );
  }
}

function stampRecoveryCookie(response: NextResponse, linkType: string | null, next: string): void {
  if (!recoverySessionAllowed({ cookieRecovery: null, linkType, nextPath: next })) return;
  response.cookies.set(PASSWORD_RECOVERY_COOKIE, "1", {
    httpOnly: true,
    sameSite: "lax",
    secure: cookieSecure(),
    path: "/",
    maxAge: PASSWORD_RECOVERY_MAX_AGE,
  });
}

function callbackOrigin(request: NextRequest, fallbackOrigin: string): string {
  try {
    return publicSiteOrigin(request);
  } catch {
    return fallbackOrigin.startsWith("http://localhost") || fallbackOrigin.startsWith("http://127.0.0.1")
      ? fallbackOrigin
      : "http://localhost:3000";
  }
}

async function settleVerifiedSession(
  supabase: Awaited<ReturnType<typeof createClient>>,
  next: string,
  linkType: string | null,
): Promise<string> {
  const deactivated = await accountIsDeactivated(supabase);
  let accountReady = false;
  if (!deactivated) {
    try {
      const { data } = await supabase.auth.getUser();
      if (data.user) {
        const profile = await loadSessionProfile(supabase, data.user);
        accountReady = Boolean(profile && !profileIsIncomplete(profile));
      }
    } catch {
      accountReady = false;
    }
  }
  const destination = authCallbackDestination({
    verified: true,
    deactivated,
    next,
    accountReady,
    linkType,
  });
  if (destination.signOut) await supabase.auth.signOut();
  return destination.path;
}
