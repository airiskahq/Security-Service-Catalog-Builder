import { NextResponse } from "next/server";
import { createClient as createSupabaseClient } from "@supabase/supabase-js";
import { normalizeEmail, validateEmail, validatePassword } from "@/lib/auth/credentials";
import { interpretMagicLinkError, magicLinkRedirectTo, MAGIC_LINK_NOTICE } from "@/lib/auth/magic-link";
import { friendlyAuthError, signInAuthError } from "@/lib/auth/messages";
import { normalizeSignupProfile, signupUserMetadata } from "@/lib/auth/profile";
import {
  appendBindQuery,
  AUTH_BIND_COOKIE,
  AUTH_BIND_MAX_AGE,
  cookieSecure,
  createAuthBindNonce,
} from "@/lib/auth/session-bind";
import { originFromRequestHeaders, publicSiteOrigin } from "@/lib/auth/site-origin";
import { RATE_LIMIT_MESSAGE } from "@/lib/security/copy";
import {
  clientAddress,
  enforceRateLimits,
  isRateLimitedMessage,
  serverRateLimitCaller,
  type RateLimitCaller,
} from "@/lib/security/rate-limit";
import { supabaseConfig } from "@/lib/supabase/env";

export type AuthAttemptKind = "sign_in" | "magic_link" | "sign_up" | "password_reset";

export type AuthAttemptClient = RateLimitCaller & {
  auth: {
    signInWithPassword: (input: { email: string; password: string }) => Promise<{
      data: { session: { access_token: string; refresh_token: string } | null };
      error: { message: string } | null;
    }>;
    signInWithOtp: (input: {
      email: string;
      options: { shouldCreateUser: boolean; emailRedirectTo: string };
    }) => Promise<{ error: { message: string } | null }>;
    signUp: (input: {
      email: string;
      password: string;
      options: { emailRedirectTo: string; data: { first_name: string; last_name: string; company?: string } };
    }) => Promise<{
      data: { session: { access_token: string; refresh_token: string } | null };
      error: { message: string } | null;
    }>;
    resetPasswordForEmail: (email: string, options: { redirectTo: string }) => Promise<{ error: { message: string } | null }>;
  };
};

type AttemptBody = {
  email?: unknown;
  password?: unknown;
  firstName?: unknown;
  lastName?: unknown;
  company?: unknown;
};

export async function runAuthAttempt(
  request: Request,
  kind: AuthAttemptKind,
  client?: AuthAttemptClient,
): Promise<Response> {
  if (!sameOrigin(request)) return json({ error: "That request was refused." }, 403);
  const body = await readBody(request);
  if (body === "too_large") return json({ error: "That request is too large." }, 413);
  if (!body) return json({ error: "That request could not be read." }, 400);

  const email = typeof body.email === "string" ? body.email : "";
  const emailError = validateEmail(email);
  if (emailError) return json({ error: emailError }, 400);
  const normalized = normalizeEmail(email);

  if (kind === "sign_in" || kind === "sign_up") {
    const password = typeof body.password === "string" ? body.password : "";
    const passwordError = validatePassword(password);
    if (passwordError) return json({ error: passwordError }, 400);
  }

  let profile: ReturnType<typeof normalizeSignupProfile> | null = null;
  if (kind === "sign_up") {
    try {
      profile = normalizeSignupProfile({
        firstName: typeof body.firstName === "string" ? body.firstName : "",
        lastName: typeof body.lastName === "string" ? body.lastName : "",
      });
    } catch (error) {
      const message = error instanceof Error && error.message.trim() ? error.message : "Enter your name.";
      return json({ error: message }, 400);
    }
  }

  const supabase = client ?? createEphemeralClient();
  if (!supabase) return json({ error: "Supabase is not configured." }, 503);

  const limiter = client ?? serverRateLimitCaller();
  try {
    await enforceRateLimits(limiter, [
      { action: `${kind}_ip`, material: clientAddress(request.headers) },
      { action: `${kind}_email`, material: normalized },
    ]);
  } catch (error) {
    const message = error instanceof Error ? error.message : "";
    if (isRateLimitedMessage(message)) return json({ error: RATE_LIMIT_MESSAGE }, 429);
    return json({ error: "That request could not be checked. Try again in a moment." }, 503);
  }

  let origin: string;
  try {
    origin = publicSiteOrigin(request);
  } catch {
    return json({ error: "That request could not be checked. Try again in a moment." }, 503);
  }
  const bindNonce = kind === "sign_in" ? null : createAuthBindNonce();
  if (kind === "magic_link") {
    const { error } = await supabase.auth.signInWithOtp({
      email: normalized,
      options: {
        shouldCreateUser: false,
        emailRedirectTo: appendBindQuery(magicLinkRedirectTo(origin), bindNonce ?? createAuthBindNonce()),
      },
    });
    const outcome = interpretMagicLinkError(error?.message ?? null);
    if (outcome === "rate") return json({ error: RATE_LIMIT_MESSAGE }, 429);
    if (outcome === "failed") return json({ error: "The sign-in link could not be sent. Try again in a moment." }, 502);
    return json({ notice: MAGIC_LINK_NOTICE }, 200, bindNonce);
  }

  if (kind === "password_reset") {
    const { error } = await supabase.auth.resetPasswordForEmail(normalized, {
      redirectTo: appendBindQuery(
        `${origin}/auth/callback?next=${encodeURIComponent("/auth/reset")}`,
        bindNonce ?? createAuthBindNonce(),
      ),
    });
    if (error && /rate limit|too many|only request this after|security purposes/i.test(error.message)) {
      return json({ error: RATE_LIMIT_MESSAGE }, 429);
    }
    return json({ notice: "If an account exists for that email, a reset link is on its way." }, 200, bindNonce);
  }

  if (kind === "sign_up") {
    if (!profile) return json({ error: "Enter your name." }, 400);
    const { data, error } = await supabase.auth.signUp({
      email: normalized,
      password: String(body.password),
      options: {
        emailRedirectTo: appendBindQuery(`${origin}/auth/callback?next=/catalog`, bindNonce ?? createAuthBindNonce()),
        data: signupUserMetadata(profile),
      },
    });
    if (error) {
      if (/rate limit|too many/i.test(error.message)) return json({ error: RATE_LIMIT_MESSAGE }, 429);
      return json({ error: friendlyAuthError(error.message) }, 400);
    }
    if (!data.session) {
      return json({ notice: "Check your email to confirm the account, then sign in." }, 200, bindNonce);
    }
    return json(
      {
        notice: null,
        accessToken: data.session.access_token,
        refreshToken: data.session.refresh_token,
      },
      200,
      bindNonce,
    );
  }

  const { data, error } = await supabase.auth.signInWithPassword({
    email: normalized,
    password: String(body.password),
  });
  if (error) {
    if (/rate limit|too many/i.test(error.message)) return json({ error: RATE_LIMIT_MESSAGE }, 429);
    return json({ error: signInAuthError(error.message) }, 401);
  }
  if (!data.session) return json({ error: "That email and password do not match." }, 401);
  return json(
    {
      accessToken: data.session.access_token,
      refreshToken: data.session.refresh_token,
    },
    200,
  );
}

/** Origin when the browser sent one, otherwise Referer. A missing or foreign value is refused. */
export function sameOrigin(request: Request): boolean {
  let expected: string;
  try {
    expected = new URL(publicSiteOrigin(request)).origin;
  } catch {
    return false;
  }
  const origin = request.headers.get("origin");
  if (origin) {
    try {
      return new URL(origin).origin === expected;
    } catch {
      return false;
    }
  }
  const referer = request.headers.get("referer");
  if (!referer) return false;
  try {
    return new URL(referer).origin === expected;
  } catch {
    return false;
  }
}

export function requestOrigin(request: { headers: { get(name: string): string | null } }): string {
  return originFromRequestHeaders(request.headers);
}

function createEphemeralClient(): AuthAttemptClient | null {
  const config = supabaseConfig();
  if (!config) return null;
  return createSupabaseClient(config.url, config.anonKey, {
    auth: { persistSession: false, autoRefreshToken: false, detectSessionInUrl: false },
  });
}

const MAX_AUTH_BODY_BYTES = 8_192;

async function readBody(request: Request): Promise<AttemptBody | null | "too_large"> {
  const lengthHeader = request.headers.get("content-length");
  if (lengthHeader) {
    const length = Number(lengthHeader);
    if (!Number.isFinite(length) || length < 0 || length > MAX_AUTH_BODY_BYTES) return "too_large";
  }
  try {
    const text = await readCappedText(request, MAX_AUTH_BODY_BYTES);
    if (text === "too_large") return "too_large";
    if (text == null) return null;
    const body = JSON.parse(text) as unknown;
    if (!body || typeof body !== "object") return null;
    return body as AttemptBody;
  } catch {
    return null;
  }
}

async function readCappedText(request: Request, maxBytes: number): Promise<string | null | "too_large"> {
  const reader = request.body?.getReader();
  if (!reader) {
    const text = await request.text();
    if (new TextEncoder().encode(text).length > maxBytes) return "too_large";
    return text;
  }
  const chunks: Uint8Array[] = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel();
      return "too_large";
    }
    chunks.push(value);
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(bytes);
}

function json(
  body: { error?: string; notice?: string | null; accessToken?: string; refreshToken?: string },
  status: number,
  bindNonce?: string | null,
): Response {
  const response = NextResponse.json(body, {
    status,
    headers: { "cache-control": "private, no-store" },
  });
  if (bindNonce) {
    response.cookies.set(AUTH_BIND_COOKIE, bindNonce, {
      httpOnly: true,
      sameSite: "lax",
      secure: cookieSecure(),
      path: "/",
      maxAge: AUTH_BIND_MAX_AGE,
    });
  }
  return response;
}

