import { readFileSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { authCallbackBootstrapHtml } from "@/lib/auth/callback-link";
import { isPublicPath } from "@/lib/auth/redirect";
import {
  appendBindQuery,
  authBindMatches,
  fragmentSessionAllowed,
  recoverySessionAllowed,
} from "@/lib/auth/session-bind";
import { emailFromAccessToken } from "@/lib/auth/token-email";
import { clientAddress } from "@/lib/security/rate-limit";

const sql = readFileSync(path.join(process.cwd(), "supabase/migrations/0023_wave3_auth_security_hardening.sql"), "utf8");
const callback = readFileSync(path.join(process.cwd(), "app/auth/callback/route.ts"), "utf8");
const login = readFileSync(path.join(process.cwd(), "components/login-panel.tsx"), "utf8");
const reset = readFileSync(path.join(process.cwd(), "app/auth/reset/page.tsx"), "utf8");
const catalog = readFileSync(path.join(process.cwd(), "app/actions/catalog.ts"), "utf8");
const workspace = readFileSync(path.join(process.cwd(), "app/actions/workspace.ts"), "utf8");
const attempt = readFileSync(path.join(process.cwd(), "lib/auth/attempt-gate.ts"), "utf8");
const envExample = readFileSync(path.join(process.cwd(), ".env.example"), "utf8");
const install = readFileSync(path.join(process.cwd(), "INSTALL.md"), "utf8");
const service = readFileSync(path.join(process.cwd(), "lib/supabase/service.ts"), "utf8");

describe("SSCB-09 and SSCB-10 token-only invites", () => {
  it("stops email-match joins and issues invitations for existing accounts", () => {
    expect(sql).toMatch(/create or replace function public\.ensure_practitioner_access\(\)/i);
    expect(sql).not.toMatch(/i\.email = v_email/);
    expect(sql).toMatch(/Confirm your email before accepting this invite/);
    expect(sql).toMatch(/email_confirmed_at is not null/);
    expect(sql).toMatch(/'status', 'invited'/);
    expect(sql).toMatch(/create or replace function public\.add_tenant_member/);
    expect(sql).not.toMatch(/^\s*alter table auth\./im);
    expect(sql).not.toMatch(/^\s*drop table/im);
  });
});

describe("SSCB-16 and SSCB-18 fragment session binding", () => {
  it("requires a browser bind or an explicit confirmation before setSession", () => {
    expect(callback).toMatch(/fragmentSessionAllowed/);
    expect(callback).toMatch(/confirm: true/);
    expect(login).toMatch(/\/auth\/callback/);
    expect(login).not.toMatch(/fetch\("\/auth\/callback"/);
    expect(authCallbackBootstrapHtml()).toContain("/auth/confirm");
    expect(authCallbackBootstrapHtml()).toContain("sscb_pending_session");
    expect(isPublicPath("/auth/confirm")).toBe(true);
    expect(fragmentSessionAllowed({ cookieBind: "abc", presentedBind: "abc", confirmed: false })).toBe(true);
    expect(fragmentSessionAllowed({ cookieBind: "abc", presentedBind: "nope", confirmed: false })).toBe(false);
    expect(fragmentSessionAllowed({ cookieBind: null, presentedBind: null, confirmed: true })).toBe(true);
    expect(authBindMatches("same-nonce", "same-nonce")).toBe(true);
    expect(appendBindQuery("https://catalog.example/auth/callback?next=%2Fcatalog", "nonce-1")).toContain("bind=nonce-1");
  });

  it("reads a display email from an access token without treating it as proof", () => {
    const payload = Buffer.from(JSON.stringify({ email: "ada@example.com" })).toString("base64url");
    expect(emailFromAccessToken(`aaa.${payload}.sig`)).toBe("ada@example.com");
    expect(emailFromAccessToken("not-a-token")).toBeNull();
  });
});

describe("SSCB-17 and SSCB-40 password reset and change", () => {
  it("allows reset only for a recovery session and requires the current password in profile", () => {
    expect(reset).toMatch(/passwordRecoveryReadyAction/);
    expect(reset).toMatch(/Reset link required/);
    expect(catalog).toMatch(/passwordRecoveryReadyAction/);
    expect(catalog).toMatch(/changePasswordAction/);
    expect(catalog).toMatch(/signInWithPassword/);
    expect(recoverySessionAllowed({ cookieRecovery: "1" })).toBe(true);
    expect(recoverySessionAllowed({ cookieRecovery: null, linkType: "recovery" })).toBe(true);
    expect(recoverySessionAllowed({ cookieRecovery: null, nextPath: "/catalog" })).toBe(false);
  });
});

describe("SSCB-31, SSCB-46, SSCB-48, and SSCB-68 rate limits", () => {
  it("revokes public execute and calls the limiter from the server-only client", () => {
    expect(sql).toMatch(/revoke all on function public\.enforce_rate_limit\(text, text\) from public, anon, authenticated/i);
    expect(sql).toMatch(/grant execute on function public\.enforce_rate_limit\(text, text\) to service_role/i);
    expect(sql).toMatch(/when 'callback_ip'/);
    expect(sql).toMatch(/when 'callback_token'/);
    expect(callback).toMatch(/callback_ip/);
    expect(callback).toMatch(/serverRateLimitCaller/);
    expect(attempt).toMatch(/serverRateLimitCaller/);
    expect(workspace).toMatch(/serverRateLimitCaller/);
    expect(service).toMatch(/SUPABASE_SERVICE_ROLE_KEY/);
    expect(service).not.toMatch(/NEXT_PUBLIC_SUPABASE_SERVICE_ROLE/);
    expect(envExample).toMatch(/SUPABASE_SERVICE_ROLE_KEY=/);
    expect(envExample).not.toMatch(/NEXT_PUBLIC_SUPABASE_SERVICE_ROLE/);
  });

  it("trusts platform IP headers and ignores a spoofed forwarded list", () => {
    expect(
      clientAddress(
        new Headers({
          "x-forwarded-for": "203.0.113.9, 198.51.100.2",
          "x-real-ip": "198.51.100.10",
        }),
      ),
    ).toBe("198.51.100.10");
    expect(clientAddress(new Headers({ "x-vercel-forwarded-for": "203.0.113.9, 198.51.100.4" }))).toBe("198.51.100.4");
    expect(clientAddress(new Headers({ "x-forwarded-for": "203.0.113.9" }))).toBe("unknown");
  });

  it("documents the Supabase Auth rate-limit posture", () => {
    expect(install).toMatch(/Confirm email/);
    expect(install).toMatch(/public anon key/);
    expect(install).toMatch(/SUPABASE_SERVICE_ROLE_KEY/);
  });
});

describe("SSCB-70 session revocation", () => {
  it("bans and unbans through the server-only Auth Admin API", () => {
    const revoke = readFileSync(path.join(process.cwd(), "lib/auth/session-revoke.ts"), "utf8");
    expect(workspace).toMatch(/revokeDeactivatedSessions/);
    expect(workspace).toMatch(/restoreReactivatedSessions/);
    expect(revoke).toMatch(/ban_duration/);
    expect(revoke).toMatch(/createServiceRoleClient/);
    expect(revoke).not.toMatch(/SUPABASE_SERVICE_ROLE_KEY/);
  });
});
