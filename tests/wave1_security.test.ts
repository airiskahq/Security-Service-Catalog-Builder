import { readFileSync } from "node:fs";
import { afterEach, describe, expect, it } from "vitest";
import { accountIsDeactivated, deactivatedFromStatus } from "@/lib/auth/account-status";
import { runAuthAttempt, sameOrigin, type AuthAttemptClient } from "@/lib/auth/attempt-gate";
import { signInAuthError, SIGN_IN_FAILED_MESSAGE } from "@/lib/auth/messages";
import { safeNextPath } from "@/lib/auth/redirect";
import { configuredSiteOrigin, publicSiteOrigin } from "@/lib/auth/site-origin";
import { artifactCsvSection } from "@/lib/catalog/artifacts";
import { nextReviewDate } from "@/lib/catalog/compute";
import { servicesToCsv } from "@/lib/catalog/csv";
import { materializeFields } from "@/lib/catalog/fields";
import { parseCsv } from "@/lib/catalog/lookup-csv";
import { STARTER_LOOKUPS } from "@/lib/catalog/lookups";
import { buildService } from "@/lib/catalog/service";
import {
  csvEscape,
  neutralizeSpreadsheetText,
  restoreSpreadsheetText,
} from "@/lib/catalog/spreadsheet-text";
import type { Artifact, LookupOption, ServiceRecord } from "@/lib/catalog/types";
import { assertExportLogAllowed, EXPORT_LOG_LIMIT } from "@/lib/security/export-rate-limit";
import { assertStoredTenant } from "@/lib/server/tenant-guard";
import type { SupabaseClient } from "@supabase/supabase-js";

const fields = materializeFields("tenant", (key) => `field:${key}`);
const lookups: LookupOption[] = STARTER_LOOKUPS.map((seed) => ({
  id: seed.code,
  tenant_id: "tenant",
  field_key: seed.field_key,
  code: seed.code,
  label: seed.label,
  description: seed.description,
  code_prefix: seed.code_prefix,
  sort_order: seed.sort_order,
  is_active: true,
}));

afterEach(() => {
  delete process.env.NEXT_PUBLIC_SITE_URL;
});

describe("SSCB-07 and SSCB-42 spreadsheet neutralization", () => {
  it("neutralizes formulas hidden behind leading whitespace or control characters", () => {
    expect(neutralizeSpreadsheetText(" =HYPERLINK(\"http://evil.example\")")).toBe("' =HYPERLINK(\"http://evil.example\")");
    expect(neutralizeSpreadsheetText("\n=CMD()")).toBe("'\n=CMD()");
    expect(neutralizeSpreadsheetText("\t+1+1")).toBe("'\t+1+1");
    expect(neutralizeSpreadsheetText("\r@SUM(A1)")).toBe("'\r@SUM(A1)");
    expect(neutralizeSpreadsheetText("=CMD()")).toBe("'=CMD()");
  });

  it("leaves negative numbers and phone numbers unchanged", () => {
    expect(neutralizeSpreadsheetText("-12.5")).toBe("-12.5");
    expect(neutralizeSpreadsheetText("+1 (555) 010-0199")).toBe("+1 (555) 010-0199");
    expect(csvEscape("-3")).toBe("-3");
    expect(csvEscape("+1-555-0100")).toBe("+1-555-0100");
  });

  it("round-trips a neutralized CSV cell through parseCsv", () => {
    const exported = csvEscape(" =HYPERLINK(\"http://evil.example\")");
    const parsed = parseCsv(`name\r\n${exported}\r\n`);
    expect(parsed[1]?.[0]).toBe(" =HYPERLINK(\"http://evil.example\")");
    expect(restoreSpreadsheetText(neutralizeSpreadsheetText("-12.5"))).toBe("-12.5");
  });

  it("neutralizes catalog and artifact CSV exports after leading whitespace", () => {
    const service = buildService("tenant", {
      service_code: "SVC-001",
      name: "Watch",
      category: "secops",
      status: "active",
      service_tier: "tier_0",
      summary: " =HYPERLINK(\"http://evil.example\")",
      owner_team: "soc",
    });
    const csv = servicesToCsv([service], fields, lookups, "public");
    expect(csv).toContain("' =HYPERLINK(\"\"http://evil.example\"\")");

    const artifact: Artifact = {
      id: "art-1",
      tenant_id: "tenant",
      name: "Runbook",
      artifact_type: "procedure",
      owner_team: "soc",
      status: "active",
      version: "1.0",
      review_cadence: "annual",
      last_reviewed_date: "2026-01-15",
      next_review_date: "2027-01-15",
      link_url: "https://example.com/runbook",
      description: "\n=CMD()",
      visibility: "public",
      created_at: "2026-01-01T00:00:00.000Z",
      updated_at: "2026-01-01T00:00:00.000Z",
      created_by: null,
      updated_by: null,
    };
    const section = artifactCsvSection({
      artifacts: [artifact],
      links: [],
      services: [service] as ServiceRecord[],
      lookups,
      audience: "public",
      includeServiceCode: false,
      today: "2026-01-20",
      marking: null,
    });
    expect(section).toContain("'\n=CMD()");
  });
});

describe("SSCB-11 through SSCB-15 and SSCB-21 tenant guards", () => {
  it("rejects a stored workspace that does not match the authorized tenant", async () => {
    const supabase = fakeTenantClient("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb");
    await expect(
      assertStoredTenant(supabase, "services", "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "cccccccc-cccc-4ccc-8ccc-cccccccccccc"),
    ).rejects.toThrow(/another workspace/);
  });

  it("allows a new row and a matching stored workspace", async () => {
    const missing = fakeTenantClient(null);
    await expect(
      assertStoredTenant(missing, "artifacts", "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "cccccccc-cccc-4ccc-8ccc-cccccccccccc"),
    ).resolves.toBeNull();
    const matching = fakeTenantClient("cccccccc-cccc-4ccc-8ccc-cccccccccccc");
    await expect(
      assertStoredTenant(matching, "export_profiles", "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "cccccccc-cccc-4ccc-8ccc-cccccccccccc"),
    ).resolves.toBe("cccccccc-cccc-4ccc-8ccc-cccccccccccc");
  });

  it("pins stored tenant and archive state in the save actions", () => {
    const catalog = readFileSync("app/actions/catalog.ts", "utf8");
    const guard = readFileSync("lib/server/guard.ts", "utf8");
    expect(catalog).toContain("assertStoredTenant");
    expect(catalog).toContain("archived_at: archivedAt");
    expect(catalog).toContain("That service belongs to another workspace.");
    expect(catalog).toContain("That link belongs to another workspace.");
    expect(guard).toContain('select("tenant_id, owner_id")');
    expect(guard).toContain("storedTenant !== tenantId");
  });
});

describe("SSCB-19 safeNextPath whitespace", () => {
  it("does not keep a tab, CR, or LF that the URL parser would turn into //", () => {
    expect(safeNextPath("/\t/evil.example")).toBe("/catalog");
    expect(safeNextPath("/\r/evil.example")).toBe("/catalog");
    expect(safeNextPath("/\n/evil.example")).toBe("/catalog");
    expect(safeNextPath("/catalog")).toBe("/catalog");
    expect(new URL(safeNextPath("/\t/evil.example"), "https://catalog.example").origin).toBe("https://catalog.example");
  });
});

describe("SSCB-20 cadence prototype keys", () => {
  it("ignores inherited Object keys and non-numeric cadence values", () => {
    expect(nextReviewDate("2026-01-15", "constructor")).toBeNull();
    expect(nextReviewDate("2026-01-15", "toString")).toBeNull();
    expect(nextReviewDate("2026-01-15", "quarterly")).toBe("2026-04-15");
    expect(nextReviewDate("2026-01-15", "on_change")).toBeNull();
  });
});

describe("SSCB-41 and SSCB-65 site origin pinning", () => {
  it("uses NEXT_PUBLIC_SITE_URL and ignores a spoofed Host on a public deployment", () => {
    process.env.NEXT_PUBLIC_SITE_URL = "https://catalog.example";
    expect(configuredSiteOrigin()).toBe("https://catalog.example");
    const request = {
      headers: new Headers({
        host: "evil.example",
        "x-forwarded-host": "evil.example",
        "x-forwarded-proto": "https",
      }),
    };
    expect(publicSiteOrigin(request)).toBe("https://catalog.example");
  });

  it("falls back to request headers only for localhost", () => {
    const local = { headers: new Headers({ host: "localhost:3000" }) };
    expect(publicSiteOrigin(local)).toBe("http://localhost:3000");
    const remote = { headers: new Headers({ host: "evil.example", "x-forwarded-proto": "https" }) };
    expect(() => publicSiteOrigin(remote)).toThrow(/not configured/);
  });

  it("builds callback redirects from the configured origin", () => {
    const route = readFileSync("app/auth/callback/route.ts", "utf8");
    expect(route).toContain("publicSiteOrigin");
    expect(route).toContain("callbackOrigin");
    expect(route).not.toContain("new URL(path, url.origin)");
    const mail = readFileSync("lib/auth/invite-mail.ts", "utf8");
    expect(mail).toContain("publicSiteOrigin");
    const example = readFileSync(".env.example", "utf8");
    expect(example).toContain("NEXT_PUBLIC_SITE_URL=");
  });
});

describe("SSCB-43, SSCB-44, and SSCB-45 action limits", () => {
  it("caps field saves and owner imports, and rate-limits export audit writes", async () => {
    const catalog = readFileSync("app/actions/catalog.ts", "utf8");
    const workspace = readFileSync("app/actions/workspace.ts", "utf8");
    expect(catalog).toContain("fields.length > 200");
    expect(catalog).toContain("assertExportLogAllowed");
    expect(workspace).toContain("rows.length > 500");

    const allowed = fakeAuditClient(EXPORT_LOG_LIMIT - 1);
    await expect(assertExportLogAllowed(allowed, "user-1", "tenant-1")).resolves.toBeUndefined();
    const blocked = fakeAuditClient(EXPORT_LOG_LIMIT);
    await expect(assertExportLogAllowed(blocked, "user-1", "tenant-1")).rejects.toThrow(/rate_limited/);
    const failed = fakeAuditClient(0, "permission denied");
    await expect(assertExportLogAllowed(failed, "user-1", "tenant-1")).rejects.toThrow(/could not be recorded/);
  });
});

describe("SSCB-47 deactivation fail-closed", () => {
  it("treats unexpected status errors as deactivated and keeps the missing-table exception", async () => {
    expect(deactivatedFromStatus({ errorMessage: "timeout", deactivatedAt: null })).toBe(true);
    expect(deactivatedFromStatus({ errorMessage: "account_status does not exist", deactivatedAt: null })).toBe(false);
    const deactivated = await accountIsDeactivated({
      auth: { getUser: async () => ({ data: { user: { id: "user-1" } }, error: { message: "upstream failed" } }) },
    } as unknown as SupabaseClient);
    expect(deactivated).toBe(true);
  });
});

describe("SSCB-66 and SSCB-67 auth request handling", () => {
  it("rejects an oversized auth body before parsing JSON", async () => {
    process.env.NEXT_PUBLIC_SITE_URL = "http://catalog.example";
    const gate = fakeAuthClient();
    const huge = "x".repeat(9_000);
    const response = await runAuthAttempt(
      new Request("http://catalog.example/api/auth/sign-in", {
        method: "POST",
        headers: {
          origin: "http://catalog.example",
          host: "catalog.example",
          "content-type": "application/json",
          "content-length": String(huge.length),
        },
        body: JSON.stringify({ email: "ada@example.com", password: huge }),
      }),
      "sign_in",
      gate,
    );
    expect(response.status).toBe(413);
  });

  it("returns one generic sign-in error for unmatched Auth failures", async () => {
    process.env.NEXT_PUBLIC_SITE_URL = "http://catalog.example";
    expect(signInAuthError("Email not confirmed")).toBe(SIGN_IN_FAILED_MESSAGE);
    expect(signInAuthError("Invalid login credentials")).toBe(SIGN_IN_FAILED_MESSAGE);
    expect(signInAuthError("Request rate limit reached")).toMatch(/too many attempts/i);

    const gate = fakeAuthClient("Email not confirmed");
    const response = await runAuthAttempt(
      new Request("http://catalog.example/api/auth/sign-in", {
        method: "POST",
        headers: {
          origin: "http://catalog.example",
          host: "catalog.example",
          "content-type": "application/json",
        },
        body: JSON.stringify({ email: "ada@example.com", password: "correct-horse" }),
      }),
      "sign_in",
      gate,
    );
    expect(response.status).toBe(401);
    expect(await response.json()).toEqual({ error: SIGN_IN_FAILED_MESSAGE });
    expect(sameOrigin(new Request("http://catalog.example/api/auth/sign-in", {
      method: "POST",
      headers: { origin: "http://catalog.example", host: "evil.example" },
    }))).toBe(true);
  });
});

function fakeTenantClient(tenantId: string | null): SupabaseClient {
  return {
    from: () => ({
      select: () => ({
        eq: () => ({
          maybeSingle: async () => ({
            data: tenantId ? { tenant_id: tenantId } : null,
            error: null,
          }),
        }),
      }),
    }),
  } as unknown as SupabaseClient;
}

function fakeAuditClient(count: number, errorMessage?: string): SupabaseClient {
  const result = {
    count,
    error: errorMessage ? { message: errorMessage } : null,
  };
  const chain = {
    select: () => chain,
    eq: () => chain,
    gte: async () => result,
  };
  return {
    from: () => chain,
  } as unknown as SupabaseClient;
}

function fakeAuthClient(signInError?: string): AuthAttemptClient {
  return {
    rpc: async () => ({ error: null }),
    auth: {
      signInWithPassword: async () =>
        signInError
          ? { data: { session: null }, error: { message: signInError } }
          : { data: { session: { access_token: "access", refresh_token: "refresh" } }, error: null },
      signInWithOtp: async () => ({ error: null }),
      signUp: async () => ({ data: { session: null }, error: null }),
      resetPasswordForEmail: async () => ({ error: null }),
    },
  };
}
