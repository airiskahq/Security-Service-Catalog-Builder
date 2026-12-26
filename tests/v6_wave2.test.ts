import { readFileSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";

const sql = readFileSync(path.join(process.cwd(), "supabase/migrations/0022_wave2_security_hardening.sql"), "utf8");
const guard = readFileSync(path.join(process.cwd(), "lib/server/guard.ts"), "utf8");
const remote = readFileSync(path.join(process.cwd(), "lib/data/remote.ts"), "utf8");
const catalog = readFileSync(path.join(process.cwd(), "app/actions/catalog.ts"), "utf8");
const workspace = readFileSync(path.join(process.cwd(), "app/actions/workspace.ts"), "utf8");

describe("wave 2 security hardening migration", () => {
  it("stays idempotent and scoped to public catalog objects", () => {
    expect(sql).toMatch(/create or replace function public\.preview_invitation\(p_token text\)/i);
    expect(sql).toMatch(/drop policy if exists/i);
    expect(sql).toMatch(/drop trigger if exists/i);
    expect(sql).not.toMatch(/^\s*drop table/im);
    expect(sql).not.toMatch(/^\s*drop schema/im);
    expect(sql).not.toMatch(/^\s*alter table[^;]*drop column/im);
  });

  it("hardens invite and membership RPCs", () => {
    expect(sql).toMatch(/This invite was already accepted/);
    expect(sql).toMatch(/token = public\.new_invite_token\(\)/);
    expect(sql).toMatch(/for update/i);
    expect(sql).toMatch(/invite_issuer_can_grant/);
    expect(sql).toMatch(/accepted_invite/);
    expect(sql).toMatch(/Only a platform owner can resend an ownership invite/);
    expect(sql).toMatch(/That invite is no longer pending/);
    expect(sql).toMatch(/assert_admin_remains/);
    expect(sql).toMatch(/Only a platform owner can remove a platform owner/);
    expect(sql).toMatch(/pending ownership invite/);
  });

  it("pins tenant_id and protects workspace settings", () => {
    for (const table of [
      "services",
      "artifacts",
      "artifact_service_links",
      "service_outcome_mappings",
      "field_definitions",
      "lookup_options",
      "service_owners",
      "export_profiles",
    ]) {
      expect(sql).toMatch(new RegExp(`before update on public\\.${table}`, "i"));
    }
    expect(sql).toMatch(/revoke insert, update, delete on table public\.tenants from authenticated/i);
    expect(sql).toMatch(/save_tenant_logo/);
    expect(sql).toMatch(/save_tenant_code_mode/);
    expect(sql).toMatch(/save_catalog_columns/);
    expect(sql).toMatch(/tenants_logo_url_check/);
    expect(sql).toMatch(/enforce_default_export_profile_tenant/);
  });

  it("enforces deactivation and smaller RLS limits", () => {
    expect(sql).toMatch(/user_profiles_update[\s\S]*account_is_active\(\)/);
    expect(sql).toMatch(/frameworks_select[\s\S]*account_is_active\(\)/);
    expect(sql).toMatch(/This account is deactivated/);
    expect(sql).toMatch(/table_name is distinct from 'workspace_invitations'/);
    expect(sql).toMatch(/created_by := auth\.uid\(\)/);
    expect(sql).toMatch(/jsonb_array_length\(p_rows\) > 5000/);
    expect(sql).toMatch(/jsonb_array_length\(p_rows\) > 500/);
    expect(sql).toMatch(/provision_tenant/);
    expect(sql).toMatch(/can_access_tenant\(tenant_id\)/);
    expect(sql).toMatch(/lock_platform_owners/);
    expect(sql).toMatch(/revoke insert, update, delete on table public\.framework_elements from authenticated/i);
  });
});

describe("wave 2 app wiring", () => {
  it("rejects deactivated sessions and writes tenant settings through RPCs", () => {
    expect(guard).toMatch(/accountIsDeactivated/);
    expect(remote).toMatch(/save_tenant_logo/);
    expect(remote).toMatch(/save_tenant_code_mode/);
    expect(remote).toMatch(/save_catalog_columns/);
    expect(remote).not.toMatch(/from\("tenants"\)\.update/);
    expect(catalog).toMatch(/updatePasswordAction/);
    expect(workspace).toMatch(/Import at most 500 owners/);
  });
});
