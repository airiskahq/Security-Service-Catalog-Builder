"use server";

import { headers } from "next/headers";
import { normalizeEmail, validateEmail, validatePassword } from "@/lib/auth/credentials";
import { sendInviteNotice } from "@/lib/auth/invite-mail";
import { isWorkspaceRole, plainDatabaseMessage, readableFinishInviteError, readableInviteError } from "@/lib/auth/invites";
import { normalizeAccountProfile } from "@/lib/auth/profile";
import { isUuid } from "@/lib/auth/ids";
import type { PlannedOwnerImport } from "@/lib/catalog/owner-names";
import { auditFromRow, persistUserProfile } from "@/lib/data/remote";
import type { AuditEntry, Role } from "@/lib/catalog/types";
import { createAuthedClient, loadOwnMemberships } from "@/lib/server/guard";
import { fail, ok, type ActionResult } from "@/lib/server/result";
import { clientAddress, enforceRateLimits, serverRateLimitCaller } from "@/lib/security/rate-limit";
import { restoreReactivatedSessions, revokeDeactivatedSessions } from "@/lib/auth/session-revoke";

export async function cancelInviteAction(inviteId: string): Promise<ActionResult<null>> {
  try {
    if (!isUuid(inviteId)) throw new Error("That invite is not valid.");
    const { supabase } = await createAuthedClient();
    const { error } = await supabase.rpc("cancel_workspace_invitation", { p_invite: inviteId });
    if (error) throw new Error(plainDatabaseMessage(error.message, "The invite could not be cancelled. Try again."));
    return ok(null);
  } catch (error) {
    return fail(error);
  }
}

export async function resendInviteAction(inviteId: string): Promise<ActionResult<{ notice: string }>> {
  try {
    if (!isUuid(inviteId)) throw new Error("That invite is not valid.");
    const { supabase } = await createAuthedClient();
    const { data, error } = await supabase.rpc("resend_workspace_invitation", { p_invite: inviteId });
    if (error) throw new Error(readableInviteError(error.message));
    const record = data && typeof data === "object" ? (data as Record<string, unknown>) : {};
    const role = typeof record.role === "string" && isWorkspaceRole(record.role) ? record.role : "viewer";
    const mailed = await sendInviteNotice({
      email: typeof record.email === "string" ? record.email : "",
      token: typeof record.token === "string" ? record.token : null,
      workspaceName: typeof record.workspace_name === "string" ? record.workspace_name : "your workspace",
      role,
      kind: "invited",
      resent: true,
    });
    return ok({ notice: mailed.detail });
  } catch (error) {
    return fail(error);
  }
}

export async function setMemberRoleAction(tenantId: string, userId: string, role: Role): Promise<ActionResult<null>> {
  try {
    if (!isUuid(tenantId) || !isUuid(userId)) throw new Error("That member is not valid.");
    if (!isWorkspaceRole(role) && role !== "platform_owner") throw new Error("Unknown role.");
    const { supabase } = await createAuthedClient();
    const { error } = await supabase.rpc("set_member_role", { p_tenant: tenantId, p_user: userId, p_role: role });
    if (error) throw new Error(error.message);
    return ok(null);
  } catch (error) {
    return fail(error);
  }
}

export async function removeMemberAction(tenantId: string, userId: string): Promise<ActionResult<null>> {
  try {
    if (!isUuid(tenantId) || !isUuid(userId)) throw new Error("That member is not valid.");
    const { supabase } = await createAuthedClient();
    const { error } = await supabase.rpc("remove_tenant_member", { p_tenant: tenantId, p_user: userId });
    if (error) throw new Error(error.message);
    return ok(null);
  } catch (error) {
    return fail(error);
  }
}

function migrationMissing(message: string): boolean {
  return /schema cache|could not find the function/i.test(message);
}

async function assertSiteAdmin(supabase: Awaited<ReturnType<typeof createAuthedClient>>["supabase"], userId: string): Promise<void> {
  const rows = await loadOwnMemberships(supabase, userId);
  if (!rows.some((row) => row.role === "platform_owner")) {
    throw new Error("Only a platform owner can do that.");
  }
}

export async function deleteWorkspaceAction(tenantId: string, name: string): Promise<ActionResult<null>> {
  try {
    if (!isUuid(tenantId)) throw new Error("That workspace is not valid.");
    const trimmed = name.trim();
    if (!trimmed) throw new Error("Type the workspace name to confirm deletion.");
    const { supabase, user } = await createAuthedClient();
    await assertSiteAdmin(supabase, user.id);
    const { error } = await supabase.rpc("delete_workspace", { p_tenant: tenantId, p_name: trimmed });
    if (error) {
      if (migrationMissing(error.message)) {
        throw new Error("Apply the latest database update before deleting a workspace.");
      }
      throw new Error(error.message);
    }
    return ok(null);
  } catch (error) {
    return fail(error);
  }
}

export async function transferWorkspaceOwnerAction(input: {
  tenantId: string;
  userId?: string | null;
  email?: string | null;
}): Promise<ActionResult<{ notice: string }>> {
  try {
    if (!isUuid(input.tenantId)) throw new Error("That workspace is not valid.");
    const userId = input.userId && isUuid(input.userId) ? input.userId : null;
    const rawEmail = input.email?.trim() ?? "";
    if (userId && rawEmail) throw new Error("Choose a member or an email.");
    if (!userId && !rawEmail) throw new Error("Choose a member or enter an email.");
    if (rawEmail) {
      const emailError = validateEmail(rawEmail);
      if (emailError) throw new Error(emailError);
    }
    const { supabase, user } = await createAuthedClient();
    await assertSiteAdmin(supabase, user.id);
    const { data, error } = await supabase.rpc("transfer_workspace_owner", {
      p_tenant: input.tenantId,
      p_user: userId,
      p_email: rawEmail ? normalizeEmail(rawEmail) : null,
    });
    if (error) {
      if (migrationMissing(error.message)) {
        throw new Error("Apply the latest database update before transferring ownership.");
      }
      throw new Error(plainDatabaseMessage(error.message, "Ownership could not be transferred. Try again."));
    }
    const record = data && typeof data === "object" ? (data as Record<string, unknown>) : {};
    const status = record.status === "invited" ? "invited" : "owner";
    if (status === "invited") {
      const mailed = await sendInviteNotice({
        email: typeof record.email === "string" ? record.email : normalizeEmail(rawEmail),
        token: typeof record.token === "string" ? record.token : null,
        workspaceName: typeof record.workspace_name === "string" ? record.workspace_name : "your workspace",
        role: "tenant_admin",
        kind: "invited",
      });
      return ok({
        notice: `${mailed.detail} They become the owner when they accept. The current owner stays owner until then.`,
      });
    }
    return ok({ notice: "Ownership transferred. The previous owner is now an Admin." });
  } catch (error) {
    return fail(error);
  }
}

export async function saveWorkspaceSettingsAction(input: {
  tenantId: string;
  distributionPublic: string;
  distributionInternal: string;
  exportFormat: string;
  exportProfileId: string;
  /** `public`, `full`, or blank when a saved profile is the default. */
  exportFieldSet?: string;
  reminderEnabled: boolean;
  markReminderSeen?: boolean;
}): Promise<ActionResult<null>> {
  try {
    if (!isUuid(input.tenantId)) throw new Error("That workspace is not valid.");
    if (input.exportProfileId && !isUuid(input.exportProfileId)) throw new Error("That export profile is not valid.");
    const fieldSet = input.exportFieldSet === "full" ? "full" : input.exportFieldSet === "public" ? "public" : null;
    const { supabase } = await createAuthedClient();
    const args = {
      p_tenant: input.tenantId,
      p_distribution_public: input.distributionPublic,
      p_distribution_internal: input.distributionInternal,
      p_format: input.exportFormat,
      p_profile: input.exportProfileId || null,
      p_reminder: input.reminderEnabled,
      p_mark_reminder_seen: Boolean(input.markReminderSeen),
    };
    const saved = await supabase.rpc("save_workspace_settings", { ...args, p_field_set: fieldSet });
    if (saved.error && /schema cache|could not find the function|save_workspace_settings/i.test(saved.error.message)) {
      if (fieldSet === "full") {
        throw new Error("Apply the latest database update before saving Full catalog as the default.");
      }
      const retry = await supabase.rpc("save_workspace_settings", args);
      if (retry.error) throw new Error(retry.error.message);
      return ok(null);
    }
    if (saved.error) throw new Error(saved.error.message);
    return ok(null);
  } catch (error) {
    return fail(error);
  }
}

export async function saveOwnerAction(input: {
  tenantId: string;
  id?: string | null;
  firstName: string;
  lastName: string;
  email: string;
  title: string;
  teamCode: string;
  userId: string;
}): Promise<ActionResult<{ id: string }>> {
  try {
    if (!isUuid(input.tenantId)) throw new Error("That workspace is not valid.");
    if (input.userId && !isUuid(input.userId)) throw new Error("That account is not valid.");
    const { supabase } = await createAuthedClient();
    const { data, error } = await supabase.rpc("upsert_service_owner", {
      p_tenant: input.tenantId,
      p_owner: {
        id: input.id || null,
        first_name: input.firstName,
        last_name: input.lastName,
        email: input.email,
        title: input.title,
        team_code: input.teamCode,
        user_id: input.userId || null,
        history_reason: "edit",
      },
    });
    if (error) throw new Error(error.message);
    if (typeof data !== "string" || !isUuid(data)) throw new Error("The owner could not be saved.");
    return ok({ id: data });
  } catch (error) {
    return fail(error);
  }
}

export async function archiveOwnerAction(
  ownerId: string,
  replacementId: string | null,
): Promise<ActionResult<{ services: number }>> {
  try {
    if (!isUuid(ownerId)) throw new Error("That owner is not valid.");
    if (replacementId && !isUuid(replacementId)) throw new Error("That replacement owner is not valid.");
    const { supabase } = await createAuthedClient();
    const { data, error } = await supabase.rpc("archive_service_owner", {
      p_owner: ownerId,
      p_replacement: replacementId,
      p_reason: "archive",
    });
    if (error) throw new Error(error.message);
    return ok({ services: typeof data === "number" ? data : 0 });
  } catch (error) {
    return fail(error);
  }
}

export async function reactivateOwnerAction(ownerId: string): Promise<ActionResult<null>> {
  try {
    if (!isUuid(ownerId)) throw new Error("That owner is not valid.");
    const { supabase } = await createAuthedClient();
    const { error } = await supabase.rpc("reactivate_service_owner", { p_owner: ownerId });
    if (error) throw new Error(error.message);
    return ok(null);
  } catch (error) {
    return fail(error);
  }
}

export async function importOwnersAction(
  tenantId: string,
  rows: PlannedOwnerImport[],
): Promise<ActionResult<{ created: number }>> {
  try {
    if (!isUuid(tenantId)) throw new Error("That workspace is not valid.");
    if (rows.length > 500) throw new Error("Import at most 500 owners at a time.");
    const ready = rows.filter((row) => row.status === "ready" && row.firstName && row.lastName);
    if (ready.length === 0) throw new Error("No rows are ready to import.");
    if (ready.length > 500) throw new Error("Import at most 500 owners at a time.");
    if (ready.some((row) => row.reason)) throw new Error("Flagged rows are not imported.");
    const { supabase } = await createAuthedClient();
    const { data, error } = await supabase.rpc("import_service_owners", {
      p_tenant: tenantId,
      p_rows: ready.map((row) => ({
        first_name: row.firstName,
        last_name: row.lastName,
        email: row.email,
        title: row.title,
        team_code: row.teamCode,
      })),
    });
    if (error) throw new Error(error.message);
    const created = data && typeof data === "object" && "created" in data ? Number(data.created) : ready.length;
    return ok({ created: Number.isFinite(created) ? created : ready.length });
  } catch (error) {
    return fail(error);
  }
}

export async function reconcileOwnersAction(
  tenantId: string,
  ownerIds: string[],
  replacementId: string | null,
): Promise<ActionResult<{ services: number }>> {
  try {
    if (!isUuid(tenantId)) throw new Error("That workspace is not valid.");
    if (ownerIds.some((id) => !isUuid(id))) throw new Error("That owner is not valid.");
    if (replacementId && !isUuid(replacementId)) throw new Error("That replacement owner is not valid.");
    const { supabase } = await createAuthedClient();
    const { data, error } = await supabase.rpc("apply_owner_reconciliation", {
      p_tenant: tenantId,
      p_owner_ids: ownerIds,
      p_replacement: replacementId,
    });
    if (error) throw new Error(error.message);
    return ok({ services: typeof data === "number" ? data : 0 });
  } catch (error) {
    return fail(error);
  }
}

export async function listDeletedWorkspaceHistoryAction(): Promise<ActionResult<AuditEntry[]>> {
  try {
    const { supabase, user } = await createAuthedClient();
    const memberships = await loadOwnMemberships(supabase, user.id);
    if (!memberships.some((row) => row.role === "platform_owner")) {
      throw new Error("Only a platform owner can view deleted workspace history.");
    }
    const { data, error } = await supabase
      .from("audit_log")
      .select("*")
      .is("tenant_id", null)
      .order("created_at", { ascending: false })
      .limit(200);
    if (error) throw new Error(error.message);
    return ok((data ?? []).map((row) => auditFromRow(row as Record<string, unknown>)));
  } catch (error) {
    return fail(error);
  }
}

export async function listSiteAccountsAction(): Promise<
  ActionResult<
    Array<{
      user_id: string;
      email: string;
      first_name: string | null;
      last_name: string | null;
      deactivated_at: string | null;
      memberships: Array<{ tenant_id: string; name: string; role: string }>;
    }>
  >
> {
  try {
    const { supabase, user } = await createAuthedClient();
    const memberships = await loadOwnMemberships(supabase, user.id);
    if (!memberships.some((row) => row.role === "platform_owner")) {
      throw new Error("Only a platform owner can manage accounts.");
    }
    const { data, error } = await supabase.rpc("list_site_accounts");
    if (error) throw new Error(error.message);
    const rows = Array.isArray(data) ? data : [];
    return ok(
      rows.map((row) => {
        const record = row as Record<string, unknown>;
        const membershipsRaw = Array.isArray(record.memberships) ? record.memberships : [];
        return {
          user_id: String(record.user_id),
          email: String(record.email ?? ""),
          first_name: typeof record.first_name === "string" ? record.first_name : null,
          last_name: typeof record.last_name === "string" ? record.last_name : null,
          deactivated_at: typeof record.deactivated_at === "string" ? record.deactivated_at : null,
          memberships: membershipsRaw.map((item) => {
            const membership = item as Record<string, unknown>;
            return {
              tenant_id: String(membership.tenant_id ?? ""),
              name: String(membership.name ?? ""),
              role: String(membership.role ?? ""),
            };
          }),
        };
      }),
    );
  } catch (error) {
    return fail(error);
  }
}

export async function setAccountActiveAction(
  userId: string,
  active: boolean,
): Promise<ActionResult<{ services: number; owners: number }>> {
  try {
    if (!isUuid(userId)) throw new Error("That account is not valid.");
    const { supabase } = await createAuthedClient();
    const { data, error } = await supabase.rpc("set_account_active", { p_user: userId, p_active: active });
    if (error) throw new Error(error.message);
    if (active) await restoreReactivatedSessions(userId);
    else await revokeDeactivatedSessions(userId);
    const record = data && typeof data === "object" ? (data as Record<string, unknown>) : {};
    return ok({
      services: typeof record.services === "number" ? record.services : 0,
      owners: typeof record.owners === "number" ? record.owners : 0,
    });
  } catch (error) {
    return fail(error);
  }
}

export async function deleteAccountAction(userId: string, email: string): Promise<ActionResult<null>> {
  try {
    if (!isUuid(userId)) throw new Error("That account is not valid.");
    const emailError = validateEmail(email);
    if (emailError) throw new Error(emailError);
    const { supabase } = await createAuthedClient();
    const { error } = await supabase.rpc("delete_site_account", { p_user: userId, p_email: normalizeEmail(email) });
    if (error) throw new Error(error.message);
    return ok(null);
  } catch (error) {
    return fail(error);
  }
}

export async function reassignDeactivatedOwnersAction(
  ownerIds: string[],
  replacementId: string | null,
): Promise<ActionResult<null>> {
  try {
    if (ownerIds.some((id) => !isUuid(id))) throw new Error("That owner is not valid.");
    if (replacementId && !isUuid(replacementId)) throw new Error("That replacement owner is not valid.");
    const { supabase } = await createAuthedClient();
    for (const ownerId of ownerIds) {
      const { error } = await supabase.rpc("reassign_owned_services", {
        p_owner: ownerId,
        p_replacement: replacementId,
      });
      if (error) throw new Error(error.message);
    }
    return ok(null);
  } catch (error) {
    return fail(error);
  }
}

export async function previewInviteAction(token: string): Promise<
  ActionResult<{ email: string; role: Role; workspaceName: string; company: string }>
> {
  try {
    if (!/^[a-f0-9]{32,128}$/i.test(token)) throw new Error("That invite link is not valid.");
    const { supabase, user } = await createAuthedClient();
    const { data, error } = await supabase.rpc("preview_invitation", { p_token: token });
    if (error) throw new Error(error.message);
    const row = Array.isArray(data) ? data[0] : data;
    if (!row || typeof row !== "object") throw new Error("That invite link is not valid.");
    const record = row as Record<string, unknown>;
    const roleValue = String(record.role ?? "");
    if (!isWorkspaceRole(roleValue)) throw new Error("That invite has an unknown role.");
    const workspaceName = String(record.workspace_name ?? "");
    const profile = await supabase.from("user_profiles").select("company").eq("user_id", user.id).maybeSingle();
    const company = profile.data && typeof profile.data.company === "string" ? profile.data.company : workspaceName;
    return ok({
      email: String(record.email ?? user.email ?? ""),
      role: roleValue,
      workspaceName,
      company,
    });
  } catch (error) {
    return finishFailure(error);
  }
}

export async function acceptInviteAction(token: string): Promise<ActionResult<{ tenantId: string }>> {
  try {
    if (!/^[a-f0-9]{32,128}$/i.test(token)) throw new Error("That invite link is not valid.");
    const { supabase } = await createAuthedClient();
    await enforceRateLimits(serverRateLimitCaller(), [{ action: "invite_accept_ip", material: clientAddress(await headers()) }]);
    const accepted = await supabase.rpc("accept_invitation", { p_token: token });
    if (accepted.error) throw new Error(accepted.error.message);
    if (typeof accepted.data !== "string") throw new Error("The invite could not be accepted.");
    return ok({ tenantId: accepted.data });
  } catch (error) {
    return finishFailure(error);
  }
}

export async function completeInvitedAccountAction(input: {
  firstName: string;
  lastName: string;
  company: string;
  password: string;
}): Promise<ActionResult<null>> {
  try {
    const passwordError = validatePassword(input.password);
    if (passwordError) throw new Error(passwordError);
    const { supabase, user } = await createAuthedClient();
    await enforceRateLimits(serverRateLimitCaller(), [
      { action: "finish_account", material: user.id },
      { action: "finish_account_ip", material: clientAddress(await headers()) },
    ]);
    const ensured = await supabase.rpc("ensure_practitioner_access");
    if (ensured.error && !/no workspace membership/i.test(ensured.error.message)) {
      throw new Error(ensured.error.message);
    }
    let company = input.company.trim();
    if (!company) {
      const tenant = await supabase.from("tenants").select("name").limit(1).maybeSingle();
      company = typeof tenant.data?.name === "string" ? tenant.data.name.trim() : "";
    }
    if (!company) throw new Error("Enter a company name.");
    const profile = normalizeAccountProfile({
      firstName: input.firstName,
      lastName: input.lastName,
      company,
    });
    const password = await supabase.auth.updateUser({ password: input.password });
    if (password.error) throw new Error(password.error.message);
    await persistUserProfile(supabase, user.id, profile);
    return ok(null);
  } catch (error) {
    return finishFailure(error);
  }
}

export async function finishInviteAction(input: {
  token: string;
  firstName: string;
  lastName: string;
  company: string;
  password: string;
}): Promise<ActionResult<{ tenantId: string }>> {
  try {
    if (!/^[a-f0-9]{32,128}$/i.test(input.token)) throw new Error("That invite link is not valid.");
    const passwordError = validatePassword(input.password);
    if (passwordError) throw new Error(passwordError);
    const { supabase, user } = await createAuthedClient();
    await enforceRateLimits(serverRateLimitCaller(), [{ action: "finish_account_ip", material: clientAddress(await headers()) }]);
    const preview = await supabase.rpc("preview_invitation", { p_token: input.token });
    if (preview.error) throw new Error(preview.error.message);
    const row = Array.isArray(preview.data) ? preview.data[0] : preview.data;
    const workspaceName =
      row && typeof row === "object" && "workspace_name" in row ? String((row as { workspace_name?: string }).workspace_name ?? "") : "";
    const company = input.company.trim() || workspaceName;
    const profile = normalizeAccountProfile({
      firstName: input.firstName,
      lastName: input.lastName,
      company,
    });
    const password = await supabase.auth.updateUser({ password: input.password });
    if (password.error) throw new Error(password.error.message);
    await persistUserProfile(supabase, user.id, profile);
    const accepted = await supabase.rpc("accept_invitation", { p_token: input.token });
    if (accepted.error) throw new Error(accepted.error.message);
    if (typeof accepted.data !== "string") throw new Error("The invite could not be accepted.");
    return ok({ tenantId: accepted.data });
  } catch (error) {
    return finishFailure(error);
  }
}

function finishFailure(error: unknown): ActionResult<never> {
  const result = fail(error);
  return result.ok ? result : { ok: false, error: readableFinishInviteError(result.error) };
}

