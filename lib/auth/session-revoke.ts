import { createServiceRoleClient } from "@/lib/supabase/service";

const BAN_DURATION = "876000h";

function genericRevokeError(): Error {
  return new Error("Account sessions could not be updated. Try again in a moment.");
}

/**
 * Immediately ends Auth sessions for a deactivated account.
 * Ban is used because the admin signOut API needs the user's JWT, which the
 * Site Admin does not hold. Errors stay generic and never include secrets.
 */
export async function revokeDeactivatedSessions(userId: string): Promise<void> {
  const admin = createServiceRoleClient();
  if (!admin) {
    if (process.env.NODE_ENV === "production") throw genericRevokeError();
    return;
  }
  const banned = await admin.auth.admin.updateUserById(userId, { ban_duration: BAN_DURATION });
  if (banned.error) throw genericRevokeError();
}

export async function restoreReactivatedSessions(userId: string): Promise<void> {
  const admin = createServiceRoleClient();
  if (!admin) {
    if (process.env.NODE_ENV === "production") throw genericRevokeError();
    return;
  }
  const restored = await admin.auth.admin.updateUserById(userId, { ban_duration: "none" });
  if (restored.error) throw genericRevokeError();
}
