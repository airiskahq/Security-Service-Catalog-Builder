import type { SupabaseClient } from "@supabase/supabase-js";
import { isAuthSessionMissing } from "@/lib/auth/messages";

export const DEACTIVATED_MESSAGE = "This account is deactivated. A Site Admin can reactivate it.";

export function isDeactivatedStamp(value: string | null | undefined): boolean {
  return typeof value === "string" && value.length > 0;
}

function missingAccountStatusTable(message: string): boolean {
  return /account_status|schema cache|does not exist|could not find/i.test(message);
}

/** Missing table (migration not applied yet) does not lock anyone out. Any other lookup error denies the session. */
export function deactivatedFromStatus(input: {
  errorMessage: string | null;
  deactivatedAt: string | null | undefined;
}): boolean {
  if (input.errorMessage && missingAccountStatusTable(input.errorMessage)) {
    return false;
  }
  if (input.errorMessage) return true;
  return isDeactivatedStamp(input.deactivatedAt);
}

export async function accountIsDeactivated(supabase: SupabaseClient): Promise<boolean> {
  const { data, error } = await supabase.auth.getUser();
  if (error && !isAuthSessionMissing(error.message)) return true;
  const userId = data.user?.id;
  if (!userId) return false;
  const status = await supabase.from("account_status").select("deactivated_at").eq("user_id", userId).maybeSingle();
  return deactivatedFromStatus({
    errorMessage: status.error?.message ?? null,
    deactivatedAt: status.data?.deactivated_at ?? null,
  });
}
