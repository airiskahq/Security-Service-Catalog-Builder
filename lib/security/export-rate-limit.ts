import type { SupabaseClient } from "@supabase/supabase-js";

export const EXPORT_LOG_LIMIT = 40;
export const EXPORT_LOG_WINDOW_MS = 15 * 60 * 1000;

/** Count recent export audit rows for this member. A failed lookup denies the write. */
export async function assertExportLogAllowed(
  supabase: SupabaseClient,
  userId: string,
  tenantId: string,
  now = Date.now(),
): Promise<void> {
  const since = new Date(now - EXPORT_LOG_WINDOW_MS).toISOString();
  const { count, error } = await supabase
    .from("audit_log")
    .select("id", { count: "exact", head: true })
    .eq("tenant_id", tenantId)
    .eq("actor_user_id", userId)
    .eq("table_name", "catalog_exports")
    .gte("created_at", since);
  if (error) throw new Error("That export could not be recorded. Try again in a moment.");
  if ((count ?? 0) >= EXPORT_LOG_LIMIT) throw new Error("rate_limited");
}
