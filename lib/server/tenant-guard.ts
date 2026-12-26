import type { SupabaseClient } from "@supabase/supabase-js";
import { isUuid } from "@/lib/auth/ids";

export async function storedTenantId(
  supabase: SupabaseClient,
  table: string,
  id: string,
): Promise<string | null> {
  if (!isUuid(id)) throw new Error("That record is not valid.");
  const { data, error } = await supabase.from(table).select("tenant_id").eq("id", id).maybeSingle();
  if (error) throw new Error(error.message);
  if (!data) return null;
  const tenantId = typeof data.tenant_id === "string" ? data.tenant_id : "";
  if (!tenantId) throw new Error("That record is not in a workspace you can access.");
  return tenantId;
}

/** When the row already exists, its stored workspace must match the authorized tenant. */
export async function assertStoredTenant(
  supabase: SupabaseClient,
  table: string,
  id: string,
  expectedTenantId: string,
): Promise<string | null> {
  const stored = await storedTenantId(supabase, table, id);
  if (stored && stored !== expectedTenantId) {
    throw new Error("That record belongs to another workspace.");
  }
  return stored;
}
