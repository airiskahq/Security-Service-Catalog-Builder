import { createClient, type SupabaseClient } from "@supabase/supabase-js";
import { supabaseConfig } from "@/lib/supabase/env";

/**
 * Server-only Supabase client. Uses SUPABASE_SERVICE_ROLE_KEY and must never
 * be imported from a client component or exposed through NEXT_PUBLIC_*.
 */
export function createServiceRoleClient(): SupabaseClient | null {
  const config = supabaseConfig();
  const serviceKey = process.env.SUPABASE_SERVICE_ROLE_KEY?.trim() ?? "";
  if (!config || !serviceKey) return null;
  return createClient(config.url, serviceKey, {
    auth: { persistSession: false, autoRefreshToken: false, detectSessionInUrl: false },
  });
}

export function serviceRoleConfigured(): boolean {
  return createServiceRoleClient() !== null;
}
