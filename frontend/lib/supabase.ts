import { createClient, type SupabaseClient } from "@supabase/supabase-js";

let client: SupabaseClient | null | undefined;

/** Supabase browser client, or null when the project is not configured yet. */
export function supabase(): SupabaseClient | null {
  if (client !== undefined) return client;
  const url = process.env.NEXT_PUBLIC_SUPABASE_URL;
  const key = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY;
  // Same storage key as public/grepurpl/wire.js, so signing in on the static login page
  // (password) or via OAuth (handled here) gives one shared session.
  client = url && key ? createClient(url, key, { auth: { storageKey: "grepurpl.session", detectSessionInUrl: true } }) : null;
  return client;
}
