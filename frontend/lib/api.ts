import { supabase } from "./supabase";

export const API = process.env.NEXT_PUBLIC_API_BASE_URL ?? "http://localhost:8000";

export type ApiResult<T> = { ok: boolean; status: number; data: T | null; retryAfter?: number };

export async function accessToken(): Promise<string | null> {
  try {
    const s = supabase();
    if (!s) return null;
    const { data, error } = await s.auth.getSession();
    if (error) {
      console.error("[GrePurpl] Could not read the Supabase session:", error);
      return null;
    }
    return data.session?.access_token ?? null;
  } catch (error) {
    console.error("[GrePurpl] Session token lookup failed:", error);
    return null;
  }
}

/** Call the grepurpl API. Sends the Supabase session token when `auth` is true. */
export async function api<T>(path: string, init: RequestInit = {}, auth = true): Promise<ApiResult<T>> {
  try {
    const headers = new Headers(init.headers);
    if (init.body && !headers.has("Content-Type")) headers.set("Content-Type", "application/json");
    if (auth) {
      const token = await accessToken();
      if (token) headers.set("Authorization", `Bearer ${token}`);
    }

    const response = await fetch(`${API}${path}`, { ...init, headers });
    let data: T | null = null;
    try {
      data = (await response.json()) as T;
    } catch {
      data = null;
    }
    const retry = Number(response.headers.get("Retry-After"));
    return { ok: response.ok, status: response.status, data, retryAfter: retry || undefined };
  } catch (error) {
    console.error(`[GrePurpl] API request failed (${path}):`, error);
    return { ok: false, status: 0, data: null };
  }
}
