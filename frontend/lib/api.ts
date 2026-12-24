import { supabase } from "./supabase";

export const API = process.env.NEXT_PUBLIC_API_BASE_URL ?? "http://localhost:8000";

export type ApiResult<T> = { ok: boolean; status: number; data: T | null; retryAfter?: number };

export async function accessToken(): Promise<string | null> {
  const s = supabase();
  if (!s) return null;
  const { data } = await s.auth.getSession();
  return data.session?.access_token ?? null;
}

/** Call the grepurpl API. Sends the Supabase session token when `auth` is true. */
export async function api<T>(path: string, init: RequestInit = {}, auth = true): Promise<ApiResult<T>> {
  const headers = new Headers(init.headers);
  if (init.body && !headers.has("Content-Type")) headers.set("Content-Type", "application/json");
  if (auth) {
    const token = await accessToken();
    if (token) headers.set("Authorization", `Bearer ${token}`);
  }
  try {
    const response = await fetch(`${API}${path}`, { ...init, headers });
    let data: T | null = null;
    try {
      data = (await response.json()) as T;
    } catch {
      data = null;
    }
    const retry = Number(response.headers.get("Retry-After"));
    return { ok: response.ok, status: response.status, data, retryAfter: retry || undefined };
  } catch {
    return { ok: false, status: 0, data: null };
  }
}
