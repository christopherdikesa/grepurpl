"use client";
import "../grepurpl.css";
import Image from "next/image";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { Suspense, useState } from "react";
import { Logo } from "../Logo";
import { supabase } from "@/lib/supabase";

function LoginForm() {
  const router = useRouter();
  const claim = useSearchParams().get("claim");
  const [mode, setMode] = useState<"in" | "up">("in");
  const [note, setNote] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const next = `/dashboard${claim ? `?claim=${encodeURIComponent(claim)}` : ""}`;

  async function oauth(provider: "github" | "google") {
    const client = supabase();
    if (!client) return setNote("Sign-in is not configured yet.");
    const { error } = await client.auth.signInWithOAuth({ provider, options: { redirectTo: `${window.location.origin}${next}` } });
    if (error) setNote(error.message);
  }

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    const client = supabase();
    if (!client) return setNote("Sign-in is not configured yet.");
    setNote("One moment...");
    if (mode === "up") {
      const { data, error } = await client.auth.signUp({ email, password, options: { emailRedirectTo: `${window.location.origin}${next}` } });
      if (error) return setNote(error.message);
      return data.session ? router.push(next) : setNote("Check your inbox to confirm your email.");
    }
    const { error } = await client.auth.signInWithPassword({ email, password });
    if (error) return setNote(error.message);
    router.push(next);
  }

  async function forgot() {
    const client = supabase();
    if (!client || !email) return setNote("Enter your email first.");
    const { error } = await client.auth.resetPasswordForEmail(email, { redirectTo: `${window.location.origin}/login` });
    setNote(error ? error.message : "If that email exists, a reset link is on its way.");
  }

  return (
    <div className="gp login">
      <aside className="lp">
        <Link href="/" className="display" style={{ fontSize: 30, display: "inline-flex", alignItems: "center", gap: 10 }}>
          <Logo size={50} />grepurpl
        </Link>
        <p className="display" style={{ fontSize: 15, marginTop: 70 }}>{mode === "in" ? "Log into your account" : "Create your account"}</p>
        <form className="box" onSubmit={submit}>
          <div style={{ background: "#0003", fontSize: 11, padding: 6 }}>
            {mode === "in" ? "Don't have an account? " : "Already have one? "}
            <button type="button" style={{ all: "unset", cursor: "pointer", textDecoration: "underline" }} onClick={() => setMode(mode === "in" ? "up" : "in")}>
              {mode === "in" ? "Sign up" : "Sign in"}
            </button>
          </div>
          <button type="button" className="oauth" onClick={() => oauth("github")}>Sign in with Github</button>
          <button type="button" className="oauth" onClick={() => oauth("google")}>Sign in with Google</button>
          <input type="email" placeholder="Enter work email" aria-label="Work email" autoComplete="email" value={email} onChange={(e) => setEmail(e.target.value)} required />
          <input type="password" placeholder="Password" aria-label="Password" autoComplete={mode === "in" ? "current-password" : "new-password"} minLength={8} value={password} onChange={(e) => setPassword(e.target.value)} required />
          {mode === "in" && <button type="button" onClick={forgot} style={{ all: "unset", cursor: "pointer", fontSize: 10, textAlign: "right", display: "block" }}>Forgot password</button>}
          <button type="submit" className="go">{mode === "in" ? "Sign in for free" : "Create account"}</button>
          <div className="note" role="status">{note}</div>
        </form>
      </aside>
      <main className="lr">
        <h1>Security starts with understanding.</h1>
        <p style={{ maxWidth: 380 }}>Sign in to grepurpl and take control of your application&apos;s security.</p>
        <p>Know your code. Prove its security.</p>
        <Image className="shot" src="/images/dashboard-preview.jpg" alt="grepurpl security overview" width={1264} height={676} />
        <Link className="tag" href="/docs" style={{ position: "absolute", left: 90, bottom: 40 }}>Read Docs</Link>
      </main>
    </div>
  );
}

export default function Login() {
  return <Suspense><LoginForm /></Suspense>;
}
