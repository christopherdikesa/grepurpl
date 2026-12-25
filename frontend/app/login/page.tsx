"use client";
/* eslint-disable @next/next/no-img-element */
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { Suspense, useEffect, useState } from "react";
import GradientASCII from "../../landing/rb/GradientASCII";
import { supabase } from "@/lib/supabase";
import "./login.css";

function LoginForm() {
  const router = useRouter();
  const claim = useSearchParams().get("claim");
  const [mode, setMode] = useState<"in" | "up" | "reset">("in");
  const [note, setNote] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const next = `/dashboard${claim ? `?claim=${encodeURIComponent(claim)}` : ""}`;

  useEffect(() => {
    const sub = supabase()?.auth.onAuthStateChange((event) => { if (event === "PASSWORD_RECOVERY") setMode("reset"); });
    return () => sub?.data.subscription.unsubscribe();
  }, []);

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
    setNote("One moment…");
    if (mode === "up") {
      const { data, error } = await client.auth.signUp({ email, password, options: { emailRedirectTo: `${window.location.origin}${next}` } });
      if (error) return setNote(error.message);
      return data.session ? router.push(next) : setNote("Check your inbox to confirm your email.");
    }
    const { error } = mode === "reset" ? await client.auth.updateUser({ password }) : await client.auth.signInWithPassword({ email, password });
    if (error) return setNote(error.message);
    router.push(next);
  }

  async function forgot() {
    const client = supabase();
    if (!client) return setNote("Sign-in is not configured yet.");
    if (!email) return setNote("Enter your email first.");
    const { error } = await client.auth.resetPasswordForEmail(email, { redirectTo: `${window.location.origin}/login` });
    setNote(error ? error.message : "If that email exists, a reset link is on its way.");
  }

  const title = { in: "Welcome back", up: "Create your account", reset: "Choose a new password" }[mode];

  return (
    <div className="auth">
      <main className="auth-form">
        <Link href="/" className="auth-brand"><img src="/landing/icon.png" alt="" /><img src="/landing/word.png" alt="grepurpl" /></Link>
        <div className="auth-box">
          <h1>{title}</h1>
          <p>{mode === "up" ? "Start securing your repositories." : "Inspect your findings. Verify your fixes."}</p>
          {mode !== "reset" && <>
            <button type="button" className="auth-oauth" onClick={() => oauth("google")}><img src="/landing/google-color.svg" alt="" />Continue with Google</button>
            <button type="button" className="auth-oauth" onClick={() => oauth("github")}><img className="invert" src="/landing/github.svg" alt="" />Continue with GitHub</button>
            <div className="auth-or">or</div>
          </>}
          <form onSubmit={submit}>
            {mode !== "reset" && <label>Email<input type="email" autoComplete="email" placeholder="you@company.com" value={email} onChange={(e) => setEmail(e.target.value)} required /></label>}
            <label>Password<input type="password" autoComplete={mode === "in" ? "current-password" : "new-password"} placeholder="At least 8 characters" minLength={8} value={password} onChange={(e) => setPassword(e.target.value)} required /></label>
            {mode === "in" && <button type="button" className="auth-link right" onClick={forgot}>Forgot password?</button>}
            <button type="submit" className="auth-submit">{{ in: "Log in", up: "Create account", reset: "Save new password" }[mode]}</button>
          </form>
          <div className="auth-note" role="status">{note}</div>
          {mode !== "reset" && <p className="auth-switch">
            {mode === "in" ? "Not registered yet? " : "Already have an account? "}
            <button type="button" className="auth-link" onClick={() => { setMode(mode === "in" ? "up" : "in"); setNote(""); }}>{mode === "in" ? "Sign up" : "Log in"}</button>
          </p>}
        </div>
        <Link href="/docs" className="auth-docs">Documentation</Link>
      </main>
      <aside className="auth-art">
        <GradientASCII colors={["#672d7a", "#f6f0ff", "#d3a6e8", "#a95fc5"]} cellSize={11} density={0.89} depthOfField={0.11} variation={2} />
        <div className="auth-claim"><strong>Security findings you can inspect.</strong><span>Fixes you can verify.</span></div>
      </aside>
    </div>
  );
}

export default function Login() {
  return <Suspense><LoginForm /></Suspense>;
}
