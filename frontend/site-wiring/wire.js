/* grepurpl wiring. Loaded before main.js. It does not touch the design: it only replaces the
   "not connected yet" stubs with the real scan, sign-in and ZIP upload.
   Config comes from config.js (window.GREPURPL = {api, supabaseUrl, supabaseKey}). */
(() => {
  const cfg = window.GREPURPL || {};
  const API = (cfg.api || "").replace(/\/$/, "");
  const SB = (cfg.supabaseUrl || "").replace(/\/$/, "");
  const SB_KEY = cfg.supabaseKey || "";
  const POLL_MS = cfg.pollMs || 3000;
  const SESSION = "grepurpl.session"; // same key as the dashboard (frontend/lib/supabase.ts)
  const GH = /^https:\/\/github\.com\/[\w.-]+\/[\w.-]+?(\.git)?\/?$/;
  const SEVERITIES = ["critical", "high", "medium", "low", "info"];
  const $ = (s) => document.querySelector(s);
  const say = (t) => { const m = $(".msg"); if (m) m.textContent = t; };
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const go = (url) => (window.__grepurplGo || ((u) => { location.href = u; }))(url);

  const claim = (() => {
    const c = new URLSearchParams(location.search).get("claim");
    return c && /^[0-9a-f-]{36}$/i.test(c) ? c : null;
  })();
  const nextPath = "/dashboard" + (claim ? "?claim=" + encodeURIComponent(claim) : "");

  const session = () => {
    try {
      const s = JSON.parse(localStorage.getItem(SESSION) || "null");
      return s && s.access_token && (!s.expires_at || s.expires_at * 1000 > Date.now()) ? s : null;
    } catch { return null; }
  };

  async function call(path, init = {}, auth = false) {
    const headers = { ...(init.headers || {}) };
    if (init.body && typeof init.body === "string") headers["Content-Type"] = "application/json";
    const s = auth ? session() : null;
    if (s) headers.Authorization = "Bearer " + s.access_token;
    try {
      const res = await fetch(API + path, { ...init, headers });
      let data = null;
      try { data = await res.json(); } catch { /* empty body */ }
      return { ok: res.ok, status: res.status, data };
    } catch { return { ok: false, status: 0, data: null }; }
  }

  // ---- public scan (landing page) ---------------------------------------------------------
  const term = $("#term");
  const line = (text, cls) => {
    if (!term) return null;
    const d = document.createElement("div");
    d.textContent = text;
    if (cls) d.className = cls;
    term.append(d);
    return d;
  };

  async function scan() {
    const url = $("#repo").value.trim();
    if (!GH.test(url)) return say("Paste a link like https://github.com/owner/repo");
    const name = url.replace(/^https:\/\/github\.com\//, "").replace(/(\.git)?\/?$/, "");
    const button = $(".scan button");
    if (button) button.disabled = true;
    try {
      say("Starting your scan...");
      if (term) { term.replaceChildren(); line("$ grepurpl scan github.com/" + name); }
      const started = await call("/v1/public/scans", { method: "POST", body: JSON.stringify({ repository_url: url }) });
      if (started.status === 429) return say("You're scanning fast! Try again a bit later, or sign in for more.");
      if (started.status === 0) return say("We can't reach the scanner right now. Try again in a minute.");
      if (!started.ok || !started.data) return say("We couldn't start that scan. Check the link and try again.");
      const id = started.data.scan_id;
      say("Scan queued.");
      line("queued, waiting for a worker");
      let announced = false;
      for (let i = 0; i < 60; i += 1) {
        await sleep(POLL_MS);
        const t = await call("/v1/public/scans/" + id);
        if (!t.ok || !t.data) continue;
        const d = t.data;
        if (d.status === "running" && !announced) { line("running static analysis"); announced = true; }
        if (d.status === "failed") { line("scan failed: " + (d.error || "unknown error"), "hi"); return say("The scan failed."); }
        if (d.status === "completed") return report(id, d);
      }
      say("Still working. Sign in to follow this scan.");
    } finally {
      if (button) button.disabled = false;
    }
  }

  function report(id, d) {
    const total = d.finding_total || 0;
    const counts = d.finding_counts || {};
    const engines = d.engines || [];
    const missing = engines.filter((e) => e.status !== "success");
    line(total + (total === 1 ? " finding" : " findings"), total ? "hi" : "good");
    if (engines.length) {
      line("checked by: " + engines.map((e) => e.engine + (e.status === "success" ? " ok" : " " + e.status)).join(", "), missing.length ? "hi" : "");
    }
    SEVERITIES.filter((k) => counts[k]).forEach((k) => line("  " + counts[k] + " " + k, k === "critical" || k === "high" ? "hi" : ""));
    if (!total) line("a clean result is not proof the code is secure");
    const row = line("");
    if (row) {
      const a = document.createElement("a");
      a.href = "/login?claim=" + encodeURIComponent(id);
      a.textContent = "sign in to unlock the full audit";
      row.append(a);
    }
    if (total) say("Found " + total + (total === 1 ? " finding in " : " findings in ") + d.repository + ". Sign in to see them all.");
    else if (missing.length) say(missing.length + " of " + engines.length + " checks could not run, so this is NOT a clean result.");
    else say("No findings from the checks that ran.");
  }

  // ---- ZIP upload (needs an account) ------------------------------------------------------
  async function zip(file) {
    if (!file) return;
    if (!session()) return say("Sign in to upload a ZIP of your source code.");
    say("Uploading " + file.name + "...");
    const r = await call("/v1/audits/zip?name=" + encodeURIComponent(file.name), { method: "POST", headers: { "Content-Type": "application/zip" }, body: file }, true);
    if (r.status === 501) return say("ZIP upload is not enabled on this server.");
    if (r.status === 413) return say("That ZIP is too large (50 MB maximum).");
    if (r.status === 429) return say("You have too many scans running. Let one finish first.");
    if (!r.ok) return say("We couldn't upload that ZIP.");
    say("ZIP uploaded. Opening your dashboard...");
    setTimeout(() => go("/dashboard"), 800);
  }

  // ---- sign in (login page) -----------------------------------------------------------------
  let mode = "in";
  async function auth(path, body) {
    try {
      const res = await fetch(SB + "/auth/v1" + path, { method: "POST", headers: { apikey: SB_KEY, "Content-Type": "application/json" }, body: JSON.stringify(body) });
      const data = await res.json().catch(() => ({}));
      return { ok: res.ok, data };
    } catch { return { ok: false, data: { msg: "We can't reach the sign-in service." } }; }
  }
  const reason = (r) => r.data.error_description || r.data.msg || r.data.message || "Something went wrong.";

  function saveAndGo(data) {
    const s = { ...data, expires_at: data.expires_at || Math.floor(Date.now() / 1000) + (data.expires_in || 3600) };
    localStorage.setItem(SESSION, JSON.stringify(s));
    go(nextPath);
  }

  async function login() {
    if (!SB || !SB_KEY) return say("Sign-in is not configured yet.");
    const email = $("#login input[type=email]").value.trim();
    const password = $("#login input[type=password]").value;
    say("One moment...");
    if (mode === "up") {
      const r = await auth("/signup", { email, password });
      if (!r.ok) return say(reason(r));
      return r.data.access_token ? saveAndGo(r.data) : say("Check your inbox to confirm your email.");
    }
    const r = await auth("/token?grant_type=password", { email, password });
    return r.ok ? saveAndGo(r.data) : say(reason(r));
  }

  function oauth(provider) {
    if (!SB) return say("Sign-in is not configured yet.");
    go(SB + "/auth/v1/authorize?provider=" + provider + "&redirect_to=" + encodeURIComponent(location.origin + nextPath));
  }

  async function forgot() {
    if (!SB || !SB_KEY) return say("Sign-in is not configured yet.");
    const email = $("#login input[type=email]").value.trim();
    if (!email) return say("Enter your email first.");
    await auth("/recover", { email });
    say("If that email exists, a reset link is on its way.");
  }

  // Capture on document: runs before main.js handlers, so the "not connected yet" stubs never fire.
  document.addEventListener("submit", (e) => {
    const t = e.target;
    if (t.matches && t.matches(".scan")) { e.preventDefault(); e.stopPropagation(); scan(); }
    else if (t.matches && t.matches("#login")) { e.preventDefault(); e.stopPropagation(); login(); }
  }, true);
  document.addEventListener("change", (e) => {
    if (e.target.id === "zip") { e.stopPropagation(); zip(e.target.files && e.target.files[0]); }
  }, true);
  document.addEventListener("click", (e) => {
    const b = e.target.closest && e.target.closest("[data-oauth]");
    if (b) { e.preventDefault(); e.stopPropagation(); oauth(b.dataset.oauth.toLowerCase()); return; }
    const toggle = e.target.closest && e.target.closest("#login p.small a");
    if (toggle) {
      e.preventDefault();
      mode = mode === "in" ? "up" : "in";
      const h = $(".side h2"), go2 = $("#login .go");
      if (h) h.textContent = mode === "in" ? "Log into your account" : "Create your account";
      if (go2) go2.textContent = mode === "in" ? "Sign In for free" : "Create account";
      toggle.textContent = mode === "in" ? "Sign up" : "Sign in";
      return;
    }
    if (e.target.closest && e.target.closest("#login a.small")) { e.preventDefault(); forgot(); }
  }, true);
})();
