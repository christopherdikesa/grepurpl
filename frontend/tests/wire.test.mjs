// Runs the REAL index.html / login.html / main.js with wire.js in jsdom, against a fake API + Supabase.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { JSDOM } from "jsdom";

const site = join(dirname(fileURLToPath(import.meta.url)), "..", "site-original", "grepurpl");
const wire = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "..", "site-wiring", "wire.js"), "utf8");
const main = readFileSync(join(site, "main.js"), "utf8");
const UUID = "123e4567-e89b-12d3-a456-426614174000";

function boot(page, { url = "http://localhost/", routes = {}, config = {} } = {}) {
  const html = readFileSync(join(site, page), "utf8").replace(/<script[^>]*src=[^>]*><\/script>/g, "");
  const dom = new JSDOM(html, { url, runScripts: "outside-only", pretendToBeVisual: true });
  const w = dom.window;
  const calls = [];
  w.IntersectionObserver = class { observe() {} unobserve() {} disconnect() {} };
  w.PointerEvent = w.MouseEvent;
  w.HTMLElement.prototype.scrollIntoView = () => {};
  w.matchMedia = w.matchMedia || (() => ({ matches: false, addEventListener() {}, addListener() {} }));
  w.fetch = async (u, init = {}) => {
    calls.push({ url: String(u), init });
    const key = Object.keys(routes).find((k) => String(u).includes(k));
    const r = key ? routes[key](init, calls) : { status: 404, body: {} };
    return { ok: r.status < 400, status: r.status, json: async () => r.body };
  };
  const navigations = [];
  w.__grepurplGo = (u) => navigations.push(u);
  w.GREPURPL = { api: "http://api.test", supabaseUrl: "https://sb.test", supabaseKey: "anon", pollMs: 1, ...config };
  w.eval(wire);
  w.eval(main);
  return { w, d: w.document, calls, navigations };
}

const submit = (w, form) => form.dispatchEvent(new w.Event("submit", { bubbles: true, cancelable: true }));
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const termText = (d) => d.querySelector("#term").textContent;

test("scan: real flow replaces the stub and fills the terminal", async () => {
  let polls = 0;
  const { w, d, calls } = boot("index.html", { routes: {
    "/v1/public/scans/": () => ({ status: 200, body: ++polls < 2 ? { status: "running" } : { status: "completed", repository: "octo/demo", finding_total: 3, finding_counts: { high: 2, low: 1 }, engines: [{ engine: "semgrep", status: "success" }, { engine: "trivy", status: "unavailable" }] } }),
    "/v1/public/scans": () => ({ status: 202, body: { scan_id: UUID } }),
  } });
  d.querySelector("#repo").value = "https://github.com/octo/demo.git";
  submit(w, d.querySelector(".scan"));
  await wait(120);
  const text = termText(d);
  assert.match(text, /\$ grepurpl scan github\.com\/octo\/demo/);
  assert.match(text, /3 findings/);
  assert.match(text, /2 high/);
  assert.match(text, /checked by: semgrep ok, trivy unavailable/);
  assert.match(text, /sign in to unlock the full audit/);
  assert.equal(d.querySelector("#term a").getAttribute("href"), "/login?claim=" + UUID);
  assert.match(d.querySelector(".msg").textContent, /Found 3 findings in octo\/demo/);
  assert.doesNotMatch(d.querySelector(".msg").textContent, /not connected/i);
  assert.equal(calls[0].url, "http://api.test/v1/public/scans");
  assert.equal(JSON.parse(calls[0].init.body).repository_url, "https://github.com/octo/demo.git");
  assert.equal(d.querySelector(".scan button").disabled, false);
});

test("scan: bad URLs never reach the network; limits and outages have clear messages", async () => {
  const { w, d, calls } = boot("index.html");
  d.querySelector("#repo").value = "https://evil.test/octo/demo";
  submit(w, d.querySelector(".scan"));
  await wait(10);
  assert.match(d.querySelector(".msg").textContent, /Paste a link like https:\/\/github\.com/);
  assert.equal(calls.length, 0);

  for (const [status, expected] of [[429, /scanning fast/], [0, /can't reach/], [422, /couldn't start/]]) {
    const b = boot("index.html", { routes: { "/v1/public/scans": () => ({ status, body: {} }) } });
    if (status === 0) b.w.fetch = async () => { throw new Error("offline"); };
    b.d.querySelector("#repo").value = "https://github.com/octo/demo";
    submit(b.w, b.d.querySelector(".scan"));
    await wait(30);
    assert.match(b.d.querySelector(".msg").textContent, expected);
  }
});

test("scan: failed scans show the reason, clean scans never claim security", async () => {
  const failed = boot("index.html", { routes: {
    "/v1/public/scans/": () => ({ status: 200, body: { status: "failed", error: "GitHub API returned HTTP 403" } }),
    "/v1/public/scans": () => ({ status: 202, body: { scan_id: UUID } }),
  } });
  failed.d.querySelector("#repo").value = "https://github.com/octo/demo";
  submit(failed.w, failed.d.querySelector(".scan"));
  await wait(60);
  assert.match(termText(failed.d), /scan failed: GitHub API returned HTTP 403/);

  const clean = boot("index.html", { routes: {
    "/v1/public/scans/": () => ({ status: 200, body: { status: "completed", repository: "o/r", finding_total: 0, finding_counts: {} } }),
    "/v1/public/scans": () => ({ status: 202, body: { scan_id: UUID } }),
  } });
  clean.d.querySelector("#repo").value = "https://github.com/o/r";
  submit(clean.w, clean.d.querySelector(".scan"));
  await wait(60);
  assert.match(termText(clean.d), /clean result is not proof the code is secure/);
});

test("zip: asks to sign in first, uploads with the token once signed in", async () => {
  const anon = boot("index.html");
  const zip = anon.d.querySelector("#zip");
  Object.defineProperty(zip, "files", { value: [{ name: "app.zip" }] });
  zip.dispatchEvent(new anon.w.Event("change", { bubbles: true }));
  assert.match(anon.d.querySelector(".msg").textContent, /Sign in to upload a ZIP/);
  assert.equal(anon.calls.length, 0);

  const user = boot("index.html", { routes: { "/v1/audits/zip": () => ({ status: 202, body: { audit_id: UUID } }) } });
  user.w.localStorage.setItem("grepurpl.session", JSON.stringify({ access_token: "tok", expires_at: Math.floor(Date.now() / 1000) + 600 }));
  const z2 = user.d.querySelector("#zip");
  Object.defineProperty(z2, "files", { value: [{ name: "my app.zip" }] });
  z2.dispatchEvent(new user.w.Event("change", { bubbles: true }));
  await wait(20);
  assert.equal(user.calls[0].url, "http://api.test/v1/audits/zip?name=my%20app.zip");
  assert.equal(user.calls[0].init.headers.Authorization, "Bearer tok");
  await wait(900);
  assert.deepEqual(user.navigations, ["/dashboard"]);
});

test("login: password sign-in stores a session the dashboard can read, then redirects with the claim", async () => {
  const { w, d, calls, navigations } = boot("login.html", { url: `http://localhost/login?claim=${UUID}`, routes: {
    "/auth/v1/token": () => ({ status: 200, body: { access_token: "jwt", refresh_token: "r", expires_in: 3600, user: { id: "u1" } } }),
  } });
  d.querySelector("#login input[type=email]").value = "a@b.co";
  d.querySelector("#login input[type=password]").value = "secret-pass";
  submit(w, d.querySelector("#login"));
  await wait(30);
  assert.equal(calls[0].url, "https://sb.test/auth/v1/token?grant_type=password");
  assert.equal(calls[0].init.headers.apikey, "anon");
  const stored = JSON.parse(w.localStorage.getItem("grepurpl.session"));
  assert.equal(stored.access_token, "jwt");
  assert.ok(stored.expires_at > Date.now() / 1000);
  assert.deepEqual(navigations, ["/dashboard?claim=" + UUID]);
});

test("login: wrong password, sign-up toggle, oauth and reset", async () => {
  const { w, d, calls, navigations } = boot("login.html", { routes: {
    "/auth/v1/token": () => ({ status: 400, body: { error_description: "Invalid login credentials" } }),
    "/auth/v1/signup": () => ({ status: 200, body: { id: "u2" } }),
    "/auth/v1/recover": () => ({ status: 200, body: {} }),
  } });
  const email = d.querySelector("#login input[type=email]");
  email.value = "a@b.co";
  d.querySelector("#login input[type=password]").value = "nope-nope";
  submit(w, d.querySelector("#login"));
  await wait(20);
  assert.match(d.querySelector(".msg").textContent, /Invalid login credentials/);
  assert.equal(w.localStorage.getItem("grepurpl.session"), null);

  d.querySelector("#login p.small a").dispatchEvent(new w.MouseEvent("click", { bubbles: true, cancelable: true }));
  assert.equal(d.querySelector("#login .go").textContent, "Create account");
  submit(w, d.querySelector("#login"));
  await wait(20);
  assert.match(d.querySelector(".msg").textContent, /Check your inbox/);

  d.querySelector("[data-oauth]").dispatchEvent(new w.MouseEvent("click", { bubbles: true, cancelable: true }));
  assert.match(navigations[0], /^https:\/\/sb\.test\/auth\/v1\/authorize\?provider=github&redirect_to=http%3A%2F%2Flocalhost%2Fdashboard$/);

  d.querySelector("#login a.small").dispatchEvent(new w.MouseEvent("click", { bubbles: true, cancelable: true }));
  await wait(20);
  assert.ok(calls.some((c) => c.url.endsWith("/auth/v1/recover")));
  assert.match(d.querySelector(".msg").textContent, /reset link/);
});

test("login: a malicious claim parameter is ignored", async () => {
  const { w, d, navigations } = boot("login.html", { url: "http://localhost/login?claim=javascript:alert(1)", routes: {
    "/auth/v1/token": () => ({ status: 200, body: { access_token: "jwt", expires_in: 3600 } }),
  } });
  d.querySelector("#login input[type=email]").value = "a@b.co";
  d.querySelector("#login input[type=password]").value = "secret-pass";
  submit(w, d.querySelector("#login"));
  await wait(30);
  assert.deepEqual(navigations, ["/dashboard"]);
});

test("without Supabase config, sign-in says so instead of failing silently", async () => {
  const { w, d, calls, navigations } = boot("login.html", { config: { supabaseUrl: "", supabaseKey: "" } });
  d.querySelector("#login input[type=email]").value = "a@b.co";
  d.querySelector("#login input[type=password]").value = "secret-pass";
  submit(w, d.querySelector("#login"));
  await wait(10);
  assert.match(d.querySelector(".msg").textContent, /Sign-in is not configured yet/);
  d.querySelector("[data-oauth]").dispatchEvent(new w.MouseEvent("click", { bubbles: true, cancelable: true }));
  assert.match(d.querySelector(".msg").textContent, /not configured/);
  assert.equal(calls.length, 0);
  assert.deepEqual(navigations, []);
});

test("scan: zero findings with engines that could not run is NOT presented as clean", async () => {
  const { w, d } = boot("index.html", { routes: {
    "/v1/public/scans/": () => ({ status: 200, body: { status: "completed", repository: "o/r", finding_total: 0, finding_counts: {}, engines: [{ engine: "semgrep", status: "unavailable" }, { engine: "gitleaks", status: "unavailable" }] } }),
    "/v1/public/scans": () => ({ status: 202, body: { scan_id: UUID } }),
  } });
  d.querySelector("#repo").value = "https://github.com/o/r";
  submit(w, d.querySelector(".scan"));
  await wait(60);
  assert.match(termText(d), /checked by: semgrep unavailable, gitleaks unavailable/);
  assert.match(d.querySelector(".msg").textContent, /2 of 2 checks could not run, so this is NOT a clean result/);
});
