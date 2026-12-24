// Copies the original static site (site-original/grepurpl, never edited) to public/grepurpl and
// adds ONE thing next to it: wire.js (+ config.js), which connects the page to the API and Supabase.
// The only change to the HTML copies is the two <script> tags injected before main.js.
import { cpSync, existsSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const src = join(root, "site-original", "grepurpl");
const out = join(root, "public", "grepurpl");

function loadEnv(file) {
  const env = {};
  if (!existsSync(file)) return env;
  for (const line of readFileSync(file, "utf8").split(/\r?\n/)) {
    const m = line.match(/^\s*([A-Z0-9_]+)\s*=\s*(.*?)\s*$/);
    if (m) env[m[1]] = m[2].replace(/^["']|["']$/g, "");
  }
  return env;
}
const env = { ...loadEnv(join(root, ".env")), ...loadEnv(join(root, ".env.local")), ...process.env };

rmSync(out, { recursive: true, force: true });
cpSync(src, out, { recursive: true });

const MAIN = '<script src="main.js"></script>';
for (const page of ["index.html", "login.html"]) {
  const file = join(out, page);
  const html = readFileSync(file, "utf8");
  if (!html.includes(MAIN)) throw new Error(`${page}: expected ${MAIN}`);
  writeFileSync(file, html.replace(MAIN, '<script src="config.js"></script><script src="wire.js"></script>' + MAIN));
}
cpSync(join(root, "site-wiring", "wire.js"), join(out, "wire.js"));
const cfg = {
  api: env.NEXT_PUBLIC_API_BASE_URL || "http://localhost:8000",
  supabaseUrl: env.NEXT_PUBLIC_SUPABASE_URL || "",
  supabaseKey: env.NEXT_PUBLIC_SUPABASE_ANON_KEY || "",
};
writeFileSync(join(out, "config.js"), `window.GREPURPL=${JSON.stringify(cfg)};\n`);
console.log("grepurpl site prepared in public/grepurpl");
