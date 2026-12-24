// Proves the original design files are untouched: node scripts/verify-site.mjs
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const base = join(dirname(fileURLToPath(import.meta.url)), "..", "site-original");
let bad = 0;
for (const line of readFileSync(join(base, "SHA256SUMS"), "utf8").split(/\r?\n/).filter(Boolean)) {
  const [hash, ...rest] = line.split(/\s+/);
  const file = rest.join(" ").replace(/^\*/, "");
  const actual = createHash("sha256").update(readFileSync(join(base, file))).digest("hex");
  if (actual !== hash) { console.error("MODIFIED:", file); bad += 1; }
}
if (bad) process.exit(1);
console.log("site-original is identical to your design files");
