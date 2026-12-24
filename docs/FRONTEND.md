# Frontend

The public site (landing page and login) is **your original static design**, kept byte-for-byte in
`frontend/site-original/grepurpl/`. Nothing in that folder is ever edited by the tooling.

```
frontend/
  site-original/grepurpl/   your design (index.html, login.html, style.css, main.js, fx.js, assets)
  site-original/SHA256SUMS  proof it is unchanged:  npm run verify:site
  site-wiring/wire.js       the only file added: real scan, sign-in, ZIP upload
  scripts/prepare-site.mjs  copies the design to public/grepurpl and injects wire.js + config.js
  app/                      Next.js pages: dashboard, audit detail, Pricing, Docs, Evals, Benchmarks, comparisons
```

## How it fits together

- `npm run dev` / `npm run build` first run `prepare-site.mjs`, which copies your design to
  `public/grepurpl/` (git-ignored) and adds two `<script>` tags before `main.js` in the two HTML copies.
- `next.config.mjs` serves it at the URLs your pages already use: `/`, `/login`, `/style.css`,
  `/main.js`, `/fx.js`, `/assets/...`. Your relative links keep working unchanged.
- `wire.js` listens at the document level, before `main.js`, so the old "not connected yet" stubs never fire.
  The scan result is written into your hero terminal; sign-in talks to Supabase; ZIP upload needs a session.
- The dashboard and the Next.js pages share one session with the static login page (`grepurpl.session`)
  and reuse your fonts, colours and mascots.

## Changing the design

Edit the files in `site-original/grepurpl/`, then regenerate the checksums: `cd site-original && find grepurpl -type f | sort | xargs sha256sum > SHA256SUMS`.
Your design stays the source of truth; wiring never needs to change unless you rename `#repo`, `.scan`,
`#term`, `.msg`, `#zip`, `#login` or `[data-oauth]`.

## Environment

`frontend/.env.local`: `NEXT_PUBLIC_API_BASE_URL`, `NEXT_PUBLIC_SUPABASE_URL`, `NEXT_PUBLIC_SUPABASE_ANON_KEY`.
These are read when the site is prepared, so restart `npm run dev` after changing them.

## Tests

`npm run test:site` runs your real `index.html`, `login.html` and `main.js` with `wire.js` in jsdom against a
fake API and a fake Supabase.
