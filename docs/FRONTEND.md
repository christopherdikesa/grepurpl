# Frontend

Next.js app in `frontend/`.

- `landing/`: home page and pricing block (styles scoped under `.lpage`)
- `app/grepurpl.css`: style of sign-in, dashboard, audit, docs and pricing pages
- `public/landing/`: logos, mascots, dashboard preview

Set `NEXT_PUBLIC_API_BASE_URL`, `NEXT_PUBLIC_SUPABASE_URL` and `NEXT_PUBLIC_SUPABASE_ANON_KEY` (see `.env.example`).
On the API, set `CERBERE_CORS_ORIGINS` to the site's address and `CERBERE_UPLOAD_DIR` to enable ZIP upload.

Run: `npm install && npm run dev`. Check: `npm run lint && npx tsc --noEmit && npm run build`.
