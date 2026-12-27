# Kamyti — کمیٹی

Digital kamyti (committee / kameti): rotating savings groups, fully on Neon Postgres.

## What it does
- Organizer account (sign up / sign in)
- Create a kamyti: currency, per-share monthly amount, start date, due day
- Members with shares (one member can hold multiple shares = multiple turns)
- Turn order as listed, or by draw (parchi)
- Monthly cycles auto-generated: one cycle per share, pot = amount × total shares
- Mark payments paid / partial / pending, with method and note
- Mark each cycle's pot payout to the turn member
- WhatsApp reminders for pending members
- Read-only share link for members (no phones shown)
- CSV export, print summary, activity log
- English / Urdu (اردو) with RTL, installable PWA

## Architecture
- Frontend: static app in `index.html`, hosted on GitHub Pages
- Backend: Neon Function `kamytiapi` in `backend/kamyti-api/` (Node, `@neondatabase/serverless`)
- Database: Neon project **Kamyti** (AWS EU Central 1), tables auto-created by the API on first request (`kamyti_users`, `kamyti_sessions`, `kamytis`, `kamyti_members`, `kamyti_cycles`, `kamyti_payments`, `kamyti_activity`)
- `DATABASE_URL` is injected by Neon into the function — never stored in this repo

## Deploy backend
```bash
cd backend/kamyti-api
npm install
npm run build   # bundles dist/index.mjs
neon functions deploy kamytiapi --src dist --project-id <kamyti-project-id> --branch production
```
Then set `API_URL` at the top of `index.html` to the function invocation URL.
