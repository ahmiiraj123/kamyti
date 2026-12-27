# Kamyti — کمیٹی

Digital kamyti (committee / kameti): rotating savings groups, fully on Neon Postgres.

## What it does
- Accounts with usernames; host creates a committee and invites members by committee link, by username (accept/reject in the invitations panel), by in-app QR scan (direct join; QR payloads are plain tokens, not links, so outside scanners cannot use them), or by sharing the committee ID (KMT-XXXXXX) which members search to request to join, with host approval
- At creation the host chooses to also be a member (pays and gets a turn) or just host; dashboard shows all committees together with hosted ones highlighted, and updates in realtime without reloading
- Committee settings at creation: collection per month or per day, collection date, draw period half month or monthly, draw date
- Members with shares (one member can hold multiple shares = multiple turns); turn order as listed, or by draw (parchi)
- All members can see the member list with draw numbers (other members' finances stay hidden). Host can add/remove members before the committee starts; after starting, removal needs settlement (refund recorded payments if no payout yet, or member returns the remaining amount after a payout) plus the member's approval in their panel; new members can still be added and past collections updated
- Calendar blocks for collections (daily blocks or month blocks); clicking a block opens that day/month in a popup with its own payment QR. Universal payment QR: host enters an amount first, member scans, and the amount auto-allocates across their payments (e.g. share 2,000 + 5,000 QR = 2 payments full, third partial); the QR closes on the host phone after a successful scan. Invite section stays folded in a running committee Turn rule at creation: host-first (host shares first/middle/last), or random draw (never consecutive draws for one person), or as listed; host can reshuffle the planned draw order before starting; it locks on start Lists are paginated
- Daily collection creates a record for every day (missing days are shown as missing); payment QR scan marks that collection paid. Host can edit payment status to fix fake entries, but every edit is saved in activity and shown in the member's history
- Payouts: Mark payout stays disabled until the full pool is collected; host marks payout given, then the member confirms receipt in the app
- Host sees every member's status and history; members see only their own and can switch between joined committees
- WhatsApp reminders, read-only share link (no phones shown), CSV export, print summary, activity log
- When a committee ends, its records are deleted automatically after 10 days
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
