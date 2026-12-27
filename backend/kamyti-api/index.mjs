// Kamyti API — Neon Function. DATABASE_URL is injected by Neon.
// Digital kamyti (committee / kameti): rotating savings groups.
// v2: usernames, invite link / username invites / in-app QR join, open->active
// lifecycle, collection & draw settings, QR payment marking, member-filtered
// views, and auto-deletion 10 days after a committee ends.
// v3: shareable committee ID + join requests with host approval, host may
// also be a member, payout confirmation by the receiving member, and daily
// collection records (one payment row per collection date, missing shown).
// v4: members visible to all (finances private), calendar blocks + day view
// with per-day payment QR, host-first turn rule, host payment edits with
// activity trail, pagination, post-start removal with settlement + member
// approval, and payout gated on the full pool being collected.
// v5: universal amount payment QR — host enters an amount, member scans,
// and the amount allocates across their unpaid collections oldest-first
// (full payments first, last one partial); session is single-use.
// v6: turn order — host-first spreads host shares first/middle/last,
// random draws never give one person consecutive turns (when possible).
// v7: reshuffle is BEFORE-START only. Open committees carry a planned
// draw order (planned_turns) the host can reshuffle; starting locks it.
// v8: profiles (photo upload as client-resized data URL, phone, security
// panel with change password), friend list for easy invites, public
// user profiles, and auto-accept trust: if user A trusts user B, B's
// username invite to A joins A automatically, and A's join request to
// B's committee is auto-approved when B trusts A.
// v9: friends are mutual request/accept — adding someone sends a
// request; only when they accept do both become friends.
// v11: due/advance finance fields (advance payment => dueNow 0),
// fully-paid members cannot consume a payment QR, and QR endpoints
// return machine-readable error codes for proper feedback.
// v12: in-app notifications + Web Push for every action (friend
// requests, invites, joins, payments, payouts, removals, start /
// completion) plus automatic payment / payout reminders, generated
// opportunistically (throttled hourly, deduped per day) because the
// Neon Function has no cron. VAPID keys are generated once and kept
// server-side in kamyti_settings; the private key is never returned.
// v13: admin panel (is_admin, block/unblock, user/committee management),
// late fee per late collection with grace days + host waive/mark-paid,
// turn swap requests (target accepts + host approves), agreement data
// is served through the normal detail view for the print/PDF view.
import { neon } from '@neondatabase/serverless';
import { startAuthorization, finishAuthorization, findLink, issueLinkGrant, consumeLinkGrant, linkVerified } from './identity.mjs';
import { generateVAPIDKeys, sendNotification } from 'web-push';
import { randomBytes, randomUUID, scrypt, timingSafeEqual, createHash } from 'node:crypto';
import { promisify } from 'node:util';

const VERSION = 'kamyti-api-v14';
const ALLOWED_ORIGINS = new Set([
  'https://ahmiiraj123.github.io',
  'https://kamyti.softqira.com',
  'https://kamyti-softqira.pages.dev',
  'http://localhost:8000', 'http://localhost:5173', 'http://127.0.0.1:8000', 'http://127.0.0.1:5173',
]);
const kdf = promisify(scrypt);
const sha = (t) => createHash('sha256').update(String(t)).digest('hex');
const err = (message, status = 400, code = null) =>
  Object.assign(new Error(message), { status, ...(code ? { code } : {}) });
const str = (v, max) => (typeof v === 'string' ? v.trim().slice(0, max) : '');
const money = (v) => Math.round(Number(v) * 100) / 100;
const clampInt = (v, lo, hi, dflt) => {
  const n = parseInt(v, 10);
  return Number.isFinite(n) ? Math.min(hi, Math.max(lo, n)) : dflt;
};
const newToken = () => randomBytes(18).toString('base64url');
// Shareable committee ID, e.g. KMT-7K2QX9 (unambiguous alphabet).
const CODE_ALPHABET = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
function newCommitteeCode() {
  const bytes = randomBytes(6);
  let code = '';
  for (const b of bytes) code += CODE_ALPHABET[b % CODE_ALPHABET.length];
  return `KMT-${code}`;
}
function normalizeCommitteeCode(v) {
  let code = str(v, 20).toUpperCase().replace(/\s+/g, '');
  if (code && !code.startsWith('KMT-')) code = `KMT-${code.replace(/^KMT/, '')}`;
  return code;
}
async function uniqueCommitteeCode() {
  for (let attempt = 0; attempt < 20; attempt++) {
    const code = newCommitteeCode();
    const rows = await sql()`SELECT id FROM kamytis WHERE committee_code = ${code}`;
    if (!rows.length) return code;
  }
  throw err('Could not generate a committee ID. Try again.', 503);
}

let _sql;
function sql() {
  if (!_sql) {
    if (!process.env.DATABASE_URL) throw err('Database unavailable', 503);
    _sql = neon(process.env.DATABASE_URL);
  }
  return _sql;
}

let schemaReady;
function ensureSchema() {
  if (!schemaReady) {
    const q = sql();
    schemaReady = (async () => {
      await q`CREATE TABLE IF NOT EXISTS kamyti_users (
        id uuid PRIMARY KEY, name text NOT NULL, email text NOT NULL UNIQUE,
        password_hash text NOT NULL, created_at timestamptz NOT NULL DEFAULT now())`;
      await q`CREATE TABLE IF NOT EXISTS kamyti_sessions (
        token_hash text PRIMARY KEY, user_id uuid NOT NULL REFERENCES kamyti_users(id) ON DELETE CASCADE,
        expires_at timestamptz NOT NULL, created_at timestamptz NOT NULL DEFAULT now())`;
      await q`CREATE TABLE IF NOT EXISTS kamytis (
        id uuid PRIMARY KEY, owner_id uuid NOT NULL REFERENCES kamyti_users(id) ON DELETE CASCADE,
        name text NOT NULL, currency text NOT NULL DEFAULT 'GBP',
        amount numeric(14,2) NOT NULL, start_date date NOT NULL, due_day int NOT NULL DEFAULT 1,
        note text NOT NULL DEFAULT '', status text NOT NULL DEFAULT 'active',
        share_token text UNIQUE, created_at timestamptz NOT NULL DEFAULT now())`;
      await q`CREATE TABLE IF NOT EXISTS kamyti_members (
        id uuid PRIMARY KEY, kamyti_id uuid NOT NULL REFERENCES kamytis(id) ON DELETE CASCADE,
        name text NOT NULL, phone text NOT NULL DEFAULT '', shares int NOT NULL DEFAULT 1,
        sort_order int NOT NULL DEFAULT 0)`;
      await q`CREATE TABLE IF NOT EXISTS kamyti_cycles (
        id uuid PRIMARY KEY, kamyti_id uuid NOT NULL REFERENCES kamytis(id) ON DELETE CASCADE,
        cycle_no int NOT NULL, due_date date NOT NULL,
        turn_member_id uuid NOT NULL REFERENCES kamyti_members(id) ON DELETE CASCADE,
        payout_paid boolean NOT NULL DEFAULT false, payout_method text NOT NULL DEFAULT '',
        payout_note text NOT NULL DEFAULT '', payout_at timestamptz,
        UNIQUE (kamyti_id, cycle_no))`;
      await q`CREATE TABLE IF NOT EXISTS kamyti_payments (
        id uuid PRIMARY KEY, kamyti_id uuid NOT NULL REFERENCES kamytis(id) ON DELETE CASCADE,
        cycle_id uuid NOT NULL REFERENCES kamyti_cycles(id) ON DELETE CASCADE,
        member_id uuid NOT NULL REFERENCES kamyti_members(id) ON DELETE CASCADE,
        due_amount numeric(14,2) NOT NULL, paid_amount numeric(14,2) NOT NULL DEFAULT 0,
        method text NOT NULL DEFAULT '', note text NOT NULL DEFAULT '', paid_at timestamptz,
        UNIQUE (cycle_id, member_id))`;
      await q`CREATE TABLE IF NOT EXISTS kamyti_activity (
        id uuid PRIMARY KEY, kamyti_id uuid NOT NULL REFERENCES kamytis(id) ON DELETE CASCADE,
        action text NOT NULL, detail text NOT NULL DEFAULT '',
        created_at timestamptz NOT NULL DEFAULT now())`;
      // ---- v2 additive migrations ----
      await q`ALTER TABLE kamyti_users ADD COLUMN IF NOT EXISTS username text`;
      await q`CREATE UNIQUE INDEX IF NOT EXISTS idx_kamyti_users_username
        ON kamyti_users (username) WHERE username IS NOT NULL`;
      await q`ALTER TABLE kamytis ADD COLUMN IF NOT EXISTS collection_freq text NOT NULL DEFAULT 'monthly'`;
      await q`ALTER TABLE kamytis ADD COLUMN IF NOT EXISTS collection_day int`;
      await q`ALTER TABLE kamytis ADD COLUMN IF NOT EXISTS draw_period text NOT NULL DEFAULT 'monthly'`;
      await q`ALTER TABLE kamytis ADD COLUMN IF NOT EXISTS draw_day int`;
      // ---- v14: half-month collection + two draw dates ----
      await q`ALTER TABLE kamytis ADD COLUMN IF NOT EXISTS collection_day2 int`;
      await q`ALTER TABLE kamytis ADD COLUMN IF NOT EXISTS draw_day2 int`;
      await q`ALTER TABLE kamytis ADD COLUMN IF NOT EXISTS started_at timestamptz`;
      await q`ALTER TABLE kamytis ADD COLUMN IF NOT EXISTS ended_at timestamptz`;
      await q`ALTER TABLE kamytis ADD COLUMN IF NOT EXISTS delete_after timestamptz`;
      await q`ALTER TABLE kamytis ADD COLUMN IF NOT EXISTS invite_token text`;
      await q`ALTER TABLE kamytis ADD COLUMN IF NOT EXISTS join_qr_token text`;
      await q`ALTER TABLE kamytis ALTER COLUMN status SET DEFAULT 'open'`;
      await q`CREATE UNIQUE INDEX IF NOT EXISTS idx_kamytis_invite_token
        ON kamytis (invite_token) WHERE invite_token IS NOT NULL`;
      await q`CREATE UNIQUE INDEX IF NOT EXISTS idx_kamytis_join_qr_token
        ON kamytis (join_qr_token) WHERE join_qr_token IS NOT NULL`;
      await q`ALTER TABLE kamyti_members ADD COLUMN IF NOT EXISTS user_id uuid
        REFERENCES kamyti_users(id) ON DELETE SET NULL`;
      await q`ALTER TABLE kamyti_members ADD COLUMN IF NOT EXISTS status text NOT NULL DEFAULT 'manual'`;
      await q`ALTER TABLE kamyti_members ADD COLUMN IF NOT EXISTS joined_at timestamptz`;
      await q`ALTER TABLE kamyti_members ADD COLUMN IF NOT EXISTS created_at timestamptz NOT NULL DEFAULT now()`;
      await q`CREATE UNIQUE INDEX IF NOT EXISTS idx_members_kamyti_user
        ON kamyti_members (kamyti_id, user_id)
        WHERE user_id IS NOT NULL AND status IN ('invited', 'joined')`;
      await q`ALTER TABLE kamyti_cycles ADD COLUMN IF NOT EXISTS pay_qr_token text`;
      await q`ALTER TABLE kamyti_cycles ADD COLUMN IF NOT EXISTS payout_date date`;
      await q`CREATE UNIQUE INDEX IF NOT EXISTS idx_cycles_pay_qr_token
        ON kamyti_cycles (pay_qr_token) WHERE pay_qr_token IS NOT NULL`;
      await q`ALTER TABLE kamyti_payments ADD COLUMN IF NOT EXISTS paid_via text NOT NULL DEFAULT ''`;
      await q`ALTER TABLE kamyti_activity ADD COLUMN IF NOT EXISTS member_id uuid
        REFERENCES kamyti_members(id) ON DELETE SET NULL`;
      // Backfills for legacy rows (idempotent).
      await q`UPDATE kamytis SET collection_day = due_day WHERE collection_day IS NULL`;
      await q`UPDATE kamytis SET draw_day = due_day WHERE draw_day IS NULL`;
      await q`UPDATE kamytis SET started_at = created_at
        WHERE started_at IS NULL AND status <> 'open'`;
      await q`UPDATE kamytis SET invite_token =
          md5(random()::text || clock_timestamp()::text || id::text) || md5(random()::text || id::text)
        WHERE invite_token IS NULL`;
      await q`UPDATE kamytis SET join_qr_token =
          md5(random()::text || clock_timestamp()::text || id::text || 'join') || md5(random()::text || id::text || 'join')
        WHERE join_qr_token IS NULL`;
      await q`UPDATE kamyti_cycles SET payout_date = due_date WHERE payout_date IS NULL`;
      await q`UPDATE kamyti_cycles SET pay_qr_token =
          md5(random()::text || clock_timestamp()::text || id::text) || md5(random()::text || id::text)
        WHERE pay_qr_token IS NULL`;
      await q`UPDATE kamyti_payments SET paid_via = 'host'
        WHERE paid_amount > 0 AND (paid_via IS NULL OR paid_via = '')`;
      // ---- v3 additive migrations ----
      await q`ALTER TABLE kamytis ADD COLUMN IF NOT EXISTS committee_code text`;
      await q`CREATE UNIQUE INDEX IF NOT EXISTS idx_kamytis_committee_code
        ON kamytis (committee_code) WHERE committee_code IS NOT NULL`;
      await q`ALTER TABLE kamyti_cycles ADD COLUMN IF NOT EXISTS start_date date`;
      await q`ALTER TABLE kamyti_cycles ADD COLUMN IF NOT EXISTS end_date date`;
      await q`ALTER TABLE kamyti_cycles ADD COLUMN IF NOT EXISTS payout_status text NOT NULL DEFAULT 'pending'`;
      await q`ALTER TABLE kamyti_cycles ADD COLUMN IF NOT EXISTS payout_given_at timestamptz`;
      await q`ALTER TABLE kamyti_cycles ADD COLUMN IF NOT EXISTS payout_confirmed_at timestamptz`;
      await q`ALTER TABLE kamyti_payments ADD COLUMN IF NOT EXISTS collection_date date`;
      await q`UPDATE kamyti_cycles SET start_date = due_date WHERE start_date IS NULL`;
      await q`UPDATE kamyti_cycles SET end_date = COALESCE(payout_date, due_date) WHERE end_date IS NULL`;
      await q`UPDATE kamyti_cycles SET payout_status = 'confirmed',
        payout_given_at = COALESCE(payout_given_at, payout_at),
        payout_confirmed_at = COALESCE(payout_confirmed_at, payout_at)
        WHERE payout_paid = true AND payout_status = 'pending'`;
      await q`UPDATE kamyti_payments p SET collection_date = c.due_date
        FROM kamyti_cycles c WHERE c.id = p.cycle_id AND p.collection_date IS NULL`;
      // Daily collection = many payment rows per member per cycle, so the old
      // UNIQUE(cycle_id, member_id) must go; uniqueness is per collection date.
      await q`DO $$ DECLARE r record; BEGIN
        FOR r IN SELECT conname FROM pg_constraint
          WHERE conrelid = 'kamyti_payments'::regclass AND contype = 'u'
        LOOP EXECUTE 'ALTER TABLE kamyti_payments DROP CONSTRAINT ' || quote_ident(r.conname);
        END LOOP; END $$`;
      await q`CREATE UNIQUE INDEX IF NOT EXISTS idx_payments_cycle_member_date
        ON kamyti_payments (cycle_id, member_id, collection_date)`;
      // Member uniqueness now also covers pending join requests.
      await q`DROP INDEX IF EXISTS idx_members_kamyti_user`;
      await q`CREATE UNIQUE INDEX idx_members_kamyti_user
        ON kamyti_members (kamyti_id, user_id)
        WHERE user_id IS NOT NULL AND status IN ('invited', 'joined', 'requested')`;
      // Backfill committee codes (KMT-XXXXXX) for existing committees.
      const missingCodes = await q`SELECT id FROM kamytis WHERE committee_code IS NULL`;
      for (const row of missingCodes) {
        for (let attempt = 0; attempt < 20; attempt++) {
          try {
            await q`UPDATE kamytis SET committee_code = ${newCommitteeCode()}
              WHERE id = ${row.id} AND committee_code IS NULL`;
            break;
          } catch (e) {
            if (!/duplicate|unique/i.test(e.message || '') || attempt === 19) throw e;
          }
        }
      }
      // ---- v4 additive migrations ----
      await q`ALTER TABLE kamytis ADD COLUMN IF NOT EXISTS host_first boolean NOT NULL DEFAULT false`;
      await q`ALTER TABLE kamytis ADD COLUMN IF NOT EXISTS turn_order text NOT NULL DEFAULT 'listed'`;
      await q`ALTER TABLE kamyti_members ADD COLUMN IF NOT EXISTS removal_status text NOT NULL DEFAULT 'none'`;
      await q`ALTER TABLE kamyti_members ADD COLUMN IF NOT EXISTS removal_settlement jsonb`;
      await q`ALTER TABLE kamyti_members ADD COLUMN IF NOT EXISTS removal_requested_at timestamptz`;
      await q`CREATE INDEX IF NOT EXISTS idx_kamytis_owner ON kamytis(owner_id)`;
      await q`CREATE INDEX IF NOT EXISTS idx_payments_kamyti ON kamyti_payments(kamyti_id)`;
      await q`CREATE INDEX IF NOT EXISTS idx_cycles_kamyti ON kamyti_cycles(kamyti_id)`;
      await q`CREATE INDEX IF NOT EXISTS idx_members_user ON kamyti_members(user_id)`;
      // ---- v5 additive migrations ----
      // Universal amount payment QR sessions: host creates one with an
      // amount, a member scans it once and the amount allocates across
      // their unpaid collections. Single-use + 15-minute expiry so the
      // host screen can auto-close on the first successful scan.
      await q`CREATE TABLE IF NOT EXISTS kamyti_payment_qr_sessions (
        id uuid PRIMARY KEY,
        kamyti_id uuid NOT NULL REFERENCES kamytis(id) ON DELETE CASCADE,
        amount numeric(14,2) NOT NULL,
        token text NOT NULL UNIQUE,
        status text NOT NULL DEFAULT 'pending',
        used_by_member_id uuid REFERENCES kamyti_members(id) ON DELETE SET NULL,
        used_at timestamptz,
        allocations jsonb,
        leftover numeric(14,2),
        expires_at timestamptz NOT NULL,
        created_at timestamptz NOT NULL DEFAULT now())`;
      await q`CREATE INDEX IF NOT EXISTS idx_payment_qr_sessions_kamyti
        ON kamyti_payment_qr_sessions(kamyti_id)`;
      // ---- v7 additive migrations ----
      // Planned draw order for open committees: array of member ids, one
      // entry per share-turn. Reshufflable before start; locked at start.
      await q`ALTER TABLE kamytis ADD COLUMN IF NOT EXISTS planned_turns jsonb`;
      // ---- v8 additive migrations ----
      // Profile photo stored as a client-resized data URL (validated and
      // size-capped in PATCH /me); phone is the user's own contact number
      // (only ever returned to the user themselves).
      await q`ALTER TABLE kamyti_users ADD COLUMN IF NOT EXISTS avatar_data text`;
      await q`ALTER TABLE kamyti_users ADD COLUMN IF NOT EXISTS phone text NOT NULL DEFAULT ''`;
      // Friend list (for easy future invites). v9: mutual request/accept.
      // Row (user_id=requester, friend_user_id=target, status): 'pending'
      // until the target accepts, then 'accepted' and both are friends
      // (one row covers both directions). Existing v8 one-way rows
      // default to 'accepted' so current friend lists stay intact.
      await q`CREATE TABLE IF NOT EXISTS kamyti_friends (
        user_id uuid NOT NULL REFERENCES kamyti_users(id) ON DELETE CASCADE,
        friend_user_id uuid NOT NULL REFERENCES kamyti_users(id) ON DELETE CASCADE,
        created_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (user_id, friend_user_id),
        CHECK (user_id <> friend_user_id))`;
      await q`ALTER TABLE kamyti_friends
        ADD COLUMN IF NOT EXISTS status text NOT NULL DEFAULT 'accepted'`;
      await q`CREATE INDEX IF NOT EXISTS idx_friends_friend_user
        ON kamyti_friends(friend_user_id)`;
      // Auto-accept trust: row (user_id=A, trusted_user_id=B) means A
      // auto-accepts kamyti invites/requests involving B (see invite and
      // committee-ID request handlers).
      await q`CREATE TABLE IF NOT EXISTS kamyti_auto_accept (
        user_id uuid NOT NULL REFERENCES kamyti_users(id) ON DELETE CASCADE,
        trusted_user_id uuid NOT NULL REFERENCES kamyti_users(id) ON DELETE CASCADE,
        created_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (user_id, trusted_user_id),
        CHECK (user_id <> trusted_user_id))`;
      // ---- v12 additive migrations ----
      // In-app notifications (bell icon) + Web Push subscriptions.
      // kamyti_id is ON DELETE SET NULL so a "committee deleted"
      // notification survives the committee it refers to.
      await q`CREATE TABLE IF NOT EXISTS kamyti_notifications (
        id uuid PRIMARY KEY,
        user_id uuid NOT NULL REFERENCES kamyti_users(id) ON DELETE CASCADE,
        type text NOT NULL DEFAULT 'info',
        title text NOT NULL,
        body text NOT NULL DEFAULT '',
        url text,
        kamyti_id uuid REFERENCES kamytis(id) ON DELETE SET NULL,
        read_at timestamptz,
        created_at timestamptz NOT NULL DEFAULT now())`;
      await q`CREATE INDEX IF NOT EXISTS idx_notifications_user
        ON kamyti_notifications(user_id, created_at DESC)`;
      await q`CREATE INDEX IF NOT EXISTS idx_notifications_unread
        ON kamyti_notifications(user_id) WHERE read_at IS NULL`;
      await q`CREATE TABLE IF NOT EXISTS kamyti_push_subscriptions (
        id uuid PRIMARY KEY,
        user_id uuid NOT NULL REFERENCES kamyti_users(id) ON DELETE CASCADE,
        endpoint text NOT NULL UNIQUE,
        p256dh text NOT NULL,
        auth text NOT NULL,
        created_at timestamptz NOT NULL DEFAULT now())`;
      await q`CREATE INDEX IF NOT EXISTS idx_push_subs_user
        ON kamyti_push_subscriptions(user_id)`;
      // Server settings: VAPID key pair (private key never leaves the
      // server) + the automatic-reminder throttle timestamp.
      await q`CREATE TABLE IF NOT EXISTS kamyti_settings (
        key text PRIMARY KEY, value text NOT NULL)`;
      // One row per reminder already sent (per user+committee+type+day)
      // so opportunistic reminder runs never duplicate a notification.
      await q`CREATE TABLE IF NOT EXISTS kamyti_reminder_log (
        dedupe_key text PRIMARY KEY,
        created_at timestamptz NOT NULL DEFAULT now())`;
      // ---- v13 additive migrations ----
      // Admin panel: platform admins + blocked accounts.
      await q`ALTER TABLE kamyti_users ADD COLUMN IF NOT EXISTS is_admin boolean NOT NULL DEFAULT false`;
      await q`ALTER TABLE kamyti_users ADD COLUMN IF NOT EXISTS blocked boolean NOT NULL DEFAULT false`;
      // Late fee: fixed amount per late collection (0 = off) after grace days.
      await q`ALTER TABLE kamytis ADD COLUMN IF NOT EXISTS late_fee_amount numeric(14,2) NOT NULL DEFAULT 0`;
      await q`ALTER TABLE kamytis ADD COLUMN IF NOT EXISTS late_fee_grace_days int NOT NULL DEFAULT 0`;
      // One row per payment whose late fee the host waived or collected,
      // so a resolved fee never reappears for that collection.
      await q`CREATE TABLE IF NOT EXISTS kamyti_late_fee_waivers (
        id uuid PRIMARY KEY,
        kamyti_id uuid NOT NULL REFERENCES kamytis(id) ON DELETE CASCADE,
        member_id uuid NOT NULL REFERENCES kamyti_members(id) ON DELETE CASCADE,
        payment_id uuid NOT NULL UNIQUE REFERENCES kamyti_payments(id) ON DELETE CASCADE,
        kind text NOT NULL DEFAULT 'waived',
        amount numeric(14,2) NOT NULL DEFAULT 0,
        created_at timestamptz NOT NULL DEFAULT now())`;
      await q`CREATE INDEX IF NOT EXISTS idx_late_fee_waivers_kamyti
        ON kamyti_late_fee_waivers(kamyti_id)`;
      // Turn swap requests: target member accepts AND host approves
      // (host approval is skipped when the host is a party/requester;
      // manual target members are decided by the host).
      await q`CREATE TABLE IF NOT EXISTS kamyti_turn_swaps (
        id uuid PRIMARY KEY,
        kamyti_id uuid NOT NULL REFERENCES kamytis(id) ON DELETE CASCADE,
        from_member_id uuid NOT NULL REFERENCES kamyti_members(id) ON DELETE CASCADE,
        to_member_id uuid NOT NULL REFERENCES kamyti_members(id) ON DELETE CASCADE,
        from_cycle_id uuid REFERENCES kamyti_cycles(id) ON DELETE CASCADE,
        to_cycle_id uuid REFERENCES kamyti_cycles(id) ON DELETE CASCADE,
        from_turn int NOT NULL,
        to_turn int NOT NULL,
        requested_by_user_id uuid REFERENCES kamyti_users(id) ON DELETE SET NULL,
        status text NOT NULL DEFAULT 'pending',
        target_status text NOT NULL DEFAULT 'pending',
        host_status text NOT NULL DEFAULT 'pending',
        created_at timestamptz NOT NULL DEFAULT now(),
        updated_at timestamptz NOT NULL DEFAULT now())`;
      await q`CREATE INDEX IF NOT EXISTS idx_turn_swaps_kamyti
        ON kamyti_turn_swaps(kamyti_id, status)`;
    })().catch((e) => { schemaReady = undefined; throw e; });
  }
  return schemaReady;
}

// Committees delete themselves 10 days after ending (FKs cascade to
// members/cycles/payments/activity).
async function purgeExpired() {
  await sql()`DELETE FROM kamytis WHERE delete_after IS NOT NULL AND delete_after < now()`;
}

async function hashPassword(password) {
  const salt = randomBytes(16).toString('hex');
  const derived = await kdf(password, salt, 64);
  return `${salt}:${derived.toString('hex')}`;
}
async function verifyPassword(password, stored) {
  const [salt, hex] = String(stored).split(':');
  if (!salt || !hex) return false;
  const derived = await kdf(password, salt, 64);
  const expected = Buffer.from(hex, 'hex');
  return derived.length === expected.length && timingSafeEqual(derived, expected);
}

const loginAttempts = new Map();
function rateLimit(key) {
  const now = Date.now();
  const list = (loginAttempts.get(key) || []).filter((t) => now - t < 15 * 60 * 1000);
  list.push(now);
  loginAttempts.set(key, list);
  if (list.length > 12) throw err('Too many attempts. Try again in 15 minutes.', 429);
}

async function createSession(userId) {
  const token = randomBytes(32).toString('hex');
  const expires = new Date(Date.now() + 30 * 24 * 3600 * 1000).toISOString();
  await sql()`INSERT INTO kamyti_sessions (token_hash, user_id, expires_at) VALUES (${sha(token)}, ${userId}, ${expires})`;
  return token;
}

// Own-account view (includes email/phone/avatar). Never use for other
// users — public profiles are built explicitly without email/phone.
const publicUser = (u) => ({
  id: u.id, name: u.name, email: u.email, username: u.username || null,
  phone: u.phone || '', avatar: u.avatar_data || u.avatar || null,
  isAdmin: !!u.is_admin, is_admin: !!u.is_admin, blocked: !!u.blocked,
});
// Admin seed: username 'ahmiiraj123' is always an admin, plus any
// usernames listed in kamyti_settings key 'admin_usernames' (CSV).
async function adminUsernames() {
  const set = new Set(['ahmiiraj123']);
  try {
    const rows = await sql()`SELECT value FROM kamyti_settings
      WHERE key = 'admin_usernames'`;
    if (rows.length) {
      for (const part of String(rows[0].value || '').split(',')) {
        const name = part.trim().toLowerCase().replace(/^@/, '');
        if (name) set.add(name);
      }
    }
  } catch (e) { /* settings table may not exist on very first boot */ }
  return set;
}
async function isAdminUsername(username) {
  if (!username) return false;
  return (await adminUsernames()).has(String(username).toLowerCase());
}
function requireAdmin(user) {
  if (!user || !user.is_admin) {
    throw err('Admin access only.', 403, 'ADMIN_ONLY');
  }
}

async function requireUser(req) {
  const auth = req.headers.get('authorization') || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
  if (!token) throw err('Please sign in.', 401);
  const rows = await sql()`
    SELECT u.id, u.name, u.email, u.username, u.phone, u.avatar_data, u.created_at,
      u.is_admin, u.blocked FROM kamyti_sessions s
    JOIN kamyti_users u ON u.id = s.user_id
    WHERE s.token_hash = ${sha(token)} AND s.expires_at > now()`;
  if (!rows.length) throw err('Session expired. Please sign in again.', 401);
  if (rows[0].blocked) {
    throw err('Your account has been blocked. Please contact the admin.', 403, 'ACCOUNT_BLOCKED');
  }
  return rows[0];
}

// Usernames: lowercase, 3-20 chars, letters/digits/dot/underscore.
function parseUsername(v) {
  const username = str(v, 30).toLowerCase().replace(/^@/, '');
  if (!/^[a-z0-9_.]{3,20}$/.test(username)) {
    throw err('Username must be 3-20 characters: letters, numbers, dot or underscore.');
  }
  return username;
}
async function assertUsernameFree(username, exceptUserId = null) {
  const rows = await sql()`SELECT id FROM kamyti_users WHERE username = ${username}`;
  if (rows.length && rows[0].id !== exceptUserId) throw err('That username is taken.', 409);
}

// Profile photo: client resizes before upload; server only accepts a
// bounded base64 data URL (jpeg/png/webp, ~300KB of characters) or null
// to remove. No external URLs, so avatars cannot hotlink/track.
const AVATAR_MAX_CHARS = 300000;
function parseAvatar(v) {
  if (v === null || v === '') return null;
  if (typeof v !== 'string') throw err('Profile photo must be an image upload.');
  const avatar = v.trim();
  if (avatar.length > AVATAR_MAX_CHARS) {
    throw err('Profile photo is too large. Please choose a smaller image.', 413);
  }
  if (!/^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/]+={0,2}$/.test(avatar)) {
    throw err('Profile photo must be a JPEG, PNG or WebP image.');
  }
  return avatar;
}
function parsePhone(v) {
  const phone = str(v, 30);
  if (phone && !/^[+0-9][0-9\s\-()]{5,29}$/.test(phone)) {
    throw err('Enter a valid phone number.');
  }
  return phone;
}
async function userByUsername(username) {
  const rows = await sql()`SELECT id, name, username, avatar_data, created_at
    FROM kamyti_users WHERE username = ${username}`;
  if (!rows.length) throw err('No user with that username.', 404);
  return rows[0];
}
// Does `userId` auto-accept kamyti invites/requests involving `trustedId`?
async function hasAutoAccept(userId, trustedId) {
  if (!userId || !trustedId || userId === trustedId) return false;
  const rows = await sql()`SELECT 1 AS ok FROM kamyti_auto_accept
    WHERE user_id = ${userId} AND trusted_user_id = ${trustedId}`;
  return rows.length > 0;
}
// Friend state between viewer and target: 'friends' (accepted, either
// direction), 'pending_outgoing' (I sent them a request),
// 'pending_incoming' (they sent me one), or 'none'.
async function friendStatusBetween(userId, targetId) {
  if (!userId || !targetId || userId === targetId) return 'none';
  const rows = await sql()`SELECT user_id, status FROM kamyti_friends
    WHERE (user_id = ${userId} AND friend_user_id = ${targetId})
       OR (user_id = ${targetId} AND friend_user_id = ${userId})`;
  if (rows.some((r) => r.status === 'accepted')) return 'friends';
  if (rows.some((r) => r.user_id === userId)) return 'pending_outgoing';
  if (rows.length) return 'pending_incoming';
  return 'none';
}
async function profileCounts(userId) {
  const rows = await sql()`SELECT
    (SELECT COUNT(*)::int FROM kamytis WHERE owner_id = ${userId}) AS hosted,
    (SELECT COUNT(DISTINCT kamyti_id)::int FROM kamyti_members
      WHERE user_id = ${userId} AND status = 'joined') AS joined,
    (SELECT COUNT(*)::int FROM kamyti_friends
      WHERE status = 'accepted'
        AND (user_id = ${userId} OR friend_user_id = ${userId})) AS friends`;
  return {
    hostedCount: rows[0].hosted, joinedCount: rows[0].joined,
    friendsCount: rows[0].friends,
  };
}

// ---- Dates & committee settings ----
const dateStr = (d) => (d instanceof Date ? d.toISOString().slice(0, 10) : String(d).slice(0, 10));
const daysInMonth = (y, m) => new Date(Date.UTC(y, m, 0)).getUTCDate();
const fmtISO = (y, m, d) => `${y}-${String(m).padStart(2, '0')}-${String(d).padStart(2, '0')}`;
function addMonths(dateISO, months, dueDay) {
  const [y, m] = dateISO.split('-').map(Number);
  const total = (y * 12 + (m - 1)) + months;
  const yy = Math.floor(total / 12), mm = (total % 12) + 1;
  const dd = Math.min(Math.max(dueDay || 1, 1), daysInMonth(yy, mm));
  return fmtISO(yy, mm, dd);
}
function addDays(dateISO, days) {
  const [y, m, d] = dateISO.split('-').map(Number);
  return new Date(Date.UTC(y, m - 1, d + days)).toISOString().slice(0, 10);
}
// Day `day` clamped into the month containing dateISO.
function dayInMonthOf(dateISO, day) {
  const [y, m] = dateISO.split('-').map(Number);
  return fmtISO(y, m, Math.min(Math.max(day || 1, 1), daysInMonth(y, m)));
}

const collectionFreqOf = (k) => (k.collection_freq === 'daily' ? 'daily'
  : k.collection_freq === 'half' ? 'half' : 'monthly');
const drawPeriodOf = (k) => (k.draw_period === 'half' ? 'half' : 'monthly');
const collectionDayOf = (k) => k.collection_day || k.due_day || 1;
const drawDayOf = (k) => k.draw_day || k.due_day || 1;
// Second date for a half-month schedule: the stored day2, or derived
// (+15 days, wrapping) for committees created before v14.
const secondDayOf = (day, day2) => day2 || (day + 15 <= 31 ? day + 15 : day - 15);
const collectionDay2Of = (k) => (collectionFreqOf(k) === 'half'
  ? secondDayOf(collectionDayOf(k), k.collection_day2) : null);
const drawDay2Of = (k) => (drawPeriodOf(k) === 'half'
  ? secondDayOf(drawDayOf(k), k.draw_day2) : null);
// How many monthly-amount units fall inside one draw cycle. Amount is
// per share per month (per day for daily collection): a half-month
// draw cycle collects half a month, whether collection is monthly
// (1 x amount/2) or half-monthly (1 x amount/2); a monthly draw cycle
// collects a full month (1 x amount, or 2 x amount/2 half-monthly).
function collectionsPerCycle(k) {
  if (collectionFreqOf(k) === 'daily') return drawPeriodOf(k) === 'half' ? 15 : 30;
  return drawPeriodOf(k) === 'half' ? 0.5 : 1;
}
const dueFor = (k, member) => money(Number(k.amount) * member.shares * collectionsPerCycle(k));

// Occurrence of day-of-month `day` (clamped) on/after dateISO, and the
// first occurrence inside [from, toExclusive) or null.
function dayOnOrAfter(dateISO, day) {
  const here = dayInMonthOf(dateISO, day);
  return here >= dateISO ? here : dayInMonthOf(addMonths(dateISO, 1, 1), day);
}
function dayInWindow(day, from, toExclusive) {
  const d = dayOnOrAfter(from, day);
  return d < toExclusive ? d : null;
}

// Payout dates for half-month draw with two set dates (v14): the two
// days alternate every month, e.g. draw dates 5 & 20 starting 27 Dec
// pay out 5 Jan, 20 Jan, 5 Feb, 20 Feb... The first payout is the
// first of the two dates strictly after the start date.
function halfDrawPayout(k, i) {
  const startDate = dateStr(k.start_date);
  const days = [drawDayOf(k), drawDay2Of(k)].sort((a, b) => a - b);
  // Generate candidates month by month until we pass index i.
  const seq = [];
  for (let m = 0; seq.length <= i + 1 && m < i + 24; m++) {
    const monthDate = addMonths(startDate, m, 1);
    for (const d of days) {
      const cand = dayInMonthOf(monthDate, d);
      if (cand > startDate && seq[seq.length - 1] !== cand) seq.push(cand);
    }
  }
  return seq[i];
}

// Dates for cycle index i (0-based). Cycle window is
// [cycleStart, cycleEnd): collections inside it belong to this cycle.
// Half-month draw with two dates: window runs from the day after the
// previous payout (start date for cycle 1) through this payout day.
// Legacy half draw (no draw_day2 stored, pre-v14 committees) keeps
// the old 15-day windows so started committees never change.
function cycleDates(k, i) {
  const startDate = dateStr(k.start_date);
  const startDay = Number(startDate.split('-')[2]);
  let cycleStart, cycleEnd, payoutDate;
  if (drawPeriodOf(k) === 'half' && k.draw_day2) {
    payoutDate = halfDrawPayout(k, i);
    cycleStart = i === 0 ? startDate : addDays(halfDrawPayout(k, i - 1), 1);
    cycleEnd = addDays(payoutDate, 1);
  } else if (drawPeriodOf(k) === 'half') {
    cycleStart = addDays(startDate, i * 15);
    payoutDate = addDays(cycleStart, 14);
    cycleEnd = addDays(cycleStart, 15);
  } else {
    cycleStart = addMonths(startDate, i, startDay);
    payoutDate = dayInMonthOf(cycleStart, drawDayOf(k));
    cycleEnd = addMonths(cycleStart, 1, startDay);
  }
  const events = collectionEvents(k, cycleStart, cycleEnd);
  const dueDate = events.length ? events[0].date
    : (collectionFreqOf(k) === 'daily' ? cycleStart
      : dayInMonthOf(cycleStart, collectionDayOf(k)));
  return { cycleStart, cycleEnd, dueDate, payoutDate };
}

// Collection events inside one cycle: [{date, duePerShare}], sorted,
// duplicate dates merged (e.g. days 30 & 31 both clamp to 28 Feb).
// Daily: every day. Monthly collection + monthly draw: one event of
// the full monthly amount. Half-month collection: two events of
// amount/2 on the two set dates (monthly draw) or one (half draw).
// Monthly collection + half draw: one event of amount/2.
function collectionEvents(k, cycleStart, cycleEnd) {
  const amount = Number(k.amount);
  const freq = collectionFreqOf(k);
  let events = [];
  if (freq === 'daily') {
    for (let d = cycleStart; d < cycleEnd; d = addDays(d, 1)) {
      events.push({ date: d, duePerShare: amount });
    }
    if (!events.length) events = [{ date: cycleStart, duePerShare: amount }];
  } else if (freq === 'half' && drawPeriodOf(k) === 'monthly') {
    for (const day of [collectionDayOf(k), collectionDay2Of(k)]) {
      const d = dayInWindow(day, cycleStart, cycleEnd)
        || dayOnOrAfter(cycleStart, day);
      events.push({ date: d, duePerShare: amount / 2 });
    }
  } else if (freq === 'half' || drawPeriodOf(k) === 'half') {
    // One half-month collection per cycle: the first set date that
    // falls in the window, else the payout day (cycleEnd - 1).
    const days = freq === 'half'
      ? [collectionDayOf(k), collectionDay2Of(k)]
      : [collectionDayOf(k), secondDayOf(collectionDayOf(k), null)];
    const inWindow = days.map((day) => dayInWindow(day, cycleStart, cycleEnd))
      .filter(Boolean).sort();
    events = [{ date: inWindow[0] || addDays(cycleEnd, -1), duePerShare: amount / 2 }];
  } else {
    events = [{ date: dayInMonthOf(cycleStart, collectionDayOf(k)), duePerShare: amount }];
  }
  events.sort((a, b) => (a.date < b.date ? -1 : 1));
  const merged = [];
  for (const ev of events) {
    const last = merged[merged.length - 1];
    if (last && last.date === ev.date) last.duePerShare += ev.duePerShare;
    else merged.push({ ...ev });
  }
  return merged;
}

async function logActivity(kamytiId, action, detail, memberId = null) {
  await sql()`INSERT INTO kamyti_activity (id, kamyti_id, action, detail, member_id)
    VALUES (${randomUUID()}, ${kamytiId}, ${action}, ${detail || ''}, ${memberId})`;
}
const activityQuery = (kamytiId, action, detail, memberId = null) =>
  sql()`INSERT INTO kamyti_activity (id, kamyti_id, action, detail, member_id)
    VALUES (${randomUUID()}, ${kamytiId}, ${action}, ${detail || ''}, ${memberId})`;

async function ownedKamyti(userId, id) {
  const rows = await sql()`SELECT * FROM kamytis WHERE id = ${id} AND owner_id = ${userId}`;
  if (!rows.length) throw err('Kamyti not found.', 404);
  return rows[0];
}
async function kamytiById(id) {
  const rows = await sql()`SELECT * FROM kamytis WHERE id = ${id}`;
  if (!rows.length) throw err('Kamyti not found.', 404);
  return rows[0];
}
async function myJoinedMember(kamytiId, userId) {
  const rows = await sql()`SELECT * FROM kamyti_members
    WHERE kamyti_id = ${kamytiId} AND user_id = ${userId} AND status = 'joined'`;
  return rows[0] || null;
}
const isStarted = (k) => k.status !== 'open';

// Committee completes when every cycle payout is confirmed; records then
// auto-delete after 10 days.
async function maybeCompleteCommittee(kamytiId) {
  const q = sql();
  const rows = await q`SELECT status, name, owner_id FROM kamytis WHERE id = ${kamytiId}`;
  if (!rows.length || rows[0].status !== 'active') return rows[0]?.status || null;
  const counts = await q`SELECT COUNT(*)::int AS total,
      COUNT(*) FILTER (WHERE payout_status <> 'confirmed')::int AS remaining
    FROM kamyti_cycles WHERE kamyti_id = ${kamytiId}`;
  if (counts[0].total > 0 && counts[0].remaining === 0) {
    await q`UPDATE kamytis SET status = 'completed', ended_at = now(),
      delete_after = now() + interval '10 days' WHERE id = ${kamytiId}`;
    await logActivity(kamytiId, 'completed', 'All payouts confirmed. Records delete in 10 days.');
    await notifyCommitteeAll(kamytiId, 'committee_completed',
      'Committee completed 🎉',
      `${rows[0].name} is complete — every payout has been confirmed. Records delete in 10 days.`);
    return 'completed';
  }
  return 'active';
}

// ---- Notifications + Web Push (v12) ----
// Every action notifies the relevant other user(s): an in-app row for
// the bell icon plus a Web Push to each of their subscribed devices.
// Notification failures must NEVER fail the main request, so notify()
// swallows its own errors.
const kamytiUrl = (kamytiId) => (kamytiId ? `kamyti.html?id=${kamytiId}` : 'index.html');
const fmtMoney = (currency, amount) => `${currency || 'GBP'} ${money(amount)}`;

let vapidPromise;
async function getVapidKeys() {
  if (!vapidPromise) {
    vapidPromise = (async () => {
      const q = sql();
      const read = async () => {
        const rows = await q`SELECT key, value FROM kamyti_settings
          WHERE key IN ('vapid_public_key', 'vapid_private_key')`;
        const map = Object.fromEntries(rows.map((r) => [r.key, r.value]));
        return map.vapid_public_key && map.vapid_private_key
          ? { publicKey: map.vapid_public_key, privateKey: map.vapid_private_key }
          : null;
      };
      const existing = await read();
      if (existing) return existing;
      // Generate once. ON CONFLICT DO NOTHING + re-read makes this safe
      // when two instances race: the loser uses the winner's keys, so
      // subscriptions always match the public key clients were given.
      const keys = generateVAPIDKeys();
      await q`INSERT INTO kamyti_settings (key, value) VALUES
          ('vapid_public_key', ${keys.publicKey}),
          ('vapid_private_key', ${keys.privateKey})
        ON CONFLICT (key) DO NOTHING`;
      return (await read()) || keys;
    })().catch((e) => { vapidPromise = undefined; throw e; });
  }
  return vapidPromise;
}

// Push to every device the user subscribed; dead subscriptions
// (404/410 from the push service) are deleted. Never throws.
async function sendPush(userId, payload) {
  try {
    const q = sql();
    const subs = await q`SELECT endpoint, p256dh, auth
      FROM kamyti_push_subscriptions WHERE user_id = ${userId}`;
    if (!subs.length) return;
    const keys = await getVapidKeys();
    await Promise.allSettled(subs.map(async (sub) => {
      try {
        await sendNotification(
          { endpoint: sub.endpoint, keys: { p256dh: sub.p256dh, auth: sub.auth } },
          JSON.stringify(payload),
          {
            vapidDetails: {
              subject: 'mailto:softqiralondon@gmail.com',
              publicKey: keys.publicKey,
              privateKey: keys.privateKey,
            },
            TTL: 24 * 3600,
            timeout: 8000,
          });
      } catch (e) {
        if (e && (e.statusCode === 404 || e.statusCode === 410)) {
          await q`DELETE FROM kamyti_push_subscriptions
            WHERE endpoint = ${sub.endpoint}`.catch(() => {});
        }
      }
    }));
  } catch { /* push is best-effort */ }
}

// Insert the in-app notification and fire the push. Never throws.
async function notify(userId, type, title, body, url = null, kamytiId = null) {
  if (!userId) return;
  try {
    const id = randomUUID();
    const link = url || kamytiUrl(kamytiId);
    await sql()`INSERT INTO kamyti_notifications
        (id, user_id, type, title, body, url, kamyti_id)
      VALUES (${id}, ${userId}, ${type}, ${str(title, 160)},
        ${str(body, 500)}, ${link}, ${kamytiId})`;
    await sendPush(userId, {
      title, body, url: link, type, kamytiId, notificationId: id,
    });
  } catch (e) {
    console.error('kamyti notify failed:', e.message);
  }
}
async function notifyMany(userIds, type, title, body, url = null, kamytiId = null) {
  const ids = [...new Set((userIds || []).filter(Boolean))];
  await Promise.all(ids.map((id) => notify(id, type, title, body, url, kamytiId)));
}
// All joined account members of a committee, optionally excluding one
// user (usually the actor / host).
async function notifyCommitteeMembers(kamytiId, excludeUserId, type, title, body) {
  try {
    const rows = await sql()`SELECT DISTINCT user_id FROM kamyti_members
      WHERE kamyti_id = ${kamytiId} AND status = 'joined' AND user_id IS NOT NULL`;
    await notifyMany(rows.map((r) => r.user_id).filter((id) => id !== excludeUserId),
      type, title, body, kamytiUrl(kamytiId), kamytiId);
  } catch { /* best-effort */ }
}
// Host + every joined account member (e.g. committee completed).
async function notifyCommitteeAll(kamytiId, type, title, body) {
  try {
    const rows = await sql()`
      SELECT owner_id AS user_id FROM kamytis WHERE id = ${kamytiId}
      UNION
      SELECT user_id FROM kamyti_members
        WHERE kamyti_id = ${kamytiId} AND status = 'joined' AND user_id IS NOT NULL`;
    await notifyMany(rows.map((r) => r.user_id), type, title, body,
      kamytiUrl(kamytiId), kamytiId);
  } catch { /* best-effort */ }
}

// ---- Automatic reminders (v12) ----
// No cron on a Neon Function, so reminders run opportunistically from
// GET /notifications, GET /notifications/unread-count and GET /kamytis,
// throttled to at most once an hour via an atomic settings claim, and
// deduped per user+committee+type+day via kamyti_reminder_log.
async function reminderOnce(dedupeKey, send) {
  const inserted = await sql()`INSERT INTO kamyti_reminder_log (dedupe_key)
    VALUES (${dedupeKey}) ON CONFLICT (dedupe_key) DO NOTHING
    RETURNING dedupe_key`;
  if (inserted.length) await send();
}
async function runReminders() {
  try {
    const q = sql();
    // Atomic hourly throttle: only the run that claims the timestamp
    // proceeds; everyone else returns immediately.
    const claim = await q`INSERT INTO kamyti_settings (key, value)
        VALUES ('reminders_last_run', now()::text)
      ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value
        WHERE kamyti_settings.value::timestamptz < now() - interval '1 hour'
      RETURNING key`;
    if (!claim.length) return;
    const today = todayISO();
    const tomorrow = addDays(today, 1);

    // Payment due today / overdue, per joined account member. Amounts
    // use due-to-date minus everything paid, so advance payments
    // (dueNow 0) never trigger a reminder.
    const memberRows = await q`
      SELECT m.user_id, m.name AS member_name, k.id AS kamyti_id,
        k.name AS kamyti_name, k.currency, k.owner_id,
        COALESCE(SUM(p.due_amount) FILTER (
          WHERE p.collection_date <= CURRENT_DATE), 0) AS due_to_date,
        COALESCE(SUM(p.paid_amount), 0) AS paid_total,
        COUNT(*) FILTER (WHERE p.paid_amount < p.due_amount
          AND p.collection_date = CURRENT_DATE)::int AS due_today_count,
        COUNT(*) FILTER (WHERE p.paid_amount < p.due_amount
          AND p.collection_date < CURRENT_DATE)::int AS overdue_count,
        COALESCE(k.late_fee_amount, 0) AS late_fee_amount,
        COUNT(*) FILTER (WHERE p.paid_amount < p.due_amount
          AND p.collection_date + COALESCE(k.late_fee_grace_days,0) < CURRENT_DATE
          AND NOT EXISTS (SELECT 1 FROM kamyti_late_fee_waivers w
            WHERE w.payment_id = p.id))::int AS late_count
      FROM kamyti_payments p
      JOIN kamytis k ON k.id = p.kamyti_id AND k.status = 'active'
      JOIN kamyti_members m ON m.id = p.member_id
        AND m.status = 'joined' AND m.user_id IS NOT NULL
      GROUP BY m.user_id, m.name, k.id, k.name, k.currency, k.owner_id,
        k.late_fee_amount, k.late_fee_grace_days`;
    const overdueByCommittee = new Map();
    for (const r of memberRows) {
      const dueNow = money(Math.max(0, Number(r.due_to_date) - Number(r.paid_total)));
      if (dueNow <= 0) continue;
      if (r.due_today_count > 0) {
        await reminderOnce(`payment_due_today:${r.user_id}:${r.kamyti_id}:${today}`,
          () => notify(r.user_id, 'payment_due_today', 'Payment due today',
            `${r.kamyti_name}: ${fmtMoney(r.currency, dueNow)} is due today.`,
            kamytiUrl(r.kamyti_id), r.kamyti_id));
      }
      if (r.overdue_count > 0) {
        const lateFee = money(Number(r.late_fee_amount || 0) * (r.late_count || 0));
        await reminderOnce(`payment_overdue:${r.user_id}:${r.kamyti_id}:${today}`,
          () => notify(r.user_id, 'payment_overdue', 'Payment overdue',
            `${r.kamyti_name}: ${fmtMoney(r.currency, dueNow)} is overdue. Please pay as soon as you can.`
              + (lateFee > 0
                ? ` A late fee of ${fmtMoney(r.currency, lateFee)} also applies.`
                : ''),
            kamytiUrl(r.kamyti_id), r.kamyti_id));
        if (r.user_id !== r.owner_id) {
          const agg = overdueByCommittee.get(r.kamyti_id) || {
            ownerId: r.owner_id, name: r.kamyti_name, currency: r.currency,
            members: 0, amount: 0,
          };
          agg.members += 1;
          agg.amount = money(agg.amount + dueNow);
          overdueByCommittee.set(r.kamyti_id, agg);
        }
      }
    }
    // Host summary of overdue members (one per committee per day).
    for (const [kamytiId, agg] of overdueByCommittee) {
      await reminderOnce(`overdue_summary:${agg.ownerId}:${kamytiId}:${today}`,
        () => notify(agg.ownerId, 'overdue_summary', 'Overdue payments',
          `${agg.name}: ${agg.members} member${agg.members === 1 ? '' : 's'} overdue, ${fmtMoney(agg.currency, agg.amount)} still to collect.`,
          kamytiUrl(kamytiId), kamytiId));
    }

    // Payout turns today / tomorrow + host warning when the pool is
    // not fully collected yet.
    const cycleRows = await q`
      SELECT c.id AS cycle_id, c.cycle_no, c.payout_date, c.payout_status,
        m.user_id AS turn_user_id, m.name AS turn_name,
        k.id AS kamyti_id, k.name AS kamyti_name, k.currency, k.owner_id,
        COALESCE((SELECT SUM(due_amount) FROM kamyti_payments p
          WHERE p.cycle_id = c.id), 0) AS pool_expected,
        COALESCE((SELECT SUM(paid_amount) FROM kamyti_payments p
          WHERE p.cycle_id = c.id), 0) AS pool_collected
      FROM kamyti_cycles c
      JOIN kamytis k ON k.id = c.kamyti_id AND k.status = 'active'
      JOIN kamyti_members m ON m.id = c.turn_member_id
      WHERE (c.payout_status = 'pending'
          AND c.payout_date IN (CURRENT_DATE, CURRENT_DATE + 1))
        OR c.payout_status = 'given'`;
    for (const c of cycleRows) {
      const payoutDate = dateStr(c.payout_date);
      const when = payoutDate === today ? 'today' : 'tomorrow';
      if (c.payout_status === 'given') {
        // Payout given but not yet confirmed by the receiving member.
        if (c.turn_user_id) {
          await reminderOnce(`payout_confirm_reminder:${c.turn_user_id}:${c.cycle_id}:${today}`,
            () => notify(c.turn_user_id, 'payout_confirm_reminder',
              'Please confirm your payout',
              `${c.kamyti_name}: the host marked your cycle ${c.cycle_no} pot as given. Please confirm you received it.`,
              kamytiUrl(c.kamyti_id), c.kamyti_id));
        }
        continue;
      }
      if (c.turn_user_id) {
        await reminderOnce(`payout_turn:${c.turn_user_id}:${c.cycle_id}:${today}`,
          () => notify(c.turn_user_id, 'payout_turn',
            when === 'today' ? 'Your payout is today 🎉' : 'Your payout is tomorrow 🎉',
            `${c.kamyti_name}: cycle ${c.cycle_no} pot (${fmtMoney(c.currency, c.pool_expected)}) is yours ${when}.`,
            kamytiUrl(c.kamyti_id), c.kamyti_id));
      }
      const short = money(Number(c.pool_expected) - Number(c.pool_collected));
      if (short > 0) {
        await reminderOnce(`pool_incomplete:${c.owner_id}:${c.cycle_id}:${today}`,
          () => notify(c.owner_id, 'pool_incomplete', 'Pool not fully collected',
            `${c.kamyti_name}: ${c.turn_name}'s payout is ${when} but ${fmtMoney(c.currency, short)} of the cycle ${c.cycle_no} pool is still to collect.`,
            kamytiUrl(c.kamyti_id), c.kamyti_id));
      }
    }
    // Keep the dedupe log bounded (keys are per-day).
    await q`DELETE FROM kamyti_reminder_log
      WHERE created_at < now() - interval '30 days'`;
  } catch (e) {
    console.error('kamyti reminders failed:', e.message);
  }
}

// Settlement for removing a member after start: what they paid in vs the
// pots they already received (given or confirmed).
async function computeSettlement(member) {
  const q = sql();
  const paidRows = await q`SELECT COALESCE(SUM(paid_amount),0) AS paid_in
    FROM kamyti_payments WHERE member_id = ${member.id}`;
  const payoutRows = await q`
    SELECT c.id, COALESCE((SELECT SUM(p.due_amount) FROM kamyti_payments p
      WHERE p.cycle_id = c.id), 0) AS pot
    FROM kamyti_cycles c
    WHERE c.turn_member_id = ${member.id} AND c.payout_status IN ('given', 'confirmed')`;
  const paidIn = money(paidRows[0].paid_in);
  const payoutReceived = money(payoutRows.reduce((sum, r) => sum + Number(r.pot), 0));
  const net = money(paidIn - payoutReceived);
  return {
    memberId: member.id, name: member.name, paidIn, payoutReceived, net,
    direction: net > 0 ? 'host_refunds_member' : net < 0 ? 'member_pays_host' : 'settled',
    amount: money(Math.abs(net)), hasPayout: payoutRows.length > 0,
  };
}

// Finalize an approved removal: unpaid obligations end, future turn cycles
// (payout not given/confirmed) are deleted with all their payment rows so
// the pool shrinks, remaining cycles renumber, paid history is kept.
async function finalizeRemoval(member, settlement) {
  const q = sql();
  const futureCycles = await q`SELECT id FROM kamyti_cycles
    WHERE turn_member_id = ${member.id}
      AND COALESCE(payout_status, 'pending') NOT IN ('given', 'confirmed')`;
  const queries = [];
  for (const c of futureCycles) {
    queries.push(q`DELETE FROM kamyti_payments WHERE cycle_id = ${c.id}`);
    queries.push(q`DELETE FROM kamyti_cycles WHERE id = ${c.id}`);
  }
  queries.push(q`DELETE FROM kamyti_payments
    WHERE member_id = ${member.id} AND paid_amount < due_amount`);
  // A payout already given to this member is settled by the removal itself.
  queries.push(q`UPDATE kamyti_cycles SET payout_status = 'confirmed',
      payout_paid = true, payout_confirmed_at = COALESCE(payout_confirmed_at, now())
    WHERE turn_member_id = ${member.id} AND payout_status = 'given'`);
  queries.push(q`UPDATE kamyti_members SET status = 'removed',
      removal_status = 'none', removal_requested_at = NULL
    WHERE id = ${member.id}`);
  await q.transaction(queries);
  // Renumber remaining cycles sequentially (ascending targets never clash).
  const remaining = await q`SELECT id, cycle_no FROM kamyti_cycles
    WHERE kamyti_id = ${member.kamyti_id} ORDER BY cycle_no`;
  for (let i = 0; i < remaining.length; i++) {
    if (remaining[i].cycle_no !== i + 1) {
      await q`UPDATE kamyti_cycles SET cycle_no = ${i + 1} WHERE id = ${remaining[i].id}`;
    }
  }
  const detail = settlement
    ? `${member.name} removed. Paid in ${settlement.paidIn}, payout received ${settlement.payoutReceived}, net ${settlement.net} (${settlement.direction}).`
    : `${member.name} removed.`;
  await logActivity(member.kamyti_id, 'member_removed', detail, member.id);
  await maybeCompleteCommittee(member.kamyti_id);
}
function assertJoinable(k) {
  if (k.status === 'completed' || k.status === 'archived') {
    throw err('This committee has ended.', 400);
  }
}

// One turn per share. Modes: as-listed, random draw, or host-first.
// Random draws NEVER give one person consecutive turns when that is
// mathematically possible (nobody holds more than half the turns); when
// someone does hold more than half, adjacencies are minimized instead.
// Host-first spreads the host's shares evenly over the whole sequence:
// 1 share -> first; 2 -> first + last; 3 -> first + middle + last;
// more -> first, last, and the rest evenly spaced in between
// (e.g. 4 host shares in 12 turns land on turns 1, 5, 8, 12).
function hostTurnPositions(hostShares, totalTurns) {
  if (hostShares <= 0 || totalTurns <= 0) return [];
  if (hostShares === 1) return [0];
  const positions = [];
  for (let i = 0; i < hostShares; i++) {
    let pos = Math.round((i * (totalTurns - 1)) / (hostShares - 1));
    if (positions.length && pos <= positions[positions.length - 1]) {
      pos = positions[positions.length - 1] + 1;
    }
    positions.push(Math.min(pos, totalTurns - 1));
  }
  // Rounding can collide at the tail when hostShares is close to
  // totalTurns; walk back so positions stay strictly increasing.
  for (let i = positions.length - 2; i >= 0; i--) {
    if (positions[i] >= positions[i + 1]) positions[i] = positions[i + 1] - 1;
  }
  return positions;
}

// Arrange `counts` (Map memberId -> {member, count}) into the unpinned
// slots of a sequence of `length`, where `pinned` (Map index -> member)
// slots are already fixed (host positions, or cycles already paid out).
// No two neighbouring turns share a member — including against pinned
// neighbours — whenever possible. Randomized greedy attempts first
// (fast, varied), then a backtracking search to guarantee a solution
// exists if greedy keeps missing it, then best-effort minimization.
function arrangeTurns(length, counts, pinned = new Map()) {
  const result = new Array(length).fill(null);
  for (const [idx, member] of pinned) result[idx] = member;
  const slots = [];
  for (let i = 0; i < length; i++) if (!result[i]) slots.push(i);
  if (!slots.length) return result;
  const ids = [...counts.keys()].filter((id) => counts.get(id).count > 0);
  const totalToPlace = ids.reduce((sum, id) => sum + counts.get(id).count, 0);
  if (totalToPlace !== slots.length) {
    throw err('Turn counts do not match the number of draws.');
  }
  const adjacencyCount = (seq) => {
    let n = 0;
    for (let i = 1; i < seq.length; i++) {
      if (seq[i] && seq[i - 1] && seq[i].id === seq[i - 1].id) n++;
    }
    return n;
  };

  // One randomized greedy pass. Returns the filled sequence, or null if
  // it got stuck (only the previous member left to place).
  const greedyAttempt = (allowAdjacent) => {
    const left = new Map(ids.map((id) => [id, counts.get(id).count]));
    const seq = [...result];
    for (let s = 0; s < slots.length; s++) {
      const i = slots[s];
      const prevId = i > 0 && seq[i - 1] ? seq[i - 1].id : null;
      const nextId = i + 1 < length && pinned.has(i + 1) ? pinned.get(i + 1).id : null;
      const remaining = slots.length - s;
      let candidates = ids.filter((id) => left.get(id) > 0 && id !== prevId && id !== nextId);
      if (!candidates.length) {
        if (!allowAdjacent) return null;
        candidates = ids.filter((id) => left.get(id) > 0);
        if (!candidates.length) return null;
      }
      // Urgency: a member holding more than half the remaining slots
      // must go now (when allowed) or adjacencies become unavoidable.
      const urgent = candidates.find((id) => left.get(id) * 2 > remaining);
      let pick;
      if (urgent) {
        pick = urgent;
      } else {
        // Weighted by remaining count so big holders spread out early.
        let totalWeight = 0;
        const weights = candidates.map((id) => {
          const w = left.get(id) * left.get(id) * (0.35 + Math.random());
          totalWeight += w;
          return w;
        });
        let r = Math.random() * totalWeight;
        pick = candidates[candidates.length - 1];
        for (let c = 0; c < candidates.length; c++) {
          r -= weights[c];
          if (r <= 0) { pick = candidates[c]; break; }
        }
      }
      seq[i] = counts.get(pick).member;
      left.set(pick, left.get(pick) - 1);
    }
    return seq;
  };

  for (let attempt = 0; attempt < 400; attempt++) {
    const seq = greedyAttempt(false);
    if (seq && adjacencyCount(seq) === adjacencyCount(result)) return seq;
  }

  // Backtracking search (candidate order: most remaining first, random
  // tie-break) with a node budget — finds a no-adjacent arrangement if
  // one exists in all realistic committee sizes.
  const left = new Map(ids.map((id) => [id, counts.get(id).count]));
  const seq = [...result];
  let nodes = 0;
  const dfs = (s) => {
    if (s >= slots.length) return true;
    if (++nodes > 200000) return false;
    const i = slots[s];
    const prevId = i > 0 && seq[i - 1] ? seq[i - 1].id : null;
    const nextId = i + 1 < length && pinned.has(i + 1) ? pinned.get(i + 1).id : null;
    const remaining = slots.length - s;
    const candidates = ids
      .filter((id) => left.get(id) > 0 && id !== prevId && id !== nextId)
      .sort((a, b) => (left.get(b) + Math.random() * 0.5)
        - (left.get(a) + Math.random() * 0.5));
    for (const id of candidates) {
      left.set(id, left.get(id) - 1);
      seq[i] = counts.get(id).member;
      // Prune: nobody may hold more than half (+1) of what is left.
      const maxLeft = Math.max(0, ...ids.map((x) => left.get(x)));
      if (maxLeft * 2 <= remaining && dfs(s + 1)) return true;
      left.set(id, left.get(id) + 1);
      seq[i] = null;
      if (nodes > 200000) return false;
    }
    return false;
  };
  if (dfs(0)) return seq;

  // No perfect arrangement (someone holds more than half the turns, or
  // pinned neighbours force it): keep the attempt with the fewest
  // consecutive turns for the same person.
  let best = null;
  let bestAdjacencies = Infinity;
  for (let attempt = 0; attempt < 600; attempt++) {
    const candidate = greedyAttempt(true);
    if (!candidate) continue;
    const adjacencies = adjacencyCount(candidate);
    if (adjacencies < bestAdjacencies) {
      best = candidate;
      bestAdjacencies = adjacencies;
      if (adjacencies === adjacencyCount(result)) break;
    }
  }
  return best || seq;
}

const turnCounts = (turns) => {
  const counts = new Map();
  for (const m of turns) {
    if (!counts.has(m.id)) counts.set(m.id, { member: m, count: 0 });
    counts.get(m.id).count++;
  }
  return counts;
};

function buildTurns(members, mode, ownerId = null) {
  let turns = [];
  for (const m of members) for (let i = 0; i < m.shares; i++) turns.push(m);
  if (mode === 'host_first') {
    const host = members.find((m) => m.user_id === ownerId || m.userId === ownerId);
    if (!host) throw err('Host-first turns need the host to also be a member.');
    const pinned = new Map(
      hostTurnPositions(host.shares, turns.length).map((pos) => [pos, host]));
    return arrangeTurns(turns.length,
      turnCounts(turns.filter((m) => m.id !== host.id)), pinned);
  }
  if (mode === 'draw' || mode === true) {
    return arrangeTurns(turns.length, turnCounts(turns));
  }
  return turns;
}
function turnModeOf(b, k = null) {
  const raw = String(b?.turnOrder ?? '').toLowerCase();
  if (raw === 'host_first' || raw === 'host-first' || b?.hostFirst === true) return 'host_first';
  if (['draw', 'shuffle', 'random'].includes(raw) || b?.shuffle) return 'draw';
  if (raw === 'listed' || raw === 'as_listed') return 'listed';
  if (k) return k.host_first ? 'host_first' : (k.turn_order || 'listed');
  return 'listed';
}
const wantsShuffle = (b) =>
  !!(b && (b.shuffle || ['draw', 'shuffle', 'random'].includes(String(b.turnOrder || '').toLowerCase())));

// Queries inserting cycles (from firstCycleNo, dates by 0-based index) for the
// given turn members, plus a payment row for every participating member.
function cycleInsertQueries(k, participating, turnMembers, firstCycleNo) {
  const q = sql();
  const queries = [];
  const cycles = turnMembers.map((turnMember, j) => {
    const cycleNo = firstCycleNo + j;
    const dates = cycleDates(k, cycleNo - 1);
    return { id: randomUUID(), cycleNo, ...dates, turnMemberId: turnMember.id };
  });
  for (const c of cycles) {
    queries.push(q`INSERT INTO kamyti_cycles
      (id, kamyti_id, cycle_no, due_date, payout_date, pay_qr_token, turn_member_id,
       start_date, end_date)
      VALUES (${c.id}, ${k.id}, ${c.cycleNo}, ${c.dueDate}, ${c.payoutDate}, ${newToken()},
        ${c.turnMemberId}, ${c.cycleStart}, ${c.cycleEnd})`);
  }
  for (const c of cycles) {
    const events = collectionEvents(k, c.cycleStart, c.cycleEnd);
    for (const m of participating) {
      for (const ev of events) {
        queries.push(q`INSERT INTO kamyti_payments
          (id, kamyti_id, cycle_id, member_id, due_amount, collection_date)
          VALUES (${randomUUID()}, ${k.id}, ${c.id}, ${m.id},
            ${money(ev.duePerShare * m.shares)}, ${ev.date})
          ON CONFLICT (cycle_id, member_id, collection_date) DO NOTHING`);
      }
    }
  }
  return queries;
}

async function participatingMembers(kamytiId) {
  return sql()`SELECT * FROM kamyti_members
    WHERE kamyti_id = ${kamytiId} AND status IN ('manual', 'joined')
    ORDER BY sort_order, created_at, name`;
}

// ---- Planned draw order (pre-start) ----
// Open committees store planned_turns: one member id per share-turn, in
// draw order, generated with the committee's turn rule (host-first
// positions, random with no consecutive draws, or as-listed). The host
// can reshuffle it before starting; once started the order is locked
// into cycles and reshuffle is refused.
function parsePlannedTurns(v) {
  let ids = v;
  if (typeof ids === 'string') {
    try { ids = JSON.parse(ids); } catch { return null; }
  }
  if (!Array.isArray(ids) || ids.some((id) => typeof id !== 'string')) return null;
  return ids;
}
// Valid only if the multiset matches current participating shares exactly
// (each member appears once per share, nobody else appears). Any member
// add/remove/join/approval or shares edit breaks this, which is how the
// planned order regenerates itself without touching every mutation site.
function plannedTurnsValid(ids, members) {
  if (!ids) return false;
  const counts = new Map();
  for (const id of ids) counts.set(id, (counts.get(id) || 0) + 1);
  if (counts.size !== members.length) return false;
  return members.every((m) => counts.get(m.id) === m.shares);
}
function generatePlannedTurnIds(k, members, mode = null) {
  const effectiveMode = mode || turnModeOf(null, k);
  // Host-first with the host member removed pre-start cannot pin host
  // positions; fall back to a random draw for the planned order so the
  // detail view still works (starting still reports the real problem
  // via buildTurns if the rule is left as host-first).
  const hostPresent = members.some((m) => m.user_id === k.owner_id);
  const genMode = effectiveMode === 'host_first' && !hostPresent ? 'draw' : effectiveMode;
  return buildTurns(members, genMode, k.owner_id).map((m) => m.id);
}
async function storePlannedTurns(k, ids) {
  await sql()`UPDATE kamytis SET planned_turns = ${JSON.stringify(ids)}::jsonb
    WHERE id = ${k.id}`;
  k.planned_turns = ids;
  return ids;
}
// Return the stored planned order, regenerating + storing it first if it
// no longer matches the participating members/shares. The store is
// guarded on the previous value so concurrent detail polls cannot flip
// the order back and forth; the loser re-reads the winner's order.
async function ensurePlannedTurns(k, members = null) {
  const participating = members || await participatingMembers(k.id);
  let stored = parsePlannedTurns(k.planned_turns);
  if (plannedTurnsValid(stored, participating)) return stored;
  for (let attempt = 0; attempt < 3; attempt++) {
    const ids = generatePlannedTurnIds(k, participating);
    const rows = await sql()`UPDATE kamytis
      SET planned_turns = ${JSON.stringify(ids)}::jsonb
      WHERE id = ${k.id}
        AND planned_turns IS NOT DISTINCT FROM
          ${stored === null && k.planned_turns == null
            ? null : JSON.stringify(k.planned_turns)}::jsonb
      RETURNING planned_turns`;
    if (rows.length) {
      k.planned_turns = ids;
      return ids;
    }
    const fresh = await sql()`SELECT planned_turns FROM kamytis WHERE id = ${k.id}`;
    if (!fresh.length) return ids;
    k.planned_turns = fresh[0].planned_turns;
    stored = parsePlannedTurns(k.planned_turns);
    if (plannedTurnsValid(stored, participating)) return stored;
  }
  return generatePlannedTurnIds(k, participating);
}
// Fresh planned order, retrying so a reshuffle visibly changes the order
// when a different valid arrangement exists.
async function regeneratePlannedTurns(k, members, avoidIds = null, mode = null) {
  let ids = generatePlannedTurnIds(k, members, mode);
  for (let retry = 0; retry < 12 && avoidIds && ids.length > 1
    && ids.every((id, i) => id === avoidIds[i]); retry++) {
    ids = generatePlannedTurnIds(k, members, mode);
  }
  return storePlannedTurns(k, ids);
}
const plannedTurnsOut = (ids, members) => {
  const byId = new Map(members.map((m) => [m.id, m]));
  return ids.map((memberId, i) => ({
    drawNo: i + 1, memberId, memberName: byId.get(memberId)?.name || '',
  }));
};

// Start an open committee: pending invites expire, cycles+payments generated.
// The planned (possibly reshuffled) order is locked in as the cycle order.
async function startKamyti(k, mode) {
  const q = sql();
  const members = await participatingMembers(k.id);
  const totalShares = members.reduce((s, m) => s + m.shares, 0);
  if (totalShares < 2) throw err('Add at least 2 shares of members before starting.');
  if (mode === 'host_first' && !members.some((m) => m.user_id === k.owner_id)) {
    throw err('Host-first turns need the host to also be a member.');
  }
  // A start-time mode override different from the stored rule regenerates
  // the order under the new rule; otherwise the planned order stands.
  const plannedIds = mode && mode !== turnModeOf(null, k)
    ? await regeneratePlannedTurns(k, members, null, mode)
    : await ensurePlannedTurns(k, members);
  const memberById = new Map(members.map((m) => [m.id, m]));
  const turns = plannedIds.map((id) => memberById.get(id));
  const queries = [
    q`UPDATE kamyti_members SET status = 'expired'
      WHERE kamyti_id = ${k.id} AND status = 'invited'`,
    ...cycleInsertQueries(k, members, turns, 1),
    q`UPDATE kamytis SET status = 'active', started_at = now() WHERE id = ${k.id}`,
    activityQuery(k.id, 'started',
      `${members.length} members, ${totalShares} shares, pot ${k.currency} ${money(Number(k.amount) * totalShares * collectionsPerCycle(k))}`),
  ];
  await q.transaction(queries);
}

// A member joining/being added after start: payment rows for every existing
// cycle (including past ones, so the host can collect past money), plus new
// cycles appended at the end for their shares with payments for everyone.
async function addMemberToStarted(k, member, action, detailOverride = null) {
  const q = sql();
  const cycles = await q`SELECT * FROM kamyti_cycles WHERE kamyti_id = ${k.id} ORDER BY cycle_no`;
  const participating = await participatingMembers(k.id);
  const queries = [];
  for (const c of cycles) {
    // Mirror the collection pattern already recorded for this cycle (daily
    // rows, or a legacy aggregated row) scaled to the new member's shares.
    const pattern = await q`
      SELECT p.collection_date, p.due_amount, m.shares AS pattern_shares
      FROM kamyti_payments p JOIN kamyti_members m ON m.id = p.member_id
      WHERE p.cycle_id = ${c.id} AND p.member_id <> ${member.id}
        AND p.member_id = (SELECT p2.member_id FROM kamyti_payments p2
          WHERE p2.cycle_id = ${c.id} AND p2.member_id <> ${member.id}
          ORDER BY p2.collection_date LIMIT 1)
      ORDER BY p.collection_date`;
    if (pattern.length) {
      for (const row of pattern) {
        const due = money(Number(row.due_amount) / (row.pattern_shares || 1) * member.shares);
        queries.push(q`INSERT INTO kamyti_payments
          (id, kamyti_id, cycle_id, member_id, due_amount, collection_date)
          VALUES (${randomUUID()}, ${k.id}, ${c.id}, ${member.id}, ${due},
            ${dateStr(row.collection_date)})
          ON CONFLICT (cycle_id, member_id, collection_date) DO NOTHING`);
      }
    } else {
      const { cycleStart, cycleEnd } = cycleDates(k, c.cycle_no - 1);
      for (const ev of collectionEvents(k, cycleStart, cycleEnd)) {
        queries.push(q`INSERT INTO kamyti_payments
          (id, kamyti_id, cycle_id, member_id, due_amount, collection_date)
          VALUES (${randomUUID()}, ${k.id}, ${c.id}, ${member.id},
            ${money(ev.duePerShare * member.shares)}, ${ev.date})
          ON CONFLICT (cycle_id, member_id, collection_date) DO NOTHING`);
      }
    }
  }
  const nextCycleNo = cycles.length ? cycles[cycles.length - 1].cycle_no + 1 : 1;
  // Append turn cycles only for shares not already covered by a future turn
  // (rejoining after removal gets fresh turns; a repeat call adds none).
  const existingTurns = cycles.filter((c) => c.turn_member_id === member.id
    && c.payout_status !== 'confirmed').length;
  const appendCount = Math.max(0, member.shares - existingTurns);
  // Appended turns are all this member, so they are consecutive with each
  // other by necessity. Draw order is locked once the committee starts
  // (reshuffle is pre-start only), so this is not rearranged.
  const turnMembers = Array.from({ length: appendCount }, () => member);
  if (appendCount) {
    queries.push(...cycleInsertQueries(k, participating, turnMembers, nextCycleNo));
  }
  queries.push(activityQuery(k.id, action,
    detailOverride
      || `${member.name} joined with ${member.shares} share${member.shares > 1 ? 's' : ''} after start`,
    member.id));
  await q.transaction(queries);
}

// Join (or accept a pending invite) as a joined member. Used by invite link,
// QR join and invitation accept.
async function joinAsMember(user, k, shares, action = 'member_joined', detailOverride = null) {
  assertJoinable(k);
  if (k.owner_id === user.id) throw err('You are the host of this committee.');
  const q = sql();
  const existing = await q`SELECT * FROM kamyti_members
    WHERE kamyti_id = ${k.id} AND user_id = ${user.id}
    ORDER BY created_at DESC`;
  let member = existing.find((m) => ['invited', 'joined', 'requested'].includes(m.status))
    || existing[0] || null;
  if (member && member.status === 'joined') return { member, alreadyMember: true };
  if (member) {
    const newShares = shares ? clampInt(shares, 1, 10, member.shares) : member.shares;
    await q`UPDATE kamyti_members SET status = 'joined', joined_at = now(), shares = ${newShares},
        removal_status = 'none', removal_settlement = NULL, removal_requested_at = NULL
      WHERE id = ${member.id}`;
    member = { ...member, status: 'joined', shares: newShares };
  } else {
    const maxRows = await q`SELECT COALESCE(MAX(sort_order), -1)::int AS m
      FROM kamyti_members WHERE kamyti_id = ${k.id}`;
    member = {
      id: randomUUID(), kamyti_id: k.id, user_id: user.id, name: user.name, phone: '',
      shares: clampInt(shares, 1, 10, 1), sort_order: maxRows[0].m + 1, status: 'joined',
    };
    await q`INSERT INTO kamyti_members
      (id, kamyti_id, user_id, name, phone, shares, sort_order, status, joined_at)
      VALUES (${member.id}, ${k.id}, ${user.id}, ${member.name}, '', ${member.shares},
        ${member.sort_order}, 'joined', now())`;
  }
  if (k.status === 'active') {
    await addMemberToStarted(k, member, action, detailOverride);
  } else {
    await logActivity(k.id, action,
      detailOverride || `${member.name} joined the committee`, member.id);
  }
  return { member, alreadyMember: false };
}

const memberOut = (m, {
  hidePhone = false, hideIdentity = false, drawNumbers = [],
  ownerId = null, myMemberId = null, includeRemoval = false, finance = null,
} = {}) => ({
  id: m.id, name: m.name, phone: hidePhone ? '' : (m.phone || ''),
  shares: m.shares, sortOrder: m.sort_order,
  status: m.status || 'manual',
  userId: hideIdentity ? null : (m.user_id || null),
  username: hideIdentity ? null : (m.username || null),
  // Profile photo of joined/invited account members; manual members and
  // the public share view (hideIdentity) get null.
  avatar: hideIdentity ? null : (m.avatar_data || null),
  joinedAt: m.joined_at || null,
  createdAt: m.created_at || null,
  drawNumbers,
  isHostMember: !!ownerId && m.user_id === ownerId && m.status === 'joined',
  isMe: !!myMemberId && m.id === myMemberId,
  ...(finance ? {
    financePaid: finance.paid, financeExpected: finance.expected,
    dueNow: finance.dueNow, advancePaid: finance.advancePaid,
    fullyPaid: finance.fullyPaid,
    lateFeeDue: finance.lateFeeDue || 0,
    lateFeeCount: finance.lateFeeCount || 0,
    totalToPay: money(finance.dueNow + (finance.lateFeeDue || 0)),
  } : {}),
  ...(includeRemoval ? {
    removalStatus: m.removal_status || 'none',
    removalSettlement: m.removal_settlement || null,
    removalRequestedAt: m.removal_requested_at || null,
  } : {}),
});
const pageParams = (params, pageKey = 'page', limitKey = 'limit', dfltLimit = 50, maxLimit = 500) => {
  const page = clampInt(params?.get?.(pageKey), 1, 100000, 1);
  const limit = clampInt(params?.get?.(limitKey), 1, maxLimit, dfltLimit);
  return { page, limit, offset: (page - 1) * limit };
};
const todayISO = () => new Date().toISOString().slice(0, 10);
const paymentStatus = (p) => (Number(p.paid_amount) >= Number(p.due_amount) && Number(p.due_amount) > 0
  ? 'paid' : (Number(p.paid_amount) > 0 ? 'partial' : 'pending'));
const paymentOut = (p) => {
  const collectionDate = p.collection_date ? dateStr(p.collection_date) : null;
  const status = paymentStatus(p);
  return {
    id: p.id, cycleId: p.cycle_id, memberId: p.member_id,
    dueAmount: Number(p.due_amount), paidAmount: Number(p.paid_amount),
    status, collectionDate,
    isMissing: status !== 'paid' && !!collectionDate && collectionDate < todayISO(),
    method: p.method, paidVia: p.paid_via || '', note: p.note, paidAt: p.paid_at,
  };
};

// Due/advance summary for a set of payment rows. dueNow only counts
// collections due up to today, minus EVERYTHING paid (including advance
// payments toward future collections), so paying in advance makes the
// amount due right now 0 — never negative. advancePaid is how much of
// the future collections is already covered.
function financeSummary(rows, today = todayISO()) {
  let paid = 0, expected = 0, dueToDate = 0;
  for (const p of rows) {
    paid += Number(p.paid_amount) || 0;
    expected += Number(p.due_amount) || 0;
    const d = p.collection_date ? dateStr(p.collection_date) : null;
    if (d && d <= today) dueToDate += Number(p.due_amount) || 0;
  }
  paid = money(paid); expected = money(expected); dueToDate = money(dueToDate);
  return {
    paid, expected, dueToDate,
    dueNow: money(Math.max(0, dueToDate - paid)),
    advancePaid: money(Math.min(
      Math.max(0, paid - dueToDate), Math.max(0, expected - dueToDate))),
    remaining: money(Math.max(0, expected - paid)),
    fullyPaid: expected > 0 && paid >= expected,
  };
}

// Late fee (v13): fixed amount once per late collection row (not per
// day). A row is late when it is unpaid/partial and today is past
// collection_date + grace days. Rows the host waived or collected are
// in kamyti_late_fee_waivers and never count again.
const lateFeeAmountOf = (k) => Math.max(0, Number(k?.late_fee_amount) || 0);
const lateFeeGraceOf = (k) => Math.max(0, parseInt(k?.late_fee_grace_days, 10) || 0);
function lateFeeRows(k, rows, resolvedIds, today = todayISO()) {
  const amount = lateFeeAmountOf(k);
  if (!amount) return [];
  const grace = lateFeeGraceOf(k);
  return rows.filter((pay) => {
    if (paymentStatus(pay) === 'paid') return false;
    if (resolvedIds && resolvedIds.has(pay.id)) return false;
    const d = pay.collection_date ? dateStr(pay.collection_date) : null;
    return !!d && addDays(d, grace) < today;
  });
}
function lateFeeSummary(k, rows, resolvedIds, today = todayISO()) {
  const late = lateFeeRows(k, rows, resolvedIds, today);
  return {
    lateFeeDue: money(lateFeeAmountOf(k) * late.length),
    lateFeeCount: late.length,
    latePaymentIds: late.map((pay) => pay.id),
  };
}
async function resolvedLateFeeIds(kamytiId) {
  const rows = await sql()`SELECT payment_id FROM kamyti_late_fee_waivers
    WHERE kamyti_id = ${kamytiId}`;
  return new Set(rows.map((r) => r.payment_id));
}

const turnSwapOut = (sw, k = null) => ({
  id: sw.id, kamytiId: sw.kamyti_id,
  kamytiName: sw.kamyti_name || k?.name || null,
  committeeCode: sw.committee_code || k?.committee_code || null,
  currency: sw.currency || k?.currency || null,
  fromMemberId: sw.from_member_id, toMemberId: sw.to_member_id,
  fromName: sw.from_name || null, toName: sw.to_name || null,
  fromUserId: sw.from_user_id || null, toUserId: sw.to_user_id || null,
  fromCycleId: sw.from_cycle_id || null, toCycleId: sw.to_cycle_id || null,
  fromTurn: sw.from_turn, toTurn: sw.to_turn,
  requestedByUserId: sw.requested_by_user_id || null,
  hostUserId: sw.owner_id || k?.owner_id || null,
  status: sw.status, targetStatus: sw.target_status,
  hostStatus: sw.host_status,
  createdAt: sw.created_at, updatedAt: sw.updated_at,
});

// role: 'host' (full), 'member' (own records only), 'share' (public read-only).
async function kamytiDetail(k, { role = 'host', myMember = null, params = null } = {}) {
  const q = sql();
  const payPage = pageParams(params, 'paymentsPage', 'paymentsLimit', 100, 500);
  const actPage = pageParams(params, 'activityPage', 'activityLimit', 50, 200);
  const activityWhere = role === 'member' && myMember;
  const [members, cycles, payments, activity, activityCount, waiverRows, swapRows] = await Promise.all([
    q`SELECT m.*, u.username, u.avatar_data FROM kamyti_members m
      LEFT JOIN kamyti_users u ON u.id = m.user_id
      WHERE m.kamyti_id = ${k.id} ORDER BY m.sort_order, m.created_at, m.name`,
    q`SELECT c.*, m.name AS turn_name FROM kamyti_cycles c
      JOIN kamyti_members m ON m.id = c.turn_member_id
      WHERE c.kamyti_id = ${k.id} ORDER BY c.cycle_no`,
    q`SELECT * FROM kamyti_payments WHERE kamyti_id = ${k.id} ORDER BY collection_date, cycle_id, member_id`,
    activityWhere
      ? q`SELECT * FROM kamyti_activity WHERE kamyti_id = ${k.id}
          AND (member_id = ${myMember.id} OR member_id IS NULL)
          ORDER BY created_at DESC LIMIT ${actPage.limit} OFFSET ${actPage.offset}`
      : q`SELECT * FROM kamyti_activity WHERE kamyti_id = ${k.id}
          ORDER BY created_at DESC LIMIT ${actPage.limit} OFFSET ${actPage.offset}`,
    activityWhere
      ? q`SELECT COUNT(*)::int AS n FROM kamyti_activity WHERE kamyti_id = ${k.id}
          AND (member_id = ${myMember.id} OR member_id IS NULL)`
      : q`SELECT COUNT(*)::int AS n FROM kamyti_activity WHERE kamyti_id = ${k.id}`,
    q`SELECT payment_id FROM kamyti_late_fee_waivers WHERE kamyti_id = ${k.id}`,
    q`SELECT s.*, fm.name AS from_name, tm.name AS to_name,
        fm.user_id AS from_user_id, tm.user_id AS to_user_id
      FROM kamyti_turn_swaps s
      JOIN kamyti_members fm ON fm.id = s.from_member_id
      JOIN kamyti_members tm ON tm.id = s.to_member_id
      WHERE s.kamyti_id = ${k.id} AND s.status = 'pending'
      ORDER BY s.created_at DESC`,
  ]);
  const resolvedLateIds = new Set(waiverRows.map((r) => r.payment_id));
  const participating = members.filter((m) => ['manual', 'joined'].includes(m.status || 'manual'));
  const totalShares = participating.reduce((s, m) => s + m.shares, 0);
  const amount = Number(k.amount);
  // Pot = sum due in a cycle (latest cycle once started; estimate before).
  let pot = money(amount * totalShares * collectionsPerCycle(k));
  if (cycles.length) {
    const lastCycleId = cycles[cycles.length - 1].id;
    pot = money(payments.filter((p) => p.cycle_id === lastCycleId)
      .reduce((s, p) => s + Number(p.due_amount), 0));
  }
  // Every member can see who is in the committee and their draw numbers;
  // only other members' finances (and phones) stay hidden.
  const visibleMembers = role === 'host' ? members : participating;
  // Before start there are no cycles yet: draw numbers come from the
  // planned order (regenerated here if members/shares changed since it
  // was stored), so everyone can see the draw order pre-start.
  const plannedIds = k.status === 'open'
    ? await ensurePlannedTurns(k, participating) : [];
  const drawNumbersByMember = new Map();
  for (const c of cycles) {
    const list = drawNumbersByMember.get(c.turn_member_id) || [];
    list.push(c.cycle_no);
    drawNumbersByMember.set(c.turn_member_id, list);
  }
  if (!cycles.length) {
    plannedIds.forEach((memberId, i) => {
      const list = drawNumbersByMember.get(memberId) || [];
      list.push(i + 1);
      drawNumbersByMember.set(memberId, list);
    });
  }
  const poolByCycle = new Map();
  for (const p of payments) {
    const agg = poolByCycle.get(p.cycle_id) || { expected: 0, collected: 0, complete: true };
    agg.expected += Number(p.due_amount);
    agg.collected += Number(p.paid_amount);
    if (Number(p.paid_amount) < Number(p.due_amount)) agg.complete = false;
    poolByCycle.set(p.cycle_id, agg);
  }
  const visiblePayments = role === 'member' && myMember
    ? payments.filter((p) => p.member_id === myMember.id) : payments;
  const today = todayISO();
  const financeByMember = new Map(visibleMembers.map((m) => {
    const rows = payments.filter((p) => p.member_id === m.id);
    return [m.id, {
      ...financeSummary(rows, today),
      ...lateFeeSummary(k, rows, resolvedLateIds, today),
    }];
  }));
  const visibleFinance = {
    ...financeSummary(visiblePayments, today),
    ...(role === 'share'
      ? { lateFeeDue: 0, lateFeeCount: 0 }
      : lateFeeSummary(k, visiblePayments, resolvedLateIds, today)),
  };
  const missing = visiblePayments.filter((p) => paymentStatus(p) !== 'paid'
    && p.collection_date && dateStr(p.collection_date) < today);
  const hostIsMember = members.some((m) => m.user_id === k.owner_id && m.status === 'joined');
  const pendingPayoutConfirmations = cycles.filter((c) => c.payout_status === 'given'
    && (role !== 'member' || (myMember && c.turn_member_id === myMember.id))).length;
  return {
    role,
    kamyti: {
      id: k.id, name: k.name, currency: k.currency, amount,
      totalShares, pot,
      startDate: dateStr(k.start_date), dueDay: k.due_day, note: k.note,
      status: k.status, role, isHost: role === 'host',
      collectionFreq: collectionFreqOf(k), collectionDay: collectionDayOf(k),
      collectionDay2: collectionDay2Of(k),
      drawPeriod: drawPeriodOf(k), drawDay: drawDayOf(k), drawDay2: drawDay2Of(k),
      startedAt: k.started_at || null, endedAt: k.ended_at || null,
      deleteAfter: k.delete_after || null,
      memberCount: participating.length,
      invitedCount: members.filter((m) => m.status === 'invited').length,
      requestedCount: members.filter((m) => m.status === 'requested').length,
      committeeCode: role === 'share' ? null : (k.committee_code || null),
      hostIsMember,
      hostFirst: !!k.host_first,
      turnOrder: k.host_first ? 'host_first' : (k.turn_order || 'listed'),
      myRemoval: role === 'member' && myMember && myMember.removal_status === 'awaiting_member'
        ? {
            status: 'awaiting_member',
            settlement: myMember.removal_settlement || null,
            requestedAt: myMember.removal_requested_at || null,
          }
        : null,
      collectedTotal: visibleFinance.paid,
      expectedTotal: visibleFinance.expected,
      // Host/share: whole committee. Member: own figures only, so an
      // advance payment shows dueNow 0 for that member.
      dueNow: visibleFinance.dueNow,
      lateFeeAmount: lateFeeAmountOf(k),
      lateFeeGraceDays: lateFeeGraceOf(k),
      lateFeeDue: visibleFinance.lateFeeDue || 0,
      lateFeeCount: visibleFinance.lateFeeCount || 0,
      totalToPay: money(visibleFinance.dueNow + (visibleFinance.lateFeeDue || 0)),
      advancePaid: visibleFinance.advancePaid,
      fullyPaid: visibleFinance.fullyPaid,
      fullyCollected: financeSummary(payments, today).fullyPaid,
      missingCount: missing.length,
      missingAmount: money(missing.reduce((sum, p) => sum + Number(p.due_amount) - Number(p.paid_amount), 0)),
      pendingPayoutConfirmations,
      shareToken: role === 'host' ? k.share_token : null,
      inviteToken: role === 'host' ? (k.invite_token || null) : null,
      joinQrToken: role === 'host' ? (k.join_qr_token || null) : null,
      createdAt: k.created_at,
    },
    plannedTurns: plannedTurnsOut(plannedIds, participating),
    members: visibleMembers.map((m) => memberOut(m, {
      // Host sees every member's finance; a member sees only their own.
      finance: role === 'host' || (myMember && m.id === myMember.id)
        ? financeByMember.get(m.id) : null,
      hidePhone: role !== 'host' && !(myMember && m.id === myMember.id),
      hideIdentity: role === 'share',
      drawNumbers: drawNumbersByMember.get(m.id) || [],
      ownerId: k.owner_id,
      myMemberId: myMember?.id || null,
      includeRemoval: role === 'host',
    })),
    cycles: cycles.map((c) => ({
      id: c.id, cycleNo: c.cycle_no, dueDate: dateStr(c.due_date),
      startDate: c.start_date ? dateStr(c.start_date) : dateStr(c.due_date),
      endDate: c.end_date ? dateStr(c.end_date) : dateStr(c.due_date),
      payoutDate: c.payout_date ? dateStr(c.payout_date) : dateStr(c.due_date),
      turnMemberId: c.turn_member_id, turnName: c.turn_name,
      isMyTurn: !!(myMember && c.turn_member_id === myMember.id),
      payoutPaid: c.payout_paid, payoutMethod: c.payout_method,
      payoutNote: c.payout_note, payoutAt: c.payout_at,
      payoutStatus: c.payout_status || (c.payout_paid ? 'confirmed' : 'pending'),
      payoutGivenAt: c.payout_given_at || null,
      payoutConfirmedAt: c.payout_confirmed_at || null,
      payQrToken: role === 'host' ? (c.pay_qr_token || null) : null,
      poolExpected: money(poolByCycle.get(c.id)?.expected || 0),
      poolCollected: money(poolByCycle.get(c.id)?.collected || 0),
      poolComplete: !!poolByCycle.get(c.id)?.complete
        && (poolByCycle.get(c.id)?.expected || 0) > 0,
    })),
    payments: visiblePayments
      .slice(payPage.offset, payPage.offset + payPage.limit).map(paymentOut),
    paymentsTotal: visiblePayments.length,
    paymentsPage: payPage.page,
    paymentsLimit: payPage.limit,
    paymentsHasMore: payPage.offset + payPage.limit < visiblePayments.length,
    turnSwaps: role === 'share' ? [] : swapRows.map((sw) => turnSwapOut(sw, k)),
    activity: activity.map((a) => ({
      id: a.id, action: a.action, detail: a.detail,
      memberId: a.member_id || null, createdAt: a.created_at,
    })),
    activityTotal: activityCount[0].n,
    activityPage: actPage.page,
    activityLimit: actPage.limit,
    activityHasMore: actPage.offset + actPage.limit < activityCount[0].n,
  };
}

function corsHeaders(req) {
  const origin = req.headers.get('origin') || '';
  return {
    'Access-Control-Allow-Origin': ALLOWED_ORIGINS.has(origin) ? origin : 'https://ahmiiraj123.github.io',
    'Access-Control-Allow-Methods': 'GET,POST,PATCH,DELETE,OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type,Authorization',
    'Access-Control-Max-Age': '86400',
    'Vary': 'Origin',
  };
}
const json = (req, data, status = 200) => new Response(JSON.stringify(data), {
  status, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...corsHeaders(req) },
});

async function readBody(req, maxChars = 65536) {
  const text = await req.text();
  if (text.length > maxChars) throw err('Request too large.', 413);
  if (!text) return {};
  try { return JSON.parse(text); } catch { throw err('Invalid request.'); }
}

const CURRENCIES = new Set(['GBP', 'PKR', 'USD', 'EUR', 'AED', 'SAR', 'CAD', 'AUD', 'INR', 'BDT']);

// Parse committee settings from a create/update payload, falling back to the
// existing row (or legacy dueDay) for anything not supplied.
function parseSettings(b, base = {}) {
  const freqRaw = String(b.collectionFreq ?? base.collection_freq ?? 'monthly').toLowerCase();
  const collectionFreq = freqRaw === 'daily' ? 'daily'
    : ['half', 'half-month', 'half_month', 'halfmonth', 'biweekly'].includes(freqRaw)
      ? 'half' : 'monthly';
  const drawRaw = String(b.drawPeriod ?? base.draw_period ?? 'monthly').toLowerCase();
  const drawPeriod = ['half', 'half-month', 'half_month', 'halfmonth', 'biweekly'].includes(drawRaw)
    ? 'half' : 'monthly';
  const dueDayBase = base.due_day || 1;
  const collectionDay = clampInt(
    b.collectionDay ?? b.dueDay ?? base.collection_day ?? dueDayBase, 1, 31, dueDayBase);
  const drawDay = clampInt(b.drawDay ?? base.draw_day ?? collectionDay, 1, 31, collectionDay);
  // Half-month schedules need two different dates. Missing second date
  // is derived (+15 days); an explicitly equal second date is an error.
  const secondDay = (raw, baseVal, first, label) => {
    if (raw !== undefined && raw !== null && raw !== '') {
      const v = clampInt(raw, 1, 31, 0);
      if (!v) throw err(`Choose ${label} date 2 (day 1-31).`);
      if (v === first) throw err(`${label} dates 1 and 2 must be different days.`);
      return v;
    }
    if (baseVal && baseVal !== first) return baseVal;
    return secondDayOf(first, null);
  };
  const collectionDay2 = collectionFreq === 'half'
    ? secondDay(b.collectionDay2, base.collection_day2, collectionDay, 'Collection')
    : null;
  const drawDay2 = drawPeriod === 'half'
    ? secondDay(b.drawDay2, base.draw_day2, drawDay, 'Draw')
    : null;
  const lateFeeRaw = money(b.lateFeeAmount ?? base.late_fee_amount ?? 0);
  const lateFeeAmount = Number.isFinite(lateFeeRaw)
    ? Math.min(100000, Math.max(0, lateFeeRaw)) : 0;
  const lateFeeGraceDays = clampInt(
    b.lateFeeGraceDays ?? base.late_fee_grace_days ?? 0, 0, 60, 0);
  return { collectionFreq, collectionDay, collectionDay2, drawPeriod, drawDay, drawDay2,
    lateFeeAmount, lateFeeGraceDays };
}

// QR payloads are plain token text (never URLs) so only the in-app scanner works.
function parseQrToken(v, prefix) {
  let token = str(v, 200);
  if (token.toUpperCase().startsWith(prefix)) token = token.slice(prefix.length).trim();
  return token;
}
// Which kind of Kamyti QR is this payload? Bare manual codes (no prefix)
// return null and are looked up as tokens; a KAMYTI- payload of the wrong
// kind is a WRONG_QR_TYPE, an unknown KAMYTI- payload is INVALID_QR.
function qrPayloadKind(raw) {
  const up = String(raw || '').trim().toUpperCase();
  if (up.startsWith('KAMYTI-JOIN:')) return 'join';
  if (up.startsWith('KAMYTI-PAYAMT:')) return 'payamt';
  if (up.startsWith('KAMYTI-PAY:')) return 'pay';
  return null;
}
const invalidQr = () => err(
  'This QR code is not valid. Please scan a Kamyti QR code.', 400, 'INVALID_QR');
const wrongQrType = (message) => err(message, 400, 'WRONG_QR_TYPE');
// Member's whole-committee finance from the DB (for QR fully-paid checks).
async function memberFinance(q, kamytiId, memberId) {
  const rows = await q`SELECT due_amount, paid_amount, collection_date
    FROM kamyti_payments WHERE kamyti_id = ${kamytiId} AND member_id = ${memberId}`;
  return financeSummary(rows);
}


// ---- Turn swap execution (v13) ----
// Swaps the two turn assignments: cycle turn_member_id when started,
// planned_turns positions before start. Re-validates that both turns
// still belong to the two members and neither payout has been given.
async function executeTurnSwap(sw, k) {
  const q = sql();
  if (k.status === 'open') {
    const members = await participatingMembers(k.id);
    const ids = await ensurePlannedTurns(k, members);
    if (ids[sw.from_turn - 1] !== sw.from_member_id
      || ids[sw.to_turn - 1] !== sw.to_member_id) {
      throw err('The draw order changed since this swap was requested. Please request again.');
    }
    const next = [...ids];
    next[sw.from_turn - 1] = sw.to_member_id;
    next[sw.to_turn - 1] = sw.from_member_id;
    await storePlannedTurns(k, next);
  } else {
    const cycles = await q`SELECT * FROM kamyti_cycles
      WHERE id IN (${sw.from_cycle_id}, ${sw.to_cycle_id})`;
    const fromCycle = cycles.find((c) => c.id === sw.from_cycle_id);
    const toCycle = cycles.find((c) => c.id === sw.to_cycle_id);
    if (!fromCycle || !toCycle
      || fromCycle.turn_member_id !== sw.from_member_id
      || toCycle.turn_member_id !== sw.to_member_id) {
      throw err('The turns changed since this swap was requested. Please request again.');
    }
    if (fromCycle.payout_status !== 'pending'
      || toCycle.payout_status !== 'pending') {
      throw err('A payout has already been given for one of these turns, so they cannot be swapped.');
    }
    await q.transaction([
      q`UPDATE kamyti_cycles SET turn_member_id = ${sw.to_member_id}
        WHERE id = ${fromCycle.id}`,
      q`UPDATE kamyti_cycles SET turn_member_id = ${sw.from_member_id}
        WHERE id = ${toCycle.id}`,
    ]);
  }
  await q`UPDATE kamyti_turn_swaps SET status = 'accepted',
      target_status = 'accepted', host_status = 'approved',
      updated_at = now() WHERE id = ${sw.id}`;
}
async function finishTurnSwapIfReady(sw, k) {
  const targetDone = ['accepted', 'na'].includes(sw.target_status);
  const hostDone = ['approved', 'na'].includes(sw.host_status);
  if (!targetDone || !hostDone) return false;
  await executeTurnSwap(sw, k);
  const names = await sql()`SELECT
      (SELECT name FROM kamyti_members WHERE id = ${sw.from_member_id}) AS from_name,
      (SELECT name FROM kamyti_members WHERE id = ${sw.to_member_id}) AS to_name,
      (SELECT user_id FROM kamyti_members WHERE id = ${sw.from_member_id}) AS from_user_id,
      (SELECT user_id FROM kamyti_members WHERE id = ${sw.to_member_id}) AS to_user_id`;
  const { from_name: fromName, to_name: toName,
    from_user_id: fromUserId, to_user_id: toUserId } = names[0];
  await logActivity(k.id, 'turn_swapped',
    `${fromName} (turn ${sw.from_turn}) swapped turns with ${toName} (turn ${sw.to_turn})`,
    sw.from_member_id);
  const body = `${fromName} now has turn ${sw.to_turn} and ${toName} now has turn ${sw.from_turn} in ${k.name}.`;
  for (const uid of new Set([fromUserId, toUserId, k.owner_id].filter(Boolean))) {
    await notify(uid, 'turn_swap_done', 'Turns swapped 🔁', body,
      kamytiUrl(k.id), k.id);
  }
  return true;
}

async function handle(req) {
  const url = new URL(req.url);
  const path = url.pathname.replace(/\/+$/, '') || '/';
  const method = req.method.toUpperCase();
  if (method === 'OPTIONS') return new Response(null, { status: 204, headers: corsHeaders(req) });
  if (path === '/' || path === '/health') {
    return json(req, { ok: true, service: 'kamyti-api', version: VERSION });
  }
  // Softqira is the sole credential authority. Never create or authenticate
  // a second local password; account rows are linked to central subjects.
  if(method==='POST'&&['/auth/signup','/auth/login','/auth/softqira/link','/me/change-password'].includes(path))throw err('Use your central Softqira account to sign in or manage your password.',410,'CENTRAL_ACCOUNT_REQUIRED');
  await ensureSchema();
  await purgeExpired();
  const q = sql();

  // ---- Softqira SSO (central credential authority) ----
  if (path.startsWith('/auth/softqira/')) {
    const cfg={issuer:process.env.SSO_ISSUER,clientId:process.env.SSO_CLIENT_ID,resource:process.env.SSO_RESOURCE,redirectUri:process.env.SSO_REDIRECT_URI,jwksUrl:process.env.SSO_ISSUER+'/.well-known/jwks.json'};
    if(process.env.SSO_ENABLED!=='true'||!cfg.issuer||!cfg.clientId||!cfg.resource||!cfg.redirectUri)throw err('Softqira sign-in is not available.',503);
    if(req.headers.get('origin')!==process.env.SSO_ORIGIN||method!=='POST')throw err('Origin not allowed.',403);
    const b=await readBody(req,16000);
    const db={query:async(text,args=[])=>({rows:await q.query(text,args)})};
    rateLimit('sso:'+String(req.headers.get('x-forwarded-for')||'public').slice(0,100));
    try{
      if(path==='/auth/softqira/start')return json(req,await startAuthorization(db,cfg,b.binding));
      if(path==='/auth/softqira/finish'){
        const identity=await finishAuthorization(db,cfg,{code:b.code,state:b.state,binding:b.binding});
        const local=await findLink(db,identity);
        if(!local)return json(req,{linkRequired:true,grant:await issueLinkGrant(db,identity,b.binding)});
        const users=await q`SELECT * FROM kamyti_users WHERE id=${local} AND NOT blocked`;
        if(users.length!==1)throw err('Account unavailable.',403);
        return json(req,await ssoSession(users[0]));
      }
      if(path==='/auth/softqira/link'){
        const identifier=str(b.email??b.username,160).toLowerCase(),password=String(b.password||'');
        if(!identifier||password.length>128||!password)throw err('Enter your existing account password.',400);
        rateLimit('sso-link:'+identifier);
        const rows=identifier.includes('@')?await q`SELECT * FROM kamyti_users WHERE email=${identifier}`:await q`SELECT * FROM kamyti_users WHERE username=${identifier.replace(/^@/,'')}`;
        if(rows.length!==1||rows[0].blocked||!(await verifyPassword(password,rows[0].password_hash)))throw err('Invalid existing Kamyti account.',401);
        const identity=await consumeLinkGrant(db,b.grant,b.binding);
        await linkVerified(db,identity,{localId:rows[0].id,freshPasswordProof:true});
        return json(req,await ssoSession(rows[0]));
      }
      if(path==='/auth/softqira/create'){
        const name=str(b.name,80),username=parseUsername(b.username);
        if(!name||!username)throw err('Enter your name and username.');
        await assertUsernameFree(username);
        const identity=await consumeLinkGrant(db,b.grant,b.binding);
        if(identity.email.length>160)throw err('Email too long.');
        const id=randomUUID(),ph=await hashPassword(randomBytes(48).toString('base64url'));
        const rows=await q.query(`WITH created AS (INSERT INTO kamyti_users(id,name,email,password_hash,username,is_admin) VALUES($1,$2,$3,$4,$5,false) RETURNING *) , linked AS (INSERT INTO softqira_sso.identity_links(issuer,subject,local_id) SELECT $6,$7,id FROM created RETURNING local_id) SELECT created.* FROM created JOIN linked ON linked.local_id=created.id`,[id,name,identity.email,ph,username,identity.issuer,identity.subject]);
        if(rows.length!==1)throw err('Account could not be created.',409);
        return json(req,await ssoSession(rows[0]),201);
      }
      throw err('Not found.',404);
    }catch(e){
      if(e.status)throw e;
      if(e.code==='23505'||/already linked|unique|duplicate/i.test(e.message||''))throw err('This identity or local account is already linked. Sign in with your existing account.',409);
      console.error('SSO request rejected',e.code||e.name);
      throw err('Softqira sign-in failed or expired. Please start again.',400);
    }
  }
  async function ssoSession(u){
    const raw=randomBytes(32).toString('hex'),expires=new Date(Date.now()+60*60*1000).toISOString();
    await q`INSERT INTO kamyti_sessions(token_hash,user_id,expires_at) VALUES(${sha(raw)},${u.id},${expires})`;
    return {token:raw,user:publicUser(u),expiresAt:expires};
  }
  // ---- Auth ----
  if (path === '/auth/signup' && method === 'POST') {
    const b = await readBody(req);
    const name = str(b.name, 80), email = str(b.email, 160).toLowerCase(), password = String(b.password || '');
    if (!name) throw err('Enter your name.');
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw err('Enter a valid email.');
    if (password.length < 6) throw err('Password must be at least 6 characters.');
    const username = b.username !== undefined && str(b.username, 30) !== ''
      ? parseUsername(b.username) : null;
    rateLimit(`signup:${email}`);
    const existing = await q`SELECT id FROM kamyti_users WHERE email = ${email}`;
    if (existing.length) throw err('An account with this email already exists. Sign in instead.', 409);
    if (username) await assertUsernameFree(username);
    const id = randomUUID();
    const isAdmin = await isAdminUsername(username);
    try {
      await q`INSERT INTO kamyti_users (id, name, email, password_hash, username, is_admin)
        VALUES (${id}, ${name}, ${email}, ${await hashPassword(password)}, ${username}, ${isAdmin})`;
    } catch (e) {
      if (/duplicate|unique/i.test(e.message || '')) throw err('Email or username already in use.', 409);
      throw e;
    }
    const token = await createSession(id);
    return json(req, { token, user: { id, name, email, username, phone: '', avatar: null, isAdmin, is_admin: isAdmin, blocked: false } }, 201);
  }
  if (path === '/auth/login' && method === 'POST') {
    const b = await readBody(req);
    const identifier = str(b.email ?? b.username, 160).toLowerCase(), password = String(b.password || '');
    rateLimit(`login:${identifier}`);
    const rows = identifier.includes('@')
      ? await q`SELECT * FROM kamyti_users WHERE email = ${identifier}`
      : await q`SELECT * FROM kamyti_users WHERE username = ${identifier.replace(/^@/, '')}`;
    if (!rows.length || !(await verifyPassword(password, rows[0].password_hash))) {
      throw err('Wrong email or password.', 401);
    }
    const u = rows[0];
    if (u.blocked) {
      throw err('Your account has been blocked. Please contact the admin.', 403, 'ACCOUNT_BLOCKED');
    }
    const token = await createSession(u.id);
    return json(req, { token, user: publicUser(u) });
  }
  if (path === '/auth/logout' && method === 'POST') {
    const auth = req.headers.get('authorization') || '';
    const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
    if (token) await q`DELETE FROM kamyti_sessions WHERE token_hash = ${sha(token)}`;
    return json(req, { ok: true });
  }
  if (path === '/me' && method === 'GET') {
    const user = await requireUser(req);
    return json(req, { user: publicUser(user) });
  }
  if (path === '/me' && method === 'PATCH') {
    const user = await requireUser(req);
    // Larger body allowance for the base64 profile photo (capped in
    // parseAvatar); everything else keeps the small default limit.
    const b = await readBody(req, AVATAR_MAX_CHARS + 65536);
    const name = b.name !== undefined ? str(b.name, 80) : user.name;
    if (!name) throw err('Name cannot be empty.');
    let username = user.username || null;
    if (b.username !== undefined) {
      username = parseUsername(b.username);
      await assertUsernameFree(username, user.id);
    }
    const phone = b.phone !== undefined ? parsePhone(b.phone) : (user.phone || '');
    const avatar = b.avatar !== undefined ? parseAvatar(b.avatar) : (user.avatar_data || null);
    const central=(await q`SELECT 1 FROM softqira_sso.identity_links WHERE local_id=${user.id}`).length>0;
    if(central&&(name!==user.name||username!==user.username||phone!==(user.phone||'')))throw err('Manage your shared profile in Softqira Account.',409,'CENTRAL_PROFILE_REQUIRED');
    const promoteAdmin = false;
    try {
      await q`UPDATE kamyti_users SET name = ${name}, username = ${username},
        phone = ${phone}, avatar_data = ${avatar},
        is_admin = ${!!user.is_admin || promoteAdmin} WHERE id = ${user.id}`;
    } catch (e) {
      if (/duplicate|unique/i.test(e.message || '')) throw err('That username is taken.', 409);
      throw e;
    }
    return json(req, {
      user: publicUser({ ...user, name, username, phone, avatar_data: avatar,
        is_admin: !!user.is_admin || promoteAdmin }),
    });
  }

  // ---- Public share view ----
  const shareMatch = path.match(/^\/share\/([A-Za-z0-9_-]{16,64})$/);
  if (shareMatch && method === 'GET') {
    const rows = await q`SELECT * FROM kamytis WHERE share_token = ${shareMatch[1]}`;
    if (!rows.length) throw err('This share link is not active.', 404);
    return json(req, await kamytiDetail(rows[0], { role: 'share' }));
  }

  // Everything below needs auth.
  const user = await requireUser(req);


  // ---- Push subscriptions + in-app notifications (v12) ----
  if (path === '/push/key' && method === 'GET') {
    const keys = await getVapidKeys();
    return json(req, { publicKey: keys.publicKey });
  }
  if (path === '/push/subscribe' && method === 'POST') {
    const b = await readBody(req);
    const sub = b.subscription && typeof b.subscription === 'object' ? b.subscription : b;
    const endpoint = str(sub.endpoint, 1000);
    const p256dh = str(sub.keys?.p256dh, 500);
    const auth = str(sub.keys?.auth, 500);
    if (!/^https:\/\//.test(endpoint) || !p256dh || !auth) {
      throw err('Invalid push subscription.');
    }
    await q`INSERT INTO kamyti_push_subscriptions
        (id, user_id, endpoint, p256dh, auth)
      VALUES (${randomUUID()}, ${user.id}, ${endpoint}, ${p256dh}, ${auth})
      ON CONFLICT (endpoint) DO UPDATE
        SET user_id = EXCLUDED.user_id, p256dh = EXCLUDED.p256dh,
          auth = EXCLUDED.auth`;
    return json(req, { ok: true, subscribed: true });
  }
  if (path === '/push/unsubscribe' && method === 'POST') {
    const b = await readBody(req);
    const endpoint = str(b.endpoint, 1000);
    if (!endpoint) throw err('Missing subscription endpoint.');
    const removed = await q`DELETE FROM kamyti_push_subscriptions
      WHERE endpoint = ${endpoint} AND user_id = ${user.id}
      RETURNING id`;
    return json(req, { ok: true, removed: removed.length > 0 });
  }
  if (path === '/push/test' && method === 'POST') {
    const counts = await q`SELECT COUNT(*)::int AS total
      FROM kamyti_push_subscriptions WHERE user_id = ${user.id}`;
    await notify(user.id, 'test', 'Kamyti test notification',
      'Push notifications are working 🎉', 'index.html');
    return json(req, { ok: true, subscriptions: counts[0].total });
  }
  if (path === '/notifications' && method === 'GET') {
    // Opportunistic automatic reminders (throttled hourly, deduped).
    await runReminders();
    const np = pageParams(url.searchParams, 'page', 'limit', 30, 100);
    const [rows, counts] = await Promise.all([
      q`SELECT * FROM kamyti_notifications WHERE user_id = ${user.id}
        ORDER BY created_at DESC LIMIT ${np.limit} OFFSET ${np.offset}`,
      q`SELECT COUNT(*)::int AS total,
          COUNT(*) FILTER (WHERE read_at IS NULL)::int AS unread
        FROM kamyti_notifications WHERE user_id = ${user.id}`,
    ]);
    return json(req, {
      notifications: rows.map((n) => ({
        id: n.id, type: n.type, title: n.title, body: n.body,
        url: n.url || null, kamytiId: n.kamyti_id || null,
        read: !!n.read_at, readAt: n.read_at || null,
        createdAt: n.created_at,
      })),
      unread: counts[0].unread, total: counts[0].total,
      page: np.page, limit: np.limit,
      hasMore: np.offset + np.limit < counts[0].total,
    });
  }
  if (path === '/notifications/unread-count' && method === 'GET') {
    await runReminders();
    const rows = await q`SELECT COUNT(*)::int AS unread
      FROM kamyti_notifications WHERE user_id = ${user.id} AND read_at IS NULL`;
    return json(req, { unread: rows[0].unread });
  }
  if (path === '/notifications/read' && method === 'POST') {
    const b = await readBody(req);
    let updated;
    if (b.all === true) {
      updated = await q`UPDATE kamyti_notifications SET read_at = now()
        WHERE user_id = ${user.id} AND read_at IS NULL RETURNING id`;
    } else {
      const ids = (Array.isArray(b.ids) ? b.ids : [])
        .filter((id) => /^[0-9a-f-]{36}$/i.test(String(id))).slice(0, 200);
      if (!ids.length) throw err('Pass ids to mark read, or all: true.');
      updated = await q`UPDATE kamyti_notifications SET read_at = now()
        WHERE user_id = ${user.id} AND read_at IS NULL
          AND id = ANY(${ids}::uuid[]) RETURNING id`;
    }
    const rows = await q`SELECT COUNT(*)::int AS unread
      FROM kamyti_notifications WHERE user_id = ${user.id} AND read_at IS NULL`;
    return json(req, { ok: true, markedRead: updated.length, unread: rows[0].unread });
  }

  // ---- Profile + security panel (Profile.html) ----
  if (path === '/me/profile' && method === 'GET') {
    const counts = await profileCounts(user.id);
    return json(req, {
      profile: {
        id: user.id, name: user.name, username: user.username || null,
        email: user.email, phone: user.phone || '',
        avatar: user.avatar_data || null, createdAt: user.created_at || null,
        isAdmin: !!user.is_admin, is_admin: !!user.is_admin,
        ...counts,
      },
    });
  }
  if (path === '/me/change-password' && method === 'POST') {
    const b = await readBody(req);
    const currentPassword = String(b.currentPassword || '');
    const newPassword = String(b.newPassword || '');
    if (newPassword.length < 8) {
      throw err('New password must be at least 8 characters.');
    }
    rateLimit(`change-password:${user.id}`);
    const rows = await q`SELECT password_hash FROM kamyti_users WHERE id = ${user.id}`;
    if (!rows.length || !(await verifyPassword(currentPassword, rows[0].password_hash))) {
      throw err('Current password is wrong.', 401);
    }
    await q`UPDATE kamyti_users SET password_hash = ${await hashPassword(newPassword)}
      WHERE id = ${user.id}`;
    // Sign out every other session; the current one stays signed in.
    const auth = req.headers.get('authorization') || '';
    const currentToken = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
    await q`DELETE FROM kamyti_sessions
      WHERE user_id = ${user.id} AND token_hash <> ${sha(currentToken)}`;
    await notify(user.id, 'password_changed', 'Password changed',
      'Your Kamyti password was changed and other sessions were signed out.',
      'profile.html');
    return json(req, { ok: true });
  }
  // Trusted users I auto-accept kamyti invites/requests from.
  if (path === '/me/auto-accept' && method === 'GET') {
    const rows = await q`SELECT u.id, u.name, u.username, u.avatar_data,
        aa.created_at AS added_at
      FROM kamyti_auto_accept aa
      JOIN kamyti_users u ON u.id = aa.trusted_user_id
      WHERE aa.user_id = ${user.id} ORDER BY u.name`;
    return json(req, {
      autoAccept: rows.map((r) => ({
        userId: r.id, name: r.name, username: r.username || null,
        avatar: r.avatar_data || null, addedAt: r.added_at,
      })),
    });
  }

  // ---- Public user profile (no email/phone) ----
  const userProfileMatch = path.match(/^\/users\/([a-z0-9_.]{3,20})\/profile$/i);
  if (userProfileMatch && method === 'GET') {
    const target = await userByUsername(parseUsername(userProfileMatch[1]));
    const [counts, friendStatus, autoAccept, autoAcceptsMe] = await Promise.all([
      profileCounts(target.id),
      friendStatusBetween(user.id, target.id),
      hasAutoAccept(user.id, target.id),
      hasAutoAccept(target.id, user.id),
    ]);
    return json(req, {
      profile: {
        userId: target.id, name: target.name, username: target.username || null,
        avatar: target.avatar_data || null, createdAt: target.created_at || null,
        hostedCount: counts.hostedCount, joinedCount: counts.joinedCount,
        isMe: target.id === user.id,
        friendStatus,
        isFriend: friendStatus === 'friends',
        // autoAccept: I auto-accept this user's kamyti invites.
        // autoAcceptsMe: this user auto-accepts mine.
        autoAccept, autoAcceptsMe,
      },
    });
  }
  // Toggle auto-accept trust for another user (set from their profile):
  // if THAT user invites ME to a kamyti by username, I join automatically
  // instead of the invite waiting in my panel. (The reverse direction —
  // my committee-ID request to their committee auto-approved — is
  // governed by their trust in me, which they set on my profile.)
  const autoAcceptMatch = path.match(/^\/users\/([a-z0-9_.]{3,20})\/auto-accept$/i);
  if (autoAcceptMatch && method === 'POST') {
    const target = await userByUsername(parseUsername(autoAcceptMatch[1]));
    if (target.id === user.id) throw err('You cannot set auto-accept for yourself.');
    const b = await readBody(req);
    const enabled = b.enabled === true;
    if (enabled) {
      await q`INSERT INTO kamyti_auto_accept (user_id, trusted_user_id)
        VALUES (${user.id}, ${target.id}) ON CONFLICT DO NOTHING`;
    } else {
      await q`DELETE FROM kamyti_auto_accept
        WHERE user_id = ${user.id} AND trusted_user_id = ${target.id}`;
    }
    return json(req, { ok: true, username: target.username, autoAccept: enabled });
  }

  // ---- Friends: mutual request/accept (for easy future invites) ----
  // Adding someone sends a request; both become friends only when the
  // other user accepts. GET /friends lists accepted friends only.
  if (path === '/friends' && method === 'GET') {
    const rows = await q`SELECT u.id, u.name, u.username, u.avatar_data,
        f.created_at AS added_at,
        EXISTS (SELECT 1 FROM kamyti_auto_accept aa
          WHERE aa.user_id = ${user.id} AND aa.trusted_user_id = u.id)
          AS auto_accept
      FROM kamyti_friends f
      JOIN kamyti_users u
        ON u.id = CASE WHEN f.user_id = ${user.id}
          THEN f.friend_user_id ELSE f.user_id END
      WHERE f.status = 'accepted'
        AND (f.user_id = ${user.id} OR f.friend_user_id = ${user.id})
      ORDER BY u.name`;
    return json(req, {
      friends: rows.map((r) => ({
        userId: r.id, name: r.name, username: r.username || null,
        avatar: r.avatar_data || null, autoAccept: !!r.auto_accept,
        addedAt: r.added_at,
      })),
    });
  }
  if (path === '/friends' && method === 'POST') {
    const b = await readBody(req);
    const target = b.userId && /^[0-9a-f-]{36}$/i.test(String(b.userId))
      ? (await q`SELECT id, name, username, avatar_data FROM kamyti_users
          WHERE id = ${String(b.userId)}`)[0]
      : await userByUsername(parseUsername(b.username));
    if (!target) throw err('No user with that username.', 404);
    if (target.id === user.id) throw err('You cannot add yourself as a friend.');
    const friend = {
      userId: target.id, name: target.name, username: target.username || null,
      avatar: target.avatar_data || null,
      autoAccept: await hasAutoAccept(user.id, target.id),
    };
    const status = await friendStatusBetween(user.id, target.id);
    if (status === 'friends') {
      return json(req, { ok: true, friendStatus: 'friends', friend });
    }
    if (status === 'pending_incoming') {
      // They already sent me a request — adding them back accepts it.
      await q`UPDATE kamyti_friends SET status = 'accepted'
        WHERE user_id = ${target.id} AND friend_user_id = ${user.id}
          AND status = 'pending'`;
      await q`DELETE FROM kamyti_friends
        WHERE user_id = ${user.id} AND friend_user_id = ${target.id}
          AND status = 'pending'`;
      await notify(target.id, 'friend_accepted', 'Friend request accepted',
        `${user.name} accepted your friend request.`,
        user.username ? `profile.html?user=${user.username}` : 'profile.html');
      return json(req, { ok: true, friendStatus: 'friends', friend });
    }
    if (status === 'pending_outgoing') {
      return json(req, { ok: true, friendStatus: 'pending_outgoing', friend });
    }
    const inserted = await q`INSERT INTO kamyti_friends (user_id, friend_user_id, status)
      VALUES (${user.id}, ${target.id}, 'pending')
      ON CONFLICT (user_id, friend_user_id) DO NOTHING
      RETURNING user_id`;
    if (inserted.length) {
      await notify(target.id, 'friend_request', 'New friend request',
        `${user.name} sent you a friend request.`,
        user.username ? `profile.html?user=${user.username}` : 'profile.html');
    }
    return json(req, {
      ok: true, friendStatus: 'pending_outgoing', requestSent: true, friend,
    }, 201);
  }
  if (path === '/friend-requests' && method === 'GET') {
    const [incoming, outgoing] = await Promise.all([
      q`SELECT u.id, u.name, u.username, u.avatar_data,
          f.created_at AS requested_at
        FROM kamyti_friends f
        JOIN kamyti_users u ON u.id = f.user_id
        WHERE f.friend_user_id = ${user.id} AND f.status = 'pending'
        ORDER BY f.created_at DESC`,
      q`SELECT u.id, u.name, u.username, u.avatar_data,
          f.created_at AS requested_at
        FROM kamyti_friends f
        JOIN kamyti_users u ON u.id = f.friend_user_id
        WHERE f.user_id = ${user.id} AND f.status = 'pending'
        ORDER BY f.created_at DESC`,
    ]);
    const mapReq = (r) => ({
      userId: r.id, name: r.name, username: r.username || null,
      avatar: r.avatar_data || null, requestedAt: r.requested_at,
    });
    return json(req, {
      incoming: incoming.map(mapReq), outgoing: outgoing.map(mapReq),
    });
  }
  const friendRequestMatch =
    path.match(/^\/friend-requests\/([0-9a-f-]{36})\/(accept|reject)$/i);
  if (friendRequestMatch && method === 'POST') {
    const requesterId = friendRequestMatch[1];
    if (friendRequestMatch[2] === 'accept') {
      const updated = await q`UPDATE kamyti_friends SET status = 'accepted'
        WHERE user_id = ${requesterId} AND friend_user_id = ${user.id}
          AND status = 'pending'
        RETURNING user_id`;
      if (!updated.length) throw err('Friend request not found.', 404);
      await q`DELETE FROM kamyti_friends
        WHERE user_id = ${user.id} AND friend_user_id = ${requesterId}
          AND status = 'pending'`;
      await notify(requesterId, 'friend_accepted', 'Friend request accepted',
        `${user.name} accepted your friend request.`,
        user.username ? `profile.html?user=${user.username}` : 'profile.html');
      return json(req, { ok: true, friendStatus: 'friends' });
    }
    const removed = await q`DELETE FROM kamyti_friends
      WHERE user_id = ${requesterId} AND friend_user_id = ${user.id}
        AND status = 'pending'
      RETURNING user_id`;
    if (!removed.length) throw err('Friend request not found.', 404);
    return json(req, { ok: true, friendStatus: 'none' });
  }
  const friendMatch = path.match(/^\/friends\/([0-9a-f-]{36})$/i);
  if (friendMatch && method === 'DELETE') {
    // Remove an accepted friendship (either direction) or cancel my
    // outgoing pending request. Incoming pending is rejected via
    // POST /friend-requests/:userId/reject instead.
    const removed = await q`DELETE FROM kamyti_friends
      WHERE (status = 'accepted'
          AND ((user_id = ${user.id} AND friend_user_id = ${friendMatch[1]})
            OR (user_id = ${friendMatch[1]} AND friend_user_id = ${user.id})))
        OR (status = 'pending'
          AND user_id = ${user.id} AND friend_user_id = ${friendMatch[1]})
      RETURNING friend_user_id`;
    return json(req, { ok: true, removed: removed.length > 0 });
  }

  // ---- Username search (invite autocomplete) ----
  if (path === '/users/search' && method === 'GET') {
    const raw = str(url.searchParams.get('q') || '', 30).toLowerCase().replace(/^@/, '');
    if (!raw) return json(req, { users: [] });
    const prefix = raw.replace(/\\/g, '\\\\').replace(/%/g, '\\%').replace(/_/g, '\\_');
    const rows = await q`SELECT id, username, name, avatar_data FROM kamyti_users
      WHERE username LIKE ${`${prefix}%`} ESCAPE '\\' AND id <> ${user.id}
      ORDER BY username LIMIT 10`;
    const users = await Promise.all(rows.map(async (r) => {
      const friendStatus = await friendStatusBetween(user.id, r.id);
      return {
        userId: r.id, username: r.username, name: r.name,
        avatar: r.avatar_data || null,
        friendStatus, isFriend: friendStatus === 'friends',
      };
    }));
    return json(req, { users });
  }

  // ---- Invitations panel ----
  if (path === '/invitations' && method === 'GET') {
    const rows = await q`
      SELECT m.id AS member_id, m.shares, m.created_at AS invited_at,
        k.id AS kamyti_id, k.name AS kamyti_name, k.amount, k.currency, k.status,
        k.collection_freq, k.collection_day, k.collection_day2, k.draw_period,
        k.draw_day, k.draw_day2, host.name AS host_name,
        host.username AS host_username, host.avatar_data AS host_avatar
      FROM kamyti_members m
      JOIN kamytis k ON k.id = m.kamyti_id
      JOIN kamyti_users host ON host.id = k.owner_id
      WHERE m.user_id = ${user.id} AND m.status = 'invited'
      ORDER BY m.created_at DESC`;
    return json(req, {
      invitations: rows.map((r) => ({
        memberId: r.member_id, kamytiId: r.kamyti_id, kamytiName: r.kamyti_name,
        hostName: r.host_name, hostUsername: r.host_username || null,
        hostAvatar: r.host_avatar || null,
        amount: Number(r.amount), currency: r.currency,
        shares: r.shares, status: r.status,
        collectionFreq: r.collection_freq, collectionDay: r.collection_day,
        collectionDay2: r.collection_day2, drawPeriod: r.draw_period,
        drawDay: r.draw_day, drawDay2: r.draw_day2,
        createdAt: r.invited_at,
      })),
    });
  }
  const invitationMatch = path.match(/^\/invitations\/([0-9a-f-]{36})\/(accept|reject)$/i);
  if (invitationMatch && method === 'POST') {
    const rows = await q`SELECT m.* FROM kamyti_members m
      WHERE m.id = ${invitationMatch[1]} AND m.user_id = ${user.id} AND m.status = 'invited'`;
    if (!rows.length) throw err('Invitation not found.', 404);
    const k = await kamytiById(rows[0].kamyti_id);
    if (invitationMatch[2] === 'reject') {
      await q`UPDATE kamyti_members SET status = 'rejected' WHERE id = ${rows[0].id}`;
      await logActivity(k.id, 'member_rejected', `${user.name} declined the invitation`, rows[0].id);
      await notify(k.owner_id, 'invite_declined', 'Invitation declined',
        `${user.name} declined the invitation to ${k.name}.`,
        kamytiUrl(k.id), k.id);
      return json(req, { ok: true, kamytiId: k.id, name: k.name, status: k.status });
    }
    const { member } = await joinAsMember(user, k, null);
    await notify(k.owner_id, 'invite_accepted', 'Invitation accepted',
      `${user.name} accepted your invitation and joined ${k.name}.`,
      kamytiUrl(k.id), k.id);
    return json(req, {
      ok: true, kamytiId: k.id, name: k.name, status: k.status, memberId: member.id,
    });
  }

  // ---- Invite link ----
  const inviteMatch = path.match(/^\/invite\/([A-Za-z0-9_-]{16,64})$/);
  if (inviteMatch && method === 'GET') {
    const rows = await q`SELECT k.*, host.name AS host_name, host.username AS host_username, host.avatar_data AS host_avatar FROM kamytis k
      JOIN kamyti_users host ON host.id = k.owner_id WHERE k.invite_token = ${inviteMatch[1]}`;
    if (!rows.length) throw err('This invite link is not valid.', 404);
    const k = rows[0];
    const mine = await q`SELECT status FROM kamyti_members
      WHERE kamyti_id = ${k.id} AND user_id = ${user.id} AND status IN ('invited', 'joined', 'requested')`;
    const countRows = await q`SELECT COUNT(*)::int AS n FROM kamyti_members
      WHERE kamyti_id = ${k.id} AND status IN ('manual', 'joined')`;
    return json(req, {
      kamyti: {
        id: k.id, name: k.name, hostName: k.host_name,
        hostUsername: k.host_username || null, hostAvatar: k.host_avatar || null,
        amount: Number(k.amount),
        currency: k.currency, collectionFreq: collectionFreqOf(k),
        collectionDay: collectionDayOf(k), collectionDay2: collectionDay2Of(k),
        drawPeriod: drawPeriodOf(k), drawDay: drawDayOf(k), drawDay2: drawDay2Of(k),
        status: k.status, memberCount: countRows[0].n,
        startDate: dateStr(k.start_date), committeeCode: k.committee_code || null,
      },
      alreadyMember: mine.some((m) => m.status === 'joined'),
      pendingInvite: mine.some((m) => m.status === 'invited'),
      pendingRequest: mine.some((m) => m.status === 'requested'),
      isHost: k.owner_id === user.id,
    });
  }
  const inviteAction = path.match(/^\/invite\/([A-Za-z0-9_-]{16,64})\/(join|reject)$/);
  if (inviteAction && method === 'POST') {
    const rows = await q`SELECT * FROM kamytis WHERE invite_token = ${inviteAction[1]}`;
    if (!rows.length) throw err('This invite link is not valid.', 404);
    const k = rows[0];
    if (inviteAction[2] === 'reject') return json(req, { ok: true, kamytiId: k.id, name: k.name });
    const b = await readBody(req);
    const { member, alreadyMember } = await joinAsMember(user, k, b.shares);
    if (!alreadyMember) {
      await notify(k.owner_id, 'member_joined', 'New member joined',
        `${user.name} joined ${k.name} via your invite link.`,
        kamytiUrl(k.id), k.id);
    }
    return json(req, {
      ok: true, kamytiId: k.id, name: k.name, status: k.status,
      memberId: member.id, alreadyMember,
    });
  }

  // ---- Committee ID: search, request to join, host approval ----
  const committeeIdMatch = path.match(/^\/committee-id\/([A-Za-z0-9-]{4,20})(\/request)?$/);
  if (committeeIdMatch && (method === 'GET' || (method === 'POST' && committeeIdMatch[2]))) {
    const code = normalizeCommitteeCode(committeeIdMatch[1]);
    const rows = await q`SELECT k.*, host.name AS host_name, host.username AS host_username, host.avatar_data AS host_avatar FROM kamytis k
      JOIN kamyti_users host ON host.id = k.owner_id WHERE k.committee_code = ${code}`;
    if (!rows.length) throw err('No committee found with that ID.', 404);
    const k = rows[0];
    const mine = await q`SELECT * FROM kamyti_members
      WHERE kamyti_id = ${k.id} AND user_id = ${user.id} ORDER BY created_at DESC`;
    const live = mine.find((m) => ['joined', 'invited', 'requested'].includes(m.status));
    if (method === 'GET') {
      const countRows = await q`SELECT COUNT(*)::int AS n FROM kamyti_members
        WHERE kamyti_id = ${k.id} AND status IN ('manual', 'joined')`;
      return json(req, {
        kamyti: {
          id: k.id, name: k.name, committeeCode: k.committee_code,
          hostName: k.host_name, hostUsername: k.host_username || null,
          hostAvatar: k.host_avatar || null,
          amount: Number(k.amount), currency: k.currency,
          collectionFreq: collectionFreqOf(k), collectionDay: collectionDayOf(k),
          collectionDay2: collectionDay2Of(k), drawPeriod: drawPeriodOf(k),
          drawDay: drawDayOf(k), drawDay2: drawDay2Of(k), status: k.status,
          memberCount: countRows[0].n, startDate: dateStr(k.start_date),
        },
        alreadyMember: !!live && live.status === 'joined',
        pendingInvite: !!live && live.status === 'invited',
        pendingRequest: !!live && live.status === 'requested',
        isHost: k.owner_id === user.id,
      });
    }
    // POST request to join
    assertJoinable(k);
    if (k.owner_id === user.id) throw err('You are the host of this committee.');
    if (live) {
      throw err(live.status === 'joined' ? 'You are already a member of this committee.'
        : live.status === 'invited' ? 'You already have an invitation to this committee.'
        : 'Your join request is already pending.');
    }
    const b = await readBody(req);
    const shares = clampInt(b.shares, 1, 10, 1);
    // Auto-accept: the host trusts this requester, so the join request
    // is approved immediately instead of waiting in the host's panel.
    if (await hasAutoAccept(k.owner_id, user.id)) {
      const { member } = await joinAsMember(user, k, shares, 'member_joined',
        `${user.name} joined automatically (host auto-accept, ${shares} share${shares > 1 ? 's' : ''})`);
      if (k.status === 'open') await ensurePlannedTurns(k);
      await notify(k.owner_id, 'member_joined', 'New member joined',
        `${user.name} joined ${k.name} automatically (auto-accept is on).`,
        kamytiUrl(k.id), k.id);
      return json(req, {
        ok: true, kamytiId: k.id, name: k.name, committeeCode: k.committee_code,
        status: k.status, memberId: member.id, requestStatus: 'joined',
        autoAccepted: true,
      }, 201);
    }
    let member;
    const stale = mine[0];
    if (stale) {
      await q`UPDATE kamyti_members SET status = 'requested', shares = ${shares},
        name = ${user.name}, joined_at = NULL, created_at = now(),
        removal_status = 'none', removal_settlement = NULL, removal_requested_at = NULL
        WHERE id = ${stale.id}`;
      member = { ...stale, status: 'requested', shares, name: user.name };
    } else {
      const maxRows = await q`SELECT COALESCE(MAX(sort_order), -1)::int AS m
        FROM kamyti_members WHERE kamyti_id = ${k.id}`;
      member = {
        id: randomUUID(), kamyti_id: k.id, user_id: user.id, name: user.name,
        phone: '', shares, sort_order: maxRows[0].m + 1, status: 'requested',
      };
      await q`INSERT INTO kamyti_members
        (id, kamyti_id, user_id, name, phone, shares, sort_order, status)
        VALUES (${member.id}, ${k.id}, ${user.id}, ${user.name}, '',
          ${shares}, ${member.sort_order}, 'requested')`;
    }
    await logActivity(k.id, 'join_requested',
      `${user.name} requested to join (${shares} share${shares > 1 ? 's' : ''})`, member.id);
    await notify(k.owner_id, 'join_request', 'Join request',
      `${user.name} requested to join ${k.name} (${shares} share${shares > 1 ? 's' : ''}).`,
      kamytiUrl(k.id), k.id);
    return json(req, {
      ok: true, kamytiId: k.id, name: k.name, committeeCode: k.committee_code,
      status: k.status, memberId: member.id, requestStatus: 'requested',
    }, 201);
  }
  if (path === '/join-requests' && method === 'GET') {
    const rows = await q`
      SELECT m.id AS member_id, m.name, m.shares, m.created_at AS requested_at,
        u.username, u.avatar_data, k.id AS kamyti_id, k.name AS kamyti_name,
        k.committee_code, k.status AS committee_status, k.amount, k.currency
      FROM kamyti_members m
      JOIN kamytis k ON k.id = m.kamyti_id
      LEFT JOIN kamyti_users u ON u.id = m.user_id
      WHERE k.owner_id = ${user.id} AND m.status = 'requested'
      ORDER BY m.created_at DESC`;
    return json(req, {
      requests: rows.map((r) => ({
        memberId: r.member_id, kamytiId: r.kamyti_id, kamytiName: r.kamyti_name,
        committeeCode: r.committee_code, username: r.username || null, name: r.name,
        avatar: r.avatar_data || null,
        shares: r.shares, committeeStatus: r.committee_status,
        amount: Number(r.amount), currency: r.currency, createdAt: r.requested_at,
      })),
    });
  }
  const joinRequestMatch = path.match(/^\/join-requests\/([0-9a-f-]{36})\/(approve|reject)$/i);
  if (joinRequestMatch && method === 'POST') {
    const rows = await q`
      SELECT m.* FROM kamyti_members m JOIN kamytis k ON k.id = m.kamyti_id
      WHERE m.id = ${joinRequestMatch[1]} AND k.owner_id = ${user.id} AND m.status = 'requested'`;
    if (!rows.length) throw err('Join request not found.', 404);
    const reqMember = rows[0];
    const k = await kamytiById(reqMember.kamyti_id);
    if (joinRequestMatch[2] === 'reject') {
      await q`UPDATE kamyti_members SET status = 'rejected' WHERE id = ${reqMember.id}`;
      await logActivity(k.id, 'member_rejected',
        `${reqMember.name}'s join request was declined`, reqMember.id);
      await notify(reqMember.user_id, 'join_rejected', 'Join request declined',
        `Your request to join ${k.name} was declined.`,
        'index.html', k.id);
      return json(req, { ok: true, kamytiId: k.id, name: k.name, status: k.status });
    }
    assertJoinable(k);
    await q`UPDATE kamyti_members SET status = 'joined', joined_at = now()
      WHERE id = ${reqMember.id}`;
    const member = { ...reqMember, status: 'joined' };
    if (k.status === 'active') {
      await addMemberToStarted(k, member, 'member_joined');
    } else {
      await logActivity(k.id, 'member_joined',
        `${member.name} joined the committee (request approved)`, member.id);
    }
    await notify(member.user_id, 'join_approved', 'Join request approved 🎉',
      `You are now a member of ${k.name}.`,
      kamytiUrl(k.id), k.id);
    return json(req, {
      ok: true, kamytiId: k.id, name: k.name, status: k.status, memberId: member.id,
    });
  }

  // ---- In-app QR: join directly / mark own payment paid ----
  if (path === '/qr/join' && method === 'POST') {
    const b = await readBody(req);
    const rawJoin = str(b.token, 300).trim();
    const joinKind = qrPayloadKind(rawJoin);
    if (joinKind === 'pay' || joinKind === 'payamt') {
      throw wrongQrType('This is a payment QR code, not a join QR code. '
        + 'Use it to confirm a payment, or ask the host for the join QR.');
    }
    if (!joinKind && rawJoin.toUpperCase().startsWith('KAMYTI-')) throw invalidQr();
    const token = parseQrToken(b.token, 'KAMYTI-JOIN:');
    if (!token) throw invalidQr();
    const rows = await q`SELECT * FROM kamytis WHERE join_qr_token = ${token}`;
    if (!rows.length) throw err('This join QR code is not valid or has been replaced.', 404, 'INVALID_QR');
    const k = rows[0];
    const { member, alreadyMember } = await joinAsMember(user, k, b.shares);
    if (!alreadyMember) {
      await notify(k.owner_id, 'member_joined', 'New member joined',
        `${user.name} joined ${k.name} by scanning the join QR.`,
        kamytiUrl(k.id), k.id);
    }
    return json(req, {
      ok: true, kamytiId: k.id, name: k.name, status: k.status,
      memberId: member.id, alreadyMember,
    });
  }
  if (path === '/qr/pay' && method === 'POST') {
    const b = await readBody(req);
    // Universal amount QR: KAMYTI-PAYAMT:<sessionToken> — the host entered
    // an amount, and scanning allocates it across the member's unpaid
    // collections oldest-first (e.g. share 2000 + scan 5000 = 2 payments
    // fully paid + third partial 1000). Single-use session.
    const rawPayload = str(b.token, 300).trim();
    const payKind = qrPayloadKind(rawPayload);
    if (payKind === 'join') {
      throw wrongQrType('This is a join QR code, not a payment QR code. '
        + 'Scan it to join the committee, or ask the host for the payment QR.');
    }
    if (!payKind && rawPayload.toUpperCase().startsWith('KAMYTI-')) throw invalidQr();
    if (!rawPayload) throw invalidQr();
    // Bare session tokens (older app versions stripped the prefix) also work:
    // if the token matches a universal payment QR session, treat it as one.
    let bareSession = false;
    if (!payKind) {
      const chk = await q`SELECT id FROM kamyti_payment_qr_sessions
        WHERE token = ${rawPayload} LIMIT 1`;
      bareSession = chk.length > 0;
    }
    if (payKind === 'payamt' || bareSession) {
      const sessionToken = payKind === 'payamt'
        ? rawPayload.slice('KAMYTI-PAYAMT:'.length).trim() : rawPayload;
      if (!sessionToken) throw invalidQr();
      const sessRows = await q`SELECT s.*, k.name AS kamyti_name, k.currency, k.owner_id
        FROM kamyti_payment_qr_sessions s
        JOIN kamytis k ON k.id = s.kamyti_id
        WHERE s.token = ${sessionToken}`;
      if (!sessRows.length) throw err('This payment QR code is not valid.', 404, 'INVALID_QR');
      const session = sessRows[0];
      const member = await myJoinedMember(session.kamyti_id, user.id);
      if (!member) {
        throw err('You are not a member of this committee, so this payment QR cannot be used for you.', 403, 'NOT_A_MEMBER');
      }
      if (session.status === 'used') {
        throw err('This payment QR has already been used. Ask the host to show a new one.', 410, 'QR_ALREADY_USED');
      }
      if (session.status === 'expired' || new Date(session.expires_at) <= new Date()) {
        if (session.status === 'pending') {
          await q`UPDATE kamyti_payment_qr_sessions SET status = 'expired'
            WHERE id = ${session.id} AND status = 'pending'`;
        }
        throw err('This payment QR has expired. Ask the host to show a new one.', 410, 'QR_EXPIRED');
      }
      // Fully paid members must not consume the QR: the host can still
      // use the same QR for another member.
      const beforeFinance = await memberFinance(q, session.kamyti_id, member.id);
      if (beforeFinance.fullyPaid) {
        throw err('You have already paid this kamyti in full. No payment is due.',
          400, 'ALREADY_FULLY_PAID');
      }
      // Claim the session atomically so a double scan cannot allocate twice.
      const claimed = await q`UPDATE kamyti_payment_qr_sessions
        SET status = 'used', used_by_member_id = ${member.id}, used_at = now()
        WHERE id = ${session.id} AND status = 'pending' AND expires_at > now()
        RETURNING id`;
      if (!claimed.length) {
        const nowRows = await q`SELECT status, expires_at
          FROM kamyti_payment_qr_sessions WHERE id = ${session.id}`;
        if (nowRows.length && (nowRows[0].status === 'expired'
          || new Date(nowRows[0].expires_at) <= new Date())) {
          throw err('This payment QR has expired. Ask the host to show a new one.', 410, 'QR_EXPIRED');
        }
        throw err('This payment QR has already been used. Ask the host to show a new one.', 410, 'QR_ALREADY_USED');
      }
      const amount = money(session.amount);
      let left = amount;
      const allocations = [];
      const dueRows = await q`SELECT p.*, c.cycle_no FROM kamyti_payments p
        JOIN kamyti_cycles c ON c.id = p.cycle_id
        WHERE p.kamyti_id = ${session.kamyti_id} AND p.member_id = ${member.id}
          AND p.paid_amount < p.due_amount
        ORDER BY p.collection_date ASC NULLS LAST, c.cycle_no ASC, p.id ASC`;
      for (const row of dueRows) {
        if (left <= 0) break;
        const remaining = money(Number(row.due_amount) - Number(row.paid_amount));
        if (remaining <= 0) continue;
        const applied = money(Math.min(remaining, left));
        const newPaid = money(Number(row.paid_amount) + applied);
        const full = newPaid >= Number(row.due_amount);
        await q`UPDATE kamyti_payments SET paid_amount = ${newPaid},
          method = 'qr', paid_via = 'qr',
          paid_at = ${full ? new Date().toISOString() : row.paid_at}
          WHERE id = ${row.id}`;
        allocations.push({
          paymentId: row.id,
          collectionDate: row.collection_date ? dateStr(row.collection_date) : null,
          cycleNo: row.cycle_no,
          applied,
          paidAmount: newPaid,
          dueAmount: Number(row.due_amount),
          status: full ? 'paid' : 'partial',
        });
        left = money(left - applied);
      }
      const leftover = left;
      const allocatedTotal = money(amount - leftover);
      await q`UPDATE kamyti_payment_qr_sessions
        SET allocations = ${JSON.stringify(allocations)}::jsonb, leftover = ${leftover}
        WHERE id = ${session.id}`;
      const partial = allocations.find((a) => a.status === 'partial');
      await logActivity(session.kamyti_id, 'payment_paid',
        `${member.name} paid ${amount} via QR: ${allocations.length} payment${allocations.length === 1 ? '' : 's'} allocated`
        + (partial ? ` (last partial ${partial.paidAmount}/${partial.dueAmount})` : '')
        + (leftover > 0 ? `, ${leftover} left over` : ''),
        member.id);
      const today = todayISO();
      const missingRows = await q`SELECT COUNT(*)::int AS n FROM kamyti_payments
        WHERE kamyti_id = ${session.kamyti_id} AND member_id = ${member.id}
          AND paid_amount < due_amount AND collection_date < ${today}`;
      const afterFinance = await memberFinance(q, session.kamyti_id, member.id);
      if (session.owner_id !== user.id) {
        await notify(session.owner_id, 'payment_received', 'Payment received',
          `${member.name} paid ${fmtMoney(session.currency, allocatedTotal)} in ${session.kamyti_name} via QR.`,
          kamytiUrl(session.kamyti_id), session.kamyti_id);
      }
      await notify(user.id, 'payment_confirmed', 'Payment confirmed ✅',
        `Your ${fmtMoney(session.currency, allocatedTotal)} payment in ${session.kamyti_name} is recorded.`
        + (afterFinance.fullyPaid ? ' You have paid this kamyti in full.'
          : afterFinance.dueNow > 0
            ? ` ${fmtMoney(session.currency, afterFinance.dueNow)} is still due now.`
            : ' Nothing is due now.'),
        kamytiUrl(session.kamyti_id), session.kamyti_id);
      return json(req, {
        ok: true, kamytiId: session.kamyti_id, kamytiName: session.kamyti_name,
        currency: session.currency, amount, allocatedTotal, leftover,
        allocations, missingCount: missingRows[0].n,
        dueNow: afterFinance.dueNow, advancePaid: afterFinance.advancePaid,
        remaining: afterFinance.remaining, fullyPaid: afterFinance.fullyPaid,
      });
    }
    const rawToken = parseQrToken(b.token, 'KAMYTI-PAY:');
    if (!rawToken) throw invalidQr();
    // Day QR payload: KAMYTI-PAY:<cycleToken>:<YYYY-MM-DD> pays that date.
    const dateSuffix = rawToken.match(/^(.*):(\d{4}-\d{2}-\d{2})$/);
    const token = dateSuffix ? dateSuffix[1] : rawToken;
    const qrDate = dateSuffix ? dateSuffix[2] : null;
    const rows = await q`SELECT c.*, k.name AS kamyti_name, k.currency, k.status AS kamyti_status, k.owner_id
      FROM kamyti_cycles c JOIN kamytis k ON k.id = c.kamyti_id
      WHERE c.pay_qr_token = ${token}`;
    if (!rows.length) throw err('This payment QR code is not valid.', 404, 'INVALID_QR');
    const cycle = rows[0];
    const member = await myJoinedMember(cycle.kamyti_id, user.id);
    if (!member) {
      throw err('You are not a member of this committee, so this payment QR cannot be used for you.', 403, 'NOT_A_MEMBER');
    }
    const cycleFinance = await memberFinance(q, cycle.kamyti_id, member.id);
    const payRows = await q`SELECT * FROM kamyti_payments
      WHERE cycle_id = ${cycle.id} AND member_id = ${member.id}
      ORDER BY collection_date`;
    if (!payRows.length) throw err('No payment found for you in this cycle.', 404, 'NO_PAYMENT_DUE');
    const today = todayISO();
    const unpaid = payRows.filter((p) => paymentStatus(p) !== 'paid');
    const missingAfter = (exceptId) => unpaid.filter((p) => p.id !== exceptId
      && p.collection_date && dateStr(p.collection_date) < today).length;
    if (qrDate) {
      const dayRow = payRows.find((r) => r.collection_date && dateStr(r.collection_date) === qrDate);
      if (!dayRow) throw err('No payment found for you on that date.', 404, 'NO_PAYMENT_DUE');
      if (paymentStatus(dayRow) === 'paid') {
        return json(req, {
          ok: true, alreadyPaid: true,
          code: cycleFinance.fullyPaid ? 'ALREADY_FULLY_PAID' : 'ALREADY_PAID',
          message: cycleFinance.fullyPaid
            ? 'You have already paid this kamyti in full. No payment is due.'
            : 'This payment is already paid.',
          kamytiId: cycle.kamyti_id,
          kamytiName: cycle.kamyti_name, cycleNo: cycle.cycle_no,
          amount: Number(dayRow.due_amount), currency: cycle.currency,
          collectionDate: qrDate, remainingUnpaidInCycle: unpaid.length,
          missingCount: missingAfter(null),
          dueNow: cycleFinance.dueNow, advancePaid: cycleFinance.advancePaid,
          remaining: cycleFinance.remaining, fullyPaid: cycleFinance.fullyPaid,
        });
      }
    }
    if (!unpaid.length) {
      return json(req, {
        ok: true, alreadyPaid: true,
        code: cycleFinance.fullyPaid ? 'ALREADY_FULLY_PAID' : 'ALREADY_PAID',
        message: cycleFinance.fullyPaid
          ? 'You have already paid this kamyti in full. No payment is due.'
          : 'This cycle is already paid.',
        kamytiId: cycle.kamyti_id,
        kamytiName: cycle.kamyti_name, cycleNo: cycle.cycle_no,
        amount: money(payRows.reduce((sum, p) => sum + Number(p.due_amount), 0)),
        currency: cycle.currency, collectionDate: null,
        remainingUnpaidInCycle: 0, missingCount: 0,
        dueNow: cycleFinance.dueNow, advancePaid: cycleFinance.advancePaid,
        remaining: cycleFinance.remaining, fullyPaid: cycleFinance.fullyPaid,
      });
    }
    // Specific-day QR pays that date; otherwise earliest due/missing first.
    const p = qrDate
      ? unpaid.find((r) => r.collection_date && dateStr(r.collection_date) === qrDate)
      : unpaid.find((r) => r.collection_date && dateStr(r.collection_date) <= today)
        || unpaid[0];
    const paidAt = new Date().toISOString();
    await q`UPDATE kamyti_payments SET paid_amount = due_amount, method = 'qr',
      paid_via = 'qr', paid_at = ${paidAt} WHERE id = ${p.id}`;
    const collectionDate = p.collection_date ? dateStr(p.collection_date) : null;
    await logActivity(cycle.kamyti_id, 'payment_paid',
      `${member.name} — cycle ${cycle.cycle_no}${collectionDate ? ` (${collectionDate})` : ''}: ${Number(p.due_amount)} via QR`,
      member.id);
    const paidFinance = await memberFinance(q, cycle.kamyti_id, member.id);
    if (cycle.owner_id !== user.id) {
      await notify(cycle.owner_id, 'payment_received', 'Payment received',
        `${member.name} paid ${fmtMoney(cycle.currency, p.due_amount)} in ${cycle.kamyti_name} via QR.`,
        kamytiUrl(cycle.kamyti_id), cycle.kamyti_id);
    }
    await notify(user.id, 'payment_confirmed', 'Payment confirmed ✅',
      `Your ${fmtMoney(cycle.currency, p.due_amount)} payment in ${cycle.kamyti_name} is recorded.`
      + (paidFinance.fullyPaid ? ' You have paid this kamyti in full.'
        : paidFinance.dueNow > 0
          ? ` ${fmtMoney(cycle.currency, paidFinance.dueNow)} is still due now.`
          : ' Nothing is due now.'),
      kamytiUrl(cycle.kamyti_id), cycle.kamyti_id);
    return json(req, {
      ok: true, alreadyPaid: false, paidAt, kamytiId: cycle.kamyti_id,
      kamytiName: cycle.kamyti_name, cycleNo: cycle.cycle_no,
      amount: Number(p.due_amount), currency: cycle.currency,
      collectionDate, remainingUnpaidInCycle: unpaid.length - 1,
      missingCount: missingAfter(p.id),
      dueNow: paidFinance.dueNow, advancePaid: paidFinance.advancePaid,
      remaining: paidFinance.remaining, fullyPaid: paidFinance.fullyPaid,
    });
  }

  // ---- Universal amount payment QR (host creates, member scans once) ----
  const paymentQrCreateMatch = path.match(/^\/kamytis\/([0-9a-f-]{36})\/payment-qr$/i);
  if (paymentQrCreateMatch && method === 'POST') {
    const k = await ownedKamyti(user.id, paymentQrCreateMatch[1]);
    if (k.status !== 'active') {
      throw err('Payment QR is available once the committee is running.');
    }
    const totals = await q`SELECT COALESCE(SUM(due_amount),0) AS expected,
        COALESCE(SUM(paid_amount),0) AS collected
      FROM kamyti_payments WHERE kamyti_id = ${k.id}`;
    if (Number(totals[0].expected) > 0
      && Number(totals[0].collected) >= Number(totals[0].expected)) {
      throw err('All payments are already collected for this kamyti.',
        400, 'FULLY_COLLECTED');
    }
    const b = await readBody(req);
    const amount = money(b.amount);
    if (!Number.isFinite(amount) || amount <= 0 || amount > 10000000) {
      throw err('Enter a valid payment amount.');
    }
    const sessionId = randomUUID();
    const token = newToken();
    const expiresAt = new Date(Date.now() + 15 * 60 * 1000).toISOString();
    await q`INSERT INTO kamyti_payment_qr_sessions
        (id, kamyti_id, amount, token, status, expires_at)
      VALUES (${sessionId}, ${k.id}, ${amount}, ${token}, 'pending', ${expiresAt})`;
    return json(req, {
      sessionId, token, payload: `KAMYTI-PAYAMT:${token}`,
      amount, currency: k.currency, expiresAt, status: 'pending',
    }, 201);
  }
  const paymentQrStatusMatch = path.match(
    /^\/kamytis\/([0-9a-f-]{36})\/payment-qr\/([0-9a-f-]{36})$/i);
  if (paymentQrStatusMatch && method === 'GET') {
    const k = await ownedKamyti(user.id, paymentQrStatusMatch[1]);
    const rows = await q`SELECT s.*, m.name AS used_by_name
      FROM kamyti_payment_qr_sessions s
      LEFT JOIN kamyti_members m ON m.id = s.used_by_member_id
      WHERE s.id = ${paymentQrStatusMatch[2]} AND s.kamyti_id = ${k.id}`;
    if (!rows.length) throw err('Payment QR session not found.', 404);
    const session = rows[0];
    let status = session.status;
    if (status === 'pending' && new Date(session.expires_at) <= new Date()) {
      await q`UPDATE kamyti_payment_qr_sessions SET status = 'expired'
        WHERE id = ${session.id} AND status = 'pending'`;
      status = 'expired';
    }
    return json(req, {
      sessionId: session.id, status, amount: Number(session.amount),
      currency: k.currency, expiresAt: session.expires_at,
      usedAt: session.used_at || null,
      usedByMemberName: session.used_by_name || null,
      allocations: session.allocations || [],
      leftover: session.leftover === null || session.leftover === undefined
        ? null : Number(session.leftover),
    });
  }

  // ---- Committee list: owned + joined ----
  if (path === '/kamytis' && method === 'GET') {
    // Opportunistic automatic reminders (throttled hourly, deduped).
    await runReminders();
    const rows = await q`
      SELECT k.*, me.id AS my_member_id,
        (SELECT COUNT(*)::int FROM kamyti_members m
          WHERE m.kamyti_id = k.id AND m.status IN ('manual', 'joined')) AS member_count,
        (SELECT COUNT(*)::int FROM kamyti_members m
          WHERE m.kamyti_id = k.id AND m.status = 'invited') AS invited_count,
        (SELECT COALESCE(SUM(shares),0)::int FROM kamyti_members m
          WHERE m.kamyti_id = k.id AND m.status IN ('manual', 'joined')) AS total_shares,
        (SELECT COUNT(*)::int FROM kamyti_cycles c WHERE c.kamyti_id = k.id) AS cycle_count,
        (SELECT COALESCE(SUM(paid_amount),0) FROM kamyti_payments p WHERE p.kamyti_id = k.id) AS collected,
        (SELECT COALESCE(SUM(due_amount),0) FROM kamyti_payments p WHERE p.kamyti_id = k.id) AS expected,
        (SELECT COALESCE(SUM(due_amount),0) FROM kamyti_payments p
          WHERE p.cycle_id = (SELECT c.id FROM kamyti_cycles c
            WHERE c.kamyti_id = k.id ORDER BY c.cycle_no DESC LIMIT 1)) AS pot_due,
        (SELECT COUNT(*)::int FROM kamyti_members m
          WHERE m.kamyti_id = k.id AND m.status = 'requested') AS requested_count,
        (SELECT COUNT(*)::int FROM kamyti_payments p
          WHERE p.kamyti_id = k.id AND p.paid_amount < p.due_amount
            AND p.collection_date < CURRENT_DATE) AS missing_count,
        (SELECT COALESCE(SUM(due_amount - paid_amount),0) FROM kamyti_payments p
          WHERE p.kamyti_id = k.id AND p.paid_amount < p.due_amount
            AND p.collection_date < CURRENT_DATE) AS missing_amount,
        (SELECT COUNT(*)::int FROM kamyti_payments p
          WHERE p.member_id = me.id AND p.paid_amount < p.due_amount
            AND p.collection_date < CURRENT_DATE) AS own_missing_count,
        (SELECT COALESCE(SUM(due_amount - paid_amount),0) FROM kamyti_payments p
          WHERE p.member_id = me.id AND p.paid_amount < p.due_amount
            AND p.collection_date < CURRENT_DATE) AS own_missing_amount,
        (SELECT COUNT(*)::int FROM kamyti_cycles c
          WHERE c.kamyti_id = k.id AND c.payout_status = 'given'
            AND (k.owner_id = ${user.id} OR c.turn_member_id = me.id)) AS pending_payout_confirmations,
        (SELECT COALESCE(SUM(paid_amount),0) FROM kamyti_payments p
          WHERE p.member_id = me.id) AS own_collected,
        (SELECT COALESCE(SUM(due_amount),0) FROM kamyti_payments p
          WHERE p.member_id = me.id) AS own_expected,
        (SELECT COALESCE(SUM(due_amount),0) FROM kamyti_payments p
          WHERE p.kamyti_id = k.id AND p.collection_date <= CURRENT_DATE) AS due_to_date,
        (SELECT COALESCE(SUM(due_amount),0) FROM kamyti_payments p
          WHERE p.member_id = me.id AND p.collection_date <= CURRENT_DATE) AS own_due_to_date,
        (SELECT COUNT(*)::int FROM kamyti_payments p
          WHERE p.kamyti_id = k.id AND p.paid_amount < p.due_amount
            AND p.collection_date + COALESCE(k.late_fee_grace_days,0) < CURRENT_DATE
            AND NOT EXISTS (SELECT 1 FROM kamyti_late_fee_waivers w
              WHERE w.payment_id = p.id)) AS late_count,
        (SELECT COUNT(*)::int FROM kamyti_payments p
          WHERE p.member_id = me.id AND p.paid_amount < p.due_amount
            AND p.collection_date + COALESCE(k.late_fee_grace_days,0) < CURRENT_DATE
            AND NOT EXISTS (SELECT 1 FROM kamyti_late_fee_waivers w
              WHERE w.payment_id = p.id)) AS own_late_count
      FROM kamytis k
      LEFT JOIN kamyti_members me
        ON me.kamyti_id = k.id AND me.user_id = ${user.id} AND me.status = 'joined'
      WHERE k.owner_id = ${user.id} OR me.id IS NOT NULL
      ORDER BY k.created_at DESC`;
    const today = new Date().toISOString().slice(0, 10);
    const out = [];
    for (const k of rows) {
      const role = k.owner_id === user.id ? 'host' : 'member';
      const next = await q`
        SELECT c.cycle_no, c.due_date, m.name AS turn_name FROM kamyti_cycles c
        JOIN kamyti_members m ON m.id = c.turn_member_id
        WHERE c.kamyti_id = ${k.id} AND c.payout_paid = false
        ORDER BY c.cycle_no LIMIT 1`;
      const amount = Number(k.amount);
      const pot = Number(k.pot_due) > 0
        ? money(k.pot_due)
        : money(amount * k.total_shares * collectionsPerCycle(k));
      out.push({
        id: k.id, name: k.name, currency: k.currency, amount, role, isHost: role === 'host',
        totalShares: k.total_shares, pot,
        startDate: dateStr(k.start_date), dueDay: k.due_day, status: k.status,
        collectionFreq: collectionFreqOf(k), collectionDay: collectionDayOf(k),
        collectionDay2: collectionDay2Of(k),
        drawPeriod: drawPeriodOf(k), drawDay: drawDayOf(k), drawDay2: drawDay2Of(k),
        startedAt: k.started_at || null, endedAt: k.ended_at || null,
        deleteAfter: k.delete_after || null,
        memberCount: k.member_count, invitedCount: k.invited_count,
        requestedCount: k.requested_count,
        committeeCode: k.committee_code || null,
        lateFeeAmount: lateFeeAmountOf(k),
        lateFeeGraceDays: lateFeeGraceOf(k),
        lateFeeDue: money(lateFeeAmountOf(k)
          * (role === 'host' ? k.late_count : k.own_late_count)),
        ownLateFeeDue: money(lateFeeAmountOf(k) * k.own_late_count),
        hostIsMember: role === 'host' && !!k.my_member_id,
        hostFirst: !!k.host_first,
        turnOrder: k.host_first ? 'host_first' : (k.turn_order || 'listed'),
        missingCount: role === 'host' ? k.missing_count : k.own_missing_count,
        missingAmount: money(role === 'host' ? k.missing_amount : k.own_missing_amount),
        pendingPayoutConfirmations: k.pending_payout_confirmations,
        cycleCount: k.cycle_count,
        currentCycle: next.length ? next[0].cycle_no : k.cycle_count,
        collectedTotal: role === 'host' ? Number(k.collected) : Number(k.own_collected),
        expectedTotal: role === 'host' ? Number(k.expected) : Number(k.own_expected),
        ownCollected: Number(k.own_collected), ownExpected: Number(k.own_expected),
        // Advance payments count toward dueNow, so paying ahead = due 0.
        ...(() => {
          const fin = (paid, expected, dueToDate) => ({
            dueNow: money(Math.max(0, dueToDate - paid)),
            advancePaid: money(Math.min(Math.max(0, paid - dueToDate),
              Math.max(0, expected - dueToDate))),
            fullyPaid: expected > 0 && paid >= expected,
          });
          const own = fin(Number(k.own_collected), Number(k.own_expected),
            Number(k.own_due_to_date));
          const all = fin(Number(k.collected), Number(k.expected),
            Number(k.due_to_date));
          const basis = role === 'host' ? all : own;
          return {
            dueNow: basis.dueNow, advancePaid: basis.advancePaid,
            fullyPaid: basis.fullyPaid, fullyCollected: all.fullyPaid,
            ownDueNow: own.dueNow, ownAdvancePaid: own.advancePaid,
            ownFullyPaid: own.fullyPaid,
          };
        })(),
        nextTurnName: next.length ? next[0].turn_name : null,
        nextDueDate: next.length ? dateStr(next[0].due_date) : null,
        overdue: next.length ? dateStr(next[0].due_date) < today : false,
        createdAt: k.created_at,
      });
    }
    const lp = pageParams(url.searchParams, 'page', 'limit', 50, 200);
    return json(req, {
      kamytis: out.slice(lp.offset, lp.offset + lp.limit),
      total: out.length, page: lp.page, limit: lp.limit,
      hasMore: lp.offset + lp.limit < out.length,
    });
  }

  // ---- Create committee ----
  if (path === '/kamytis' && method === 'POST') {
    const b = await readBody(req);
    const name = str(b.name, 100);
    const currency = CURRENCIES.has(String(b.currency || '').toUpperCase())
      ? String(b.currency).toUpperCase() : 'GBP';
    const amount = money(b.amount);
    const startDate = str(b.startDate, 10);
    const note = str(b.note, 500);
    const settings = parseSettings(b);
    if (!name) throw err('Give your kamyti a name.');
    if (!Number.isFinite(amount) || amount <= 0) throw err('Enter a valid amount per share.');
    if (!/^\d{4}-\d{2}-\d{2}$/.test(startDate)) throw err('Choose a start date.');
    const rawMembers = Array.isArray(b.members) ? b.members : [];
    if (rawMembers.length > 100) throw err('Too many members (max 100).');
    const hostIsMember = !!b.hostIsMember;
    const hostShares = clampInt(b.hostShares, 1, 10, 1);
    const turnOrder = turnModeOf(b);
    const hostFirst = turnOrder === 'host_first';
    if (hostFirst && !hostIsMember) {
      throw err('Host-first turns need the host to also be a member.');
    }
    const manualMembers = rawMembers.map((m, i) => ({
      id: randomUUID(),
      name: str(m?.name, 80),
      phone: str(m?.phone, 30),
      shares: clampInt(m?.shares, 1, 10, 1),
      sortOrder: i + (hostIsMember ? 1 : 0),
      status: 'manual',
      userId: null,
    }));
    if (manualMembers.some((m) => !m.name)) throw err('Every member needs a name.');
    const members = hostIsMember
      ? [{
          id: randomUUID(), name: user.name, phone: '', shares: hostShares,
          sortOrder: 0, status: 'joined', userId: user.id,
        }, ...manualMembers]
      : manualMembers;
    const totalShares = members.reduce((s, m) => s + m.shares, 0);
    if (totalShares > 120) throw err('Too many shares (max 120).');
    const startNow = !!b.startNow;
    if (startNow && totalShares < 2) {
      throw err('Add at least 2 shares of members before starting.');
    }

    const kamytiId = randomUUID();
    const committeeCode = await uniqueCommitteeCode();
    const kRow = {
      id: kamytiId, amount, currency, start_date: startDate,
      collection_freq: settings.collectionFreq, collection_day: settings.collectionDay,
      collection_day2: settings.collectionDay2,
      draw_period: settings.drawPeriod, draw_day: settings.drawDay,
      draw_day2: settings.drawDay2,
      due_day: settings.collectionDay,
    };
    // Planned draw order from day one: reshufflable while open, locked
    // into cycles if starting now.
    const plannedTurnMembers = buildTurns(members, turnOrder, user.id);
    const queries = [
      q`INSERT INTO kamytis
        (id, owner_id, name, currency, amount, start_date, due_day, note, status,
         collection_freq, collection_day, collection_day2, draw_period, draw_day, draw_day2,
         invite_token, join_qr_token, started_at, committee_code, host_first, turn_order,
         planned_turns, late_fee_amount, late_fee_grace_days)
        VALUES (${kamytiId}, ${user.id}, ${name}, ${currency}, ${amount}, ${startDate},
          ${settings.collectionDay}, ${note}, ${startNow ? 'active' : 'open'},
          ${settings.collectionFreq}, ${settings.collectionDay}, ${settings.collectionDay2},
          ${settings.drawPeriod}, ${settings.drawDay}, ${settings.drawDay2},
          ${newToken()}, ${newToken()}, ${startNow ? new Date().toISOString() : null},
          ${committeeCode}, ${hostFirst}, ${turnOrder},
          ${JSON.stringify(plannedTurnMembers.map((m) => m.id))}::jsonb,
          ${settings.lateFeeAmount}, ${settings.lateFeeGraceDays})`,
    ];
    for (const m of members) {
      queries.push(q`INSERT INTO kamyti_members
        (id, kamyti_id, user_id, name, phone, shares, sort_order, status, joined_at)
        VALUES (${m.id}, ${kamytiId}, ${m.userId}, ${m.name}, ${m.phone}, ${m.shares},
          ${m.sortOrder}, ${m.status}, ${m.status === 'joined' ? new Date().toISOString() : null})`);
    }
    if (startNow) {
      queries.push(...cycleInsertQueries(kRow, members, plannedTurnMembers, 1));
    }
    queries.push(activityQuery(kamytiId, 'created',
      `${members.length} members, ${totalShares} shares, pot ${currency} ${money(amount * totalShares * collectionsPerCycle(kRow))}`));
    if (startNow) queries.push(activityQuery(kamytiId, 'started', 'Committee started'));
    await q.transaction(queries);

    const k = await ownedKamyti(user.id, kamytiId);
    return json(req, await kamytiDetail(k, { role: 'host' }), 201);
  }

  // ---- Start committee ----
  const startMatch = path.match(/^\/kamytis\/([0-9a-f-]{36})\/start$/i);
  if (startMatch && method === 'POST') {
    const k = await ownedKamyti(user.id, startMatch[1]);
    if (k.status === 'active') throw err('This committee has already started.');
    if (k.status !== 'open') throw err('This committee cannot be started.');
    const b = await readBody(req);
    await startKamyti(k, turnModeOf(b, k));
    await notifyCommitteeMembers(k.id, user.id, 'committee_started',
      'Committee started 🚀',
      `${k.name} has started. Check your draw number and payment dates.`);
    return json(req, await kamytiDetail(await ownedKamyti(user.id, k.id), { role: 'host' }));
  }


  // ---- Reshuffle draws (BEFORE START ONLY) ----
  // Re-randomizes the planned draw order of an open committee. Once the
  // committee starts the order is locked into cycles and reshuffle is
  // refused. The committee's turn rule is respected: host-first keeps
  // the host's shares first/middle/last, random draws never give one
  // person consecutive turns (when possible).
  const reshuffleMatch = path.match(/^\/kamytis\/([0-9a-f-]{36})\/reshuffle$/i);
  if (reshuffleMatch && method === 'POST') {
    const k = await ownedKamyti(user.id, reshuffleMatch[1]);
    if (k.status !== 'open') {
      throw err('Reshuffle is only available before the committee starts.');
    }
    if (turnModeOf(null, k) === 'listed') {
      throw err('Turn order is set as listed — switch to random draw or '
        + 'host-first to reshuffle.');
    }
    const members = await participatingMembers(k.id);
    if (turnModeOf(null, k) === 'host_first'
      && !members.some((m) => m.user_id === k.owner_id)) {
      throw err('Host-first turns need the host to also be a member.');
    }
    const totalShares = members.reduce((sum, m) => sum + m.shares, 0);
    const currentIds = await ensurePlannedTurns(k, members);
    if (totalShares < 2) {
      return json(req, {
        ok: true, reshuffled: false,
        plannedTurns: plannedTurnsOut(currentIds, members),
      });
    }
    const ids = await regeneratePlannedTurns(k, members, currentIds);
    await logActivity(k.id, 'draws_reshuffled',
      `Draw order reshuffled before start (${ids.length} draws)`);
    await notifyCommitteeMembers(k.id, user.id, 'draws_reshuffled',
      'Draw order reshuffled',
      `The host reshuffled the draw order in ${k.name}. Check your new draw number.`);
    return json(req, {
      ok: true, reshuffled: true,
      plannedTurns: plannedTurnsOut(ids, members),
    });
  }

  // ---- Invite by username ----
  const inviteUserMatch = path.match(/^\/kamytis\/([0-9a-f-]{36})\/invite-username$/i);
  if (inviteUserMatch && method === 'POST') {
    const k = await ownedKamyti(user.id, inviteUserMatch[1]);
    assertJoinable(k);
    const b = await readBody(req);
    const username = parseUsername(b.username);
    const shares = clampInt(b.shares, 1, 10, 1);
    const targetRows = await q`SELECT id, name, username, avatar_data FROM kamyti_users WHERE username = ${username}`;
    if (!targetRows.length) throw err('No user with that username.', 404);
    const target = targetRows[0];
    if (target.id === user.id) throw err('You cannot invite yourself.');
    const existing = await q`SELECT * FROM kamyti_members
      WHERE kamyti_id = ${k.id} AND user_id = ${target.id}
      ORDER BY created_at DESC`;
    const live = existing.find((m) => ['invited', 'joined', 'requested'].includes(m.status));
    if (live) {
      throw err(live.status === 'joined' ? 'That user is already a member.'
        : live.status === 'requested' ? 'That user already requested to join. Approve them instead.'
        : 'That user is already invited.');
    }
    // Auto-accept: the invitee trusts this host, so they join immediately
    // (payment rows + appended turns if already started; planned draw
    // order regenerated if still open) instead of a pending invitation.
    if (await hasAutoAccept(target.id, user.id)) {
      const { member } = await joinAsMember(target, k, shares, 'member_joined',
        `${target.name} auto-accepted the invitation (${shares} share${shares > 1 ? 's' : ''})`);
      if (k.status === 'open') await ensurePlannedTurns(k);
      await notify(target.id, 'member_added', 'Added to a committee',
        `${user.name} added you to ${k.name} (${shares} share${shares > 1 ? 's' : ''}, auto-accept is on).`,
        kamytiUrl(k.id), k.id);
      return json(req, {
        member: memberOut({
          ...member, username: target.username, avatar_data: target.avatar_data,
        }),
        autoAccepted: true,
      }, 201);
    }
    let member;
    const stale = existing[0];
    if (stale) {
      await q`UPDATE kamyti_members SET status = 'invited', shares = ${shares},
        name = ${target.name}, joined_at = NULL, created_at = now(),
        removal_status = 'none', removal_settlement = NULL, removal_requested_at = NULL
        WHERE id = ${stale.id}`;
      member = { ...stale, status: 'invited', shares, name: target.name, username: target.username, avatar_data: target.avatar_data };
    } else {
      const maxRows = await q`SELECT COALESCE(MAX(sort_order), -1)::int AS m
        FROM kamyti_members WHERE kamyti_id = ${k.id}`;
      member = {
        id: randomUUID(), kamyti_id: k.id, user_id: target.id, name: target.name,
        phone: '', shares, sort_order: maxRows[0].m + 1, status: 'invited',
        username: target.username, avatar_data: target.avatar_data,
      };
      await q`INSERT INTO kamyti_members
        (id, kamyti_id, user_id, name, phone, shares, sort_order, status)
        VALUES (${member.id}, ${k.id}, ${target.id}, ${target.name}, '',
          ${shares}, ${member.sort_order}, 'invited')`;
    }
    await logActivity(k.id, 'member_invited', `${target.name} (@${username}) invited`, member.id);
    await notify(target.id, 'committee_invite', 'Committee invitation',
      `${user.name} invited you to join ${k.name} (${shares} share${shares > 1 ? 's' : ''}, ${fmtMoney(k.currency, k.amount)} per share).`,
      'index.html', k.id);
    return json(req, { member: memberOut(member) }, 201);
  }

  // ---- Regenerate invite link / join QR token ----
  const regenMatch = path.match(/^\/kamytis\/([0-9a-f-]{36})\/invite\/regenerate$/i);
  if (regenMatch && method === 'POST') {
    const k = await ownedKamyti(user.id, regenMatch[1]);
    const b = await readBody(req);
    const kind = b.kind === 'qr' ? 'qr' : 'link';
    const token = newToken();
    if (kind === 'qr') {
      await q`UPDATE kamytis SET join_qr_token = ${token} WHERE id = ${k.id}`;
      return json(req, { kind, token, joinQrToken: token });
    }
    await q`UPDATE kamytis SET invite_token = ${token} WHERE id = ${k.id}`;
    return json(req, { kind, token, inviteToken: token });
  }

  // ---- Add manual member ----
  const addMemberMatch = path.match(/^\/kamytis\/([0-9a-f-]{36})\/members$/i);
  if (addMemberMatch && method === 'POST') {
    const k = await ownedKamyti(user.id, addMemberMatch[1]);
    assertJoinable(k);
    const b = await readBody(req);
    const name = str(b.name, 80);
    if (!name) throw err('Member needs a name.');
    const maxRows = await q`SELECT COALESCE(MAX(sort_order), -1)::int AS m
      FROM kamyti_members WHERE kamyti_id = ${k.id}`;
    const member = {
      id: randomUUID(), kamyti_id: k.id, user_id: null, name,
      phone: str(b.phone, 30), shares: clampInt(b.shares, 1, 10, 1),
      sort_order: maxRows[0].m + 1, status: 'manual',
    };
    await q`INSERT INTO kamyti_members
      (id, kamyti_id, name, phone, shares, sort_order, status)
      VALUES (${member.id}, ${k.id}, ${member.name}, ${member.phone},
        ${member.shares}, ${member.sort_order}, 'manual')`;
    if (k.status === 'active') {
      await addMemberToStarted(k, member, 'member_added');
    } else {
      await logActivity(k.id, 'member_added', `${name} added`, member.id);
    }
    return json(req, { member: memberOut(member) }, 201);
  }

  // ---- Calendar blocks, day detail, my payments (paginated) ----
  const calendarMatch = path.match(/^\/kamytis\/([0-9a-f-]{36})\/calendar$/i);
  const dayMatch = path.match(/^\/kamytis\/([0-9a-f-]{36})\/day$/i);
  const myPaymentsMatch = path.match(/^\/kamytis\/([0-9a-f-]{36})\/my-payments$/i);
  if ((calendarMatch || dayMatch || myPaymentsMatch) && method === 'GET') {
    const kid = (calendarMatch || dayMatch || myPaymentsMatch)[1];
    const k = await kamytiById(kid);
    const isHost = k.owner_id === user.id;
    const mine = await myJoinedMember(k.id, user.id);
    if (!isHost && !mine) throw err('You are not a member of this committee.', 403);
    if (calendarMatch) {
      const cp = pageParams(url.searchParams, 'page', 'limit', 62, 366);
      const rows = isHost
        ? await q`SELECT p.collection_date, p.cycle_id, c.cycle_no,
            COALESCE(SUM(p.due_amount),0) AS expected,
            COALESCE(SUM(p.paid_amount),0) AS collected,
            COUNT(*) FILTER (WHERE p.paid_amount >= p.due_amount)::int AS paid_count,
            COUNT(*)::int AS total_count,
            COUNT(*) FILTER (WHERE p.paid_amount < p.due_amount
              AND p.collection_date < CURRENT_DATE)::int AS missing_count,
            COALESCE(SUM(p.due_amount - p.paid_amount) FILTER (
              WHERE p.paid_amount < p.due_amount
                AND p.collection_date < CURRENT_DATE),0) AS missing_amount
          FROM kamyti_payments p JOIN kamyti_cycles c ON c.id = p.cycle_id
          WHERE p.kamyti_id = ${k.id} AND p.collection_date IS NOT NULL
          GROUP BY p.collection_date, p.cycle_id, c.cycle_no
          ORDER BY p.collection_date, c.cycle_no`
        : await q`SELECT p.collection_date, p.cycle_id, c.cycle_no,
            COALESCE(SUM(p.due_amount),0) AS expected,
            COALESCE(SUM(p.paid_amount),0) AS collected,
            COUNT(*) FILTER (WHERE p.paid_amount >= p.due_amount)::int AS paid_count,
            COUNT(*)::int AS total_count,
            COUNT(*) FILTER (WHERE p.paid_amount < p.due_amount
              AND p.collection_date < CURRENT_DATE)::int AS missing_count,
            COALESCE(SUM(p.due_amount - p.paid_amount) FILTER (
              WHERE p.paid_amount < p.due_amount
                AND p.collection_date < CURRENT_DATE),0) AS missing_amount
          FROM kamyti_payments p JOIN kamyti_cycles c ON c.id = p.cycle_id
          WHERE p.kamyti_id = ${k.id} AND p.member_id = ${mine.id}
            AND p.collection_date IS NOT NULL
          GROUP BY p.collection_date, p.cycle_id, c.cycle_no
          ORDER BY p.collection_date, c.cycle_no`;
      const blocks = rows.map((r) => ({
        date: dateStr(r.collection_date), cycleId: r.cycle_id, cycleNo: r.cycle_no,
        expected: money(r.expected), collected: money(r.collected),
        paidCount: r.paid_count, totalCount: r.total_count,
        missingCount: r.missing_count, missingAmount: money(r.missing_amount),
      }));
      return json(req, {
        blocks: blocks.slice(cp.offset, cp.offset + cp.limit),
        page: cp.page, limit: cp.limit, totalBlocks: blocks.length,
        hasMore: cp.offset + cp.limit < blocks.length,
        collectionFreq: collectionFreqOf(k), drawPeriod: drawPeriodOf(k),
      });
    }
    if (dayMatch) {
      const date = str(url.searchParams.get('date') || '', 10);
      if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) throw err('Choose a date (YYYY-MM-DD).');
      const payRows = isHost
        ? await q`SELECT p.*, m.name AS member_name FROM kamyti_payments p
            JOIN kamyti_members m ON m.id = p.member_id
            WHERE p.kamyti_id = ${k.id} AND p.collection_date = ${date}
            ORDER BY m.sort_order, m.name`
        : await q`SELECT p.*, m.name AS member_name FROM kamyti_payments p
            JOIN kamyti_members m ON m.id = p.member_id
            WHERE p.kamyti_id = ${k.id} AND p.collection_date = ${date}
              AND p.member_id = ${mine.id}
            ORDER BY m.sort_order, m.name`;
      if (!payRows.length) throw err('No collections on that date.', 404);
      const cycleRows = await q`SELECT c.*, m.name AS turn_name FROM kamyti_cycles c
        JOIN kamyti_members m ON m.id = c.turn_member_id
        WHERE c.id = ${payRows[0].cycle_id}`;
      const c = cycleRows[0];
      const today = todayISO();
      const dayResolved = await resolvedLateFeeIds(k.id);
      const dayLate = lateFeeSummary(k, payRows, dayResolved, today);
      const dayLateIds = new Set(dayLate.latePaymentIds);
      return json(req, {
        date,
        cycle: {
          id: c.id, cycleNo: c.cycle_no, turnMemberId: c.turn_member_id,
          turnName: c.turn_name,
          payoutStatus: c.payout_status || (c.payout_paid ? 'confirmed' : 'pending'),
          payoutDate: c.payout_date ? dateStr(c.payout_date) : dateStr(c.due_date),
          payQrToken: isHost ? (c.pay_qr_token || null) : null,
          payQrPayload: isHost && c.pay_qr_token ? `KAMYTI-PAY:${c.pay_qr_token}:${date}` : null,
        },
        payments: payRows.map((r) => ({
          ...paymentOut(r), memberName: r.member_name,
          lateFee: dayLateIds.has(r.id) ? lateFeeAmountOf(k) : 0,
        })),
        lateFeeAmount: lateFeeAmountOf(k),
        lateFeeGraceDays: lateFeeGraceOf(k),
        lateFeeDue: dayLate.lateFeeDue, lateFeeCount: dayLate.lateFeeCount,
        expected: money(payRows.reduce((sum, r) => sum + Number(r.due_amount), 0)),
        collected: money(payRows.reduce((sum, r) => sum + Number(r.paid_amount), 0)),
        missingCount: date < today
          ? payRows.filter((r) => paymentStatus(r) !== 'paid').length : 0,
      });
    }
    // my-payments
    if (!mine) throw err('You are not a member of this committee.', 403);
    const mp = pageParams(url.searchParams, 'page', 'limit', 50, 500);
    const rows = await q`SELECT p.*, c.cycle_no FROM kamyti_payments p
      JOIN kamyti_cycles c ON c.id = p.cycle_id
      WHERE p.kamyti_id = ${k.id} AND p.member_id = ${mine.id}
      ORDER BY p.collection_date, c.cycle_no
      LIMIT ${mp.limit} OFFSET ${mp.offset}`;
    const summary = await q`SELECT COUNT(*)::int AS total,
        COALESCE(SUM(paid_amount),0) AS paid_total,
        COALESCE(SUM(due_amount),0) AS expected_total,
        COALESCE(SUM(due_amount) FILTER (
          WHERE collection_date <= CURRENT_DATE),0) AS due_to_date_total,
        COUNT(*) FILTER (WHERE paid_amount < due_amount
          AND collection_date < CURRENT_DATE)::int AS missing_count,
        COALESCE(SUM(due_amount - paid_amount) FILTER (
          WHERE paid_amount < due_amount
            AND collection_date < CURRENT_DATE),0) AS missing_amount
      FROM kamyti_payments WHERE kamyti_id = ${k.id} AND member_id = ${mine.id}`;
    const sm = summary[0];
    const myPayRows = await q`SELECT id, due_amount, paid_amount, collection_date
      FROM kamyti_payments WHERE kamyti_id = ${k.id} AND member_id = ${mine.id}`;
    const myLate = lateFeeSummary(k, myPayRows, await resolvedLateFeeIds(k.id));
    return json(req, {
      payments: rows.map((r) => ({ ...paymentOut(r), cycleNo: r.cycle_no })),
      total: sm.total, page: mp.page, limit: mp.limit,
      hasMore: mp.offset + mp.limit < sm.total,
      summary: {
        paidTotal: money(sm.paid_total), expectedTotal: money(sm.expected_total),
        dueToDateTotal: money(sm.due_to_date_total),
        dueNow: money(Math.max(0,
          Number(sm.due_to_date_total) - Number(sm.paid_total))),
        advancePaid: money(Math.min(
          Math.max(0, Number(sm.paid_total) - Number(sm.due_to_date_total)),
          Math.max(0, Number(sm.expected_total) - Number(sm.due_to_date_total)))),
        remaining: money(Math.max(0,
          Number(sm.expected_total) - Number(sm.paid_total))),
        fullyPaid: Number(sm.expected_total) > 0
          && Number(sm.paid_total) >= Number(sm.expected_total),
        missingCount: sm.missing_count, missingAmount: money(sm.missing_amount),
        lateFeeAmount: lateFeeAmountOf(k), lateFeeGraceDays: lateFeeGraceOf(k),
        lateFeeDue: myLate.lateFeeDue, lateFeeCount: myLate.lateFeeCount,
        totalToPay: money(Math.max(0,
          Number(sm.due_to_date_total) - Number(sm.paid_total)) + myLate.lateFeeDue),
      },
    });
  }

  // ---- Committee detail / update / delete ----
  const kMatch = path.match(/^\/kamytis\/([0-9a-f-]{36})$/i);
  if (kMatch && method === 'GET') {
    const k = await kamytiById(kMatch[1]);
    if (k.owner_id === user.id) {
      return json(req, await kamytiDetail(k, { role: 'host', params: url.searchParams }));
    }
    const mine = await myJoinedMember(k.id, user.id);
    if (!mine) throw err('You are not a member of this committee.', 403);
    return json(req, await kamytiDetail(k, {
      role: 'member', myMember: mine, params: url.searchParams,
    }));
  }
  if (kMatch && method === 'PATCH') {
    const k = await ownedKamyti(user.id, kMatch[1]);
    const b = await readBody(req);
    const name = b.name !== undefined ? str(b.name, 100) : k.name;
    const note = b.note !== undefined ? str(b.note, 500) : k.note;
    if (!name) throw err('Name cannot be empty.');
    // Settings/amount/start date are editable only before the committee starts.
    let { collection_freq, collection_day, collection_day2, draw_period, draw_day, draw_day2 } = k;
    let amount = Number(k.amount), startDate = dateStr(k.start_date);
    const settingsTouched = ['collectionFreq', 'collectionDay', 'collectionDay2',
      'drawPeriod', 'drawDay', 'drawDay2',
      'dueDay', 'amount', 'startDate', 'hostFirst', 'turnOrder'].some((f) => b[f] !== undefined);
    let hostFirst = !!k.host_first, turnOrder = k.turn_order || 'listed';
    let turnModeTouched = false;
    // Late fee can be changed any time; it applies going forward to
    // collections that become late after the change (already waived /
    // collected fees stay resolved).
    const lateFeeSettings = parseSettings(b, k);
    if (settingsTouched) {
      if (isStarted(k)) throw err('Settings cannot be changed after the committee has started.', 403);
      const s = parseSettings(b, k);
      collection_freq = s.collectionFreq; collection_day = s.collectionDay;
      collection_day2 = s.collectionDay2;
      draw_period = s.drawPeriod; draw_day = s.drawDay; draw_day2 = s.drawDay2;
      if (b.amount !== undefined) {
        amount = money(b.amount);
        if (!Number.isFinite(amount) || amount <= 0) throw err('Enter a valid amount per share.');
      }
      if (b.startDate !== undefined) {
        startDate = str(b.startDate, 10);
        if (!/^\d{4}-\d{2}-\d{2}$/.test(startDate)) throw err('Choose a start date.');
      }
      if (b.hostFirst !== undefined || b.turnOrder !== undefined) {
        turnOrder = turnModeOf(b, k);
        turnModeTouched = true;
        hostFirst = turnOrder === 'host_first';
        if (hostFirst) {
          const hostMember = await q`SELECT id FROM kamyti_members
            WHERE kamyti_id = ${k.id} AND user_id = ${user.id} AND status = 'joined'`;
          if (!hostMember.length) {
            throw err('Host-first turns need the host to also be a member.');
          }
        }
      }
    }
    let status = k.status;
    let endedAt = k.ended_at || null, deleteAfter = k.delete_after || null;
    if (b.status !== undefined && b.status !== k.status) {
      if (!['open', 'active', 'completed', 'archived'].includes(b.status)) {
        throw err('Invalid status.');
      }
      if (b.status === 'active' && k.status === 'open') {
        throw err('Use start to begin the committee.');
      }
      if (b.status === 'open' && isStarted(k)) {
        throw err('A started committee cannot go back to open.');
      }
      status = b.status;
      if (status === 'completed') {
        endedAt = new Date().toISOString();
        deleteAfter = new Date(Date.now() + 10 * 24 * 3600 * 1000).toISOString();
      } else if (status === 'active') {
        endedAt = null; deleteAfter = null;
      }
    }
    await q`UPDATE kamytis SET name = ${name}, note = ${note}, status = ${status},
      amount = ${amount}, start_date = ${startDate}, due_day = ${collection_day},
      collection_freq = ${collection_freq}, collection_day = ${collection_day},
      collection_day2 = ${collection_day2},
      draw_period = ${draw_period}, draw_day = ${draw_day}, draw_day2 = ${draw_day2},
      host_first = ${hostFirst}, turn_order = ${turnOrder},
      late_fee_amount = ${lateFeeSettings.lateFeeAmount},
      late_fee_grace_days = ${lateFeeSettings.lateFeeGraceDays},
      ended_at = ${endedAt}, delete_after = ${deleteAfter}
      WHERE id = ${k.id}`;
    // A new turn rule needs a new planned order; clearing it lets the
    // detail response below regenerate it under the new rule.
    if (turnModeTouched && status === 'open') {
      await q`UPDATE kamytis SET planned_turns = NULL WHERE id = ${k.id}`;
    }
    await logActivity(k.id, status === 'completed' && k.status !== 'completed' ? 'completed' : 'updated',
      `Status: ${status}`);
    if (status === 'completed' && k.status !== 'completed') {
      await notifyCommitteeMembers(k.id, user.id, 'committee_completed',
        'Committee completed 🎉',
        `${name} has been marked completed by the host. Records delete in 10 days.`);
    }
    return json(req, await kamytiDetail(await ownedKamyti(user.id, k.id), { role: 'host' }));
  }
  if (kMatch && method === 'DELETE') {
    const k = await ownedKamyti(user.id, kMatch[1]);
    // Notify before deleting; kamyti_id is SET NULL on delete so the
    // notification itself survives in members' inboxes.
    await notifyCommitteeMembers(k.id, user.id, 'committee_deleted',
      'Committee deleted',
      `${user.name} deleted the committee ${k.name}.`);
    await q`DELETE FROM kamytis WHERE id = ${k.id}`;
    return json(req, { ok: true });
  }

  const shareToggle = path.match(/^\/kamytis\/([0-9a-f-]{36})\/share$/i);
  if (shareToggle && method === 'POST') {
    const k = await ownedKamyti(user.id, shareToggle[1]);
    const b = await readBody(req);
    const token = b.enabled ? newToken() : null;
    await q`UPDATE kamytis SET share_token = ${token} WHERE id = ${k.id}`;
    await logActivity(k.id, token ? 'share_enabled' : 'share_disabled', '');
    return json(req, { shareToken: token });
  }

  // ---- Removal after start: settlement, member approval ----
  const settlementMatch = path.match(/^\/members\/([0-9a-f-]{36})\/settlement$/i);
  const removalMatch = path.match(/^\/members\/([0-9a-f-]{36})\/removal$/i);
  if ((settlementMatch && method === 'GET') || (removalMatch && method === 'POST')) {
    const memberId = (settlementMatch || removalMatch)[1];
    const rows = await q`
      SELECT m.*, k.status AS kamyti_status, k.owner_id FROM kamyti_members m
      JOIN kamytis k ON k.id = m.kamyti_id
      WHERE m.id = ${memberId} AND k.owner_id = ${user.id}`;
    if (!rows.length) throw err('Member not found.', 404);
    const m = rows[0];
    if (settlementMatch) return json(req, { settlement: await computeSettlement(m) });
    if (m.user_id && m.user_id === user.id) throw err('The host cannot remove themselves.');
    if (m.status === 'removed') throw err('This member has already been removed.');
    if (!['manual', 'joined'].includes(m.status)) {
      throw err('Only participating members need removal settlement.');
    }
    if (m.kamyti_status === 'open') {
      throw err('Committee has not started. Remove the member directly instead.');
    }
    if (m.kamyti_status !== 'active') {
      throw err('Members can only be removed from a running committee.');
    }
    const settlement = await computeSettlement(m);
    const b = await readBody(req);
    if (settlement.net !== 0 && !b.settlementConfirmed) {
      return json(req, {
        error: settlement.direction === 'host_refunds_member'
          ? 'Give back the recorded payments first, then confirm settlement.'
          : 'The member must give back the remaining amount first; confirm you received it.',
        settlement,
      }, 400);
    }
    if (!m.user_id) {
      // Manual member has no panel to approve from: remove straight away.
      await finalizeRemoval(m, settlement);
      return json(req, { ok: true, removed: true, settlement });
    }
    await q`UPDATE kamyti_members SET removal_status = 'awaiting_member',
        removal_settlement = ${JSON.stringify(settlement)}::jsonb,
        removal_requested_at = now()
      WHERE id = ${m.id}`;
    await logActivity(m.kamyti_id, 'removal_requested',
      `Removal requested for ${m.name}. Paid in ${settlement.paidIn}, payout received ${settlement.payoutReceived}, net ${settlement.net} (${settlement.direction}).`,
      m.id);
    await notify(m.user_id, 'removal_request', 'Removal request',
      `The host requested to remove you from the committee. Please review the settlement and accept or decline.`,
      kamytiUrl(m.kamyti_id), m.kamyti_id);
    return json(req, { ok: true, removed: false, awaitingMember: true, settlement });
  }
  if (path === '/removal-requests' && method === 'GET') {
    const rows = await q`
      SELECT m.id AS member_id, m.removal_settlement, m.removal_requested_at,
        k.id AS kamyti_id, k.name AS kamyti_name, k.committee_code, k.currency,
        host.name AS host_name, host.username AS host_username,
        host.avatar_data AS host_avatar
      FROM kamyti_members m JOIN kamytis k ON k.id = m.kamyti_id
      JOIN kamyti_users host ON host.id = k.owner_id
      WHERE m.user_id = ${user.id} AND m.removal_status = 'awaiting_member'
      ORDER BY m.removal_requested_at DESC`;
    return json(req, {
      requests: rows.map((r) => ({
        memberId: r.member_id, kamytiId: r.kamyti_id, kamytiName: r.kamyti_name,
        committeeCode: r.committee_code, currency: r.currency,
        hostName: r.host_name, hostUsername: r.host_username || null,
        hostAvatar: r.host_avatar || null,
        settlement: r.removal_settlement || null,
        requestedAt: r.removal_requested_at,
      })),
    });
  }
  const removalDecision = path.match(/^\/removal-requests\/([0-9a-f-]{36})\/(accept|reject)$/i);
  if (removalDecision && method === 'POST') {
    const rows = await q`SELECT m.*, k.owner_id, k.name AS kamyti_name
      FROM kamyti_members m JOIN kamytis k ON k.id = m.kamyti_id
      WHERE m.id = ${removalDecision[1]} AND m.user_id = ${user.id}
        AND m.removal_status = 'awaiting_member'`;
    if (!rows.length) throw err('Removal request not found.', 404);
    const m = rows[0];
    if (removalDecision[2] === 'reject') {
      await q`UPDATE kamyti_members SET removal_status = 'rejected' WHERE id = ${m.id}`;
      await logActivity(m.kamyti_id, 'removal_rejected',
        `${m.name} declined the removal request`, m.id);
      await notify(m.owner_id, 'removal_rejected', 'Removal declined',
        `${m.name} declined the removal request in ${m.kamyti_name}.`,
        kamytiUrl(m.kamyti_id), m.kamyti_id);
      return json(req, { ok: true, removed: false, kamytiId: m.kamyti_id });
    }
    const settlement = m.removal_settlement || await computeSettlement(m);
    await finalizeRemoval(m, settlement);
    await notify(m.owner_id, 'removal_accepted', 'Removal accepted',
      `${m.name} accepted removal from ${m.kamyti_name}.`,
      kamytiUrl(m.kamyti_id), m.kamyti_id);
    await notify(user.id, 'member_removed', 'Removed from committee',
      `You have been removed from ${m.kamyti_name}.`,
      'index.html', m.kamyti_id);
    return json(req, { ok: true, removed: true, kamytiId: m.kamyti_id, settlement });
  }

  // ---- Member edit / remove ----
  const memberMatch = path.match(/^\/members\/([0-9a-f-]{36})$/i);
  if (memberMatch && (method === 'PATCH' || method === 'DELETE')) {
    const rows = await q`
      SELECT m.*, k.status AS kamyti_status, k.id AS kid, k.name AS kamyti_name
      FROM kamyti_members m
      JOIN kamytis k ON k.id = m.kamyti_id
      WHERE m.id = ${memberMatch[1]} AND k.owner_id = ${user.id}`;
    if (!rows.length) throw err('Member not found.', 404);
    const m = rows[0];
    if (method === 'DELETE') {
      const removableAfterStart = ['invited', 'expired', 'rejected', 'requested'].includes(m.status);
      if (m.kamyti_status !== 'open' && !removableAfterStart) {
        throw err('Use the removal settlement flow to remove a member after the committee has started', 403);
      }
      await logActivity(m.kid, 'member_removed', `${m.name} removed`, m.id);
      await q`DELETE FROM kamyti_members WHERE id = ${m.id}`;
      if (m.user_id && m.user_id !== user.id) {
        await notify(m.user_id, 'member_removed', 'Removed from committee',
          `The host removed you from ${m.kamyti_name}.`,
          'index.html', m.kid);
      }
      return json(req, { ok: true });
    }
    const b = await readBody(req);
    const name = b.name !== undefined ? str(b.name, 80) : m.name;
    const phone = b.phone !== undefined ? str(b.phone, 30) : m.phone;
    if (!name) throw err('Member name cannot be empty.');
    let shares = m.shares;
    if (b.shares !== undefined) {
      shares = clampInt(b.shares, 1, 10, m.shares);
      if (shares !== m.shares && m.kamyti_status !== 'open') {
        throw err('Shares cannot be changed after the committee has started.', 403);
      }
    }
    await q`UPDATE kamyti_members SET name = ${name}, phone = ${phone}, shares = ${shares}
      WHERE id = ${m.id}`;
    if (m.user_id && m.user_id !== user.id && shares !== m.shares) {
      await notify(m.user_id, 'member_updated', 'Shares updated',
        `Your shares in ${m.kamyti_name} changed from ${m.shares} to ${shares}.`,
        kamytiUrl(m.kid), m.kid);
    }
    return json(req, { member: memberOut({ ...m, name, phone, shares }) });
  }

  // ---- Host marks/edits a payment (edits are allowed but always logged) ----
  const payMatch = path.match(/^\/payments\/([0-9a-f-]{36})$/i);
  if (payMatch && method === 'POST') {
    const rows = await q`
      SELECT p.*, m.name AS member_name, m.user_id AS member_user_id,
        c.cycle_no, k.name AS kamyti_name, k.currency
      FROM kamyti_payments p
      JOIN kamytis k ON k.id = p.kamyti_id
      JOIN kamyti_members m ON m.id = p.member_id
      JOIN kamyti_cycles c ON c.id = p.cycle_id
      WHERE p.id = ${payMatch[1]} AND k.owner_id = ${user.id}`;
    if (!rows.length) throw err('Payment not found.', 404);
    const p = rows[0];
    const b = await readBody(req);
    const paidAmount = money(b.paidAmount);
    if (!Number.isFinite(paidAmount) || paidAmount < 0) throw err('Enter a valid amount.');
    if (paidAmount > Number(p.due_amount)) throw err('Paid amount is more than due for this cycle.');
    const methodUsed = b.method !== undefined ? str(b.method, 40) : p.method;
    const note = b.note !== undefined ? str(b.note, 300) : p.note;
    const wasPaid = paymentStatus(p) === 'paid';
    const isPaid = paidAmount >= Number(p.due_amount) && Number(p.due_amount) > 0;
    const paidAt = isPaid ? (wasPaid && p.paid_at ? p.paid_at : new Date().toISOString()) : null;
    const paidVia = paidAmount > 0 ? 'host' : '';
    await q`UPDATE kamyti_payments SET paid_amount = ${paidAmount}, method = ${methodUsed},
      note = ${note}, paid_at = ${paidAt}, paid_via = ${paidVia} WHERE id = ${p.id}`;
    // Any edit of a paid entry (or a decrease) is permanently in the activity
    // trail and the member's own history, so fake entries stay visible.
    const edited = wasPaid || paidAmount < Number(p.paid_amount);
    const collDate = p.collection_date ? dateStr(p.collection_date) : null;
    await logActivity(p.kamyti_id,
      edited ? 'payment_edited' : isPaid ? 'payment_paid' : 'payment_updated',
      edited
        ? `Host edited ${p.member_name} payment ${collDate || `cycle ${p.cycle_no}`}: ${Number(p.paid_amount)} -> ${paidAmount}`
        : `${p.member_name} — cycle ${p.cycle_no}: ${paidAmount} / ${Number(p.due_amount)}`,
      p.member_id);
    if (p.member_user_id && p.member_user_id !== user.id) {
      await notify(p.member_user_id,
        edited ? 'payment_edited' : isPaid ? 'payment_paid' : 'payment_updated',
        edited ? 'Payment edited' : isPaid ? 'Payment recorded ✅' : 'Payment updated',
        edited
          ? `The host edited your ${p.kamyti_name} payment (${collDate || `cycle ${p.cycle_no}`}): ${fmtMoney(p.currency, p.paid_amount)} → ${fmtMoney(p.currency, paidAmount)}.`
          : `The host recorded ${fmtMoney(p.currency, paidAmount)} for your ${p.kamyti_name} payment (${collDate || `cycle ${p.cycle_no}`}).`,
        kamytiUrl(p.kamyti_id), p.kamyti_id);
    }
    return json(req, {
      payment: paymentOut({
        ...p, paid_amount: paidAmount, method: methodUsed, note,
        paid_at: paidAt, paid_via: paidVia,
      }),
    });
  }

  // ---- Payout: host gives, receiving member confirms ----
  const cycleOut = (c, overrides = {}) => ({
    id: c.id, cycleNo: c.cycle_no, dueDate: dateStr(c.due_date),
    startDate: c.start_date ? dateStr(c.start_date) : dateStr(c.due_date),
    endDate: c.end_date ? dateStr(c.end_date) : dateStr(c.due_date),
    payoutDate: c.payout_date ? dateStr(c.payout_date) : dateStr(c.due_date),
    turnMemberId: c.turn_member_id, turnName: c.turn_name,
    payoutPaid: c.payout_paid, payoutMethod: c.payout_method,
    payoutNote: c.payout_note, payoutAt: c.payout_at,
    payoutStatus: c.payout_status || (c.payout_paid ? 'confirmed' : 'pending'),
    payoutGivenAt: c.payout_given_at || null,
    payoutConfirmedAt: c.payout_confirmed_at || null,
    payQrToken: c.pay_qr_token || null,
    ...overrides,
  });
  const payoutConfirmMatch = path.match(/^\/cycles\/([0-9a-f-]{36})\/payout\/confirm$/i);
  if (payoutConfirmMatch && method === 'POST') {
    const rows = await q`
      SELECT c.*, m.name AS turn_name, m.user_id AS turn_user_id,
        k.status AS kamyti_status, k.owner_id, k.name AS kamyti_name
      FROM kamyti_cycles c
      JOIN kamytis k ON k.id = c.kamyti_id
      JOIN kamyti_members m ON m.id = c.turn_member_id
      WHERE c.id = ${payoutConfirmMatch[1]}`;
    if (!rows.length) throw err('Cycle not found.', 404);
    const c = rows[0];
    const mine = await myJoinedMember(c.kamyti_id, user.id);
    if (!mine || mine.id !== c.turn_member_id) {
      throw err('Only the member receiving this payout can confirm it.', 403);
    }
    if (c.payout_status === 'confirmed') {
      return json(req, {
        ok: true, alreadyConfirmed: true,
        cycle: cycleOut(c, { payQrToken: null }), kamytiStatus: c.kamyti_status,
      });
    }
    if (c.payout_status !== 'given') {
      throw err('The host has not marked this payout as given yet.');
    }
    const confirmedAt = new Date().toISOString();
    await q`UPDATE kamyti_cycles SET payout_status = 'confirmed', payout_paid = true,
      payout_confirmed_at = ${confirmedAt} WHERE id = ${c.id}`;
    await logActivity(c.kamyti_id, 'payout_confirmed',
      `${c.turn_name} confirmed receiving the cycle ${c.cycle_no} pot`, c.turn_member_id);
    if (c.owner_id !== user.id) {
      await notify(c.owner_id, 'payout_confirmed', 'Payout confirmed ✅',
        `${c.turn_name} confirmed receiving the cycle ${c.cycle_no} pot in ${c.kamyti_name}.`,
        kamytiUrl(c.kamyti_id), c.kamyti_id);
    }
    const status = await maybeCompleteCommittee(c.kamyti_id);
    return json(req, {
      ok: true, alreadyConfirmed: false,
      cycle: cycleOut(c, {
        payoutPaid: true, payoutStatus: 'confirmed',
        payoutConfirmedAt: confirmedAt, payQrToken: null,
      }),
      kamytiStatus: status,
    });
  }
  const payoutMatch = path.match(/^\/cycles\/([0-9a-f-]{36})\/payout$/i);
  if (payoutMatch && method === 'POST') {
    const rows = await q`
      SELECT c.*, m.name AS turn_name, m.user_id AS turn_user_id,
        k.status AS kamyti_status, k.owner_id, k.name AS kamyti_name, k.currency
      FROM kamyti_cycles c
      JOIN kamytis k ON k.id = c.kamyti_id
      JOIN kamyti_members m ON m.id = c.turn_member_id
      WHERE c.id = ${payoutMatch[1]} AND k.owner_id = ${user.id}`;
    if (!rows.length) throw err('Cycle not found.', 404);
    const c = rows[0];
    const b = await readBody(req);
    const paid = !!b.paid;
    const methodUsed = str(b.method, 40), note = str(b.note, 300);
    const currentStatus = c.payout_status || (c.payout_paid ? 'confirmed' : 'pending');
    if (!paid && currentStatus === 'confirmed') {
      throw err('Confirmed payout cannot be changed', 403);
    }
    if (paid && currentStatus === 'pending') {
      // Payout stays disabled until the whole pool for this cycle is in.
      const pool = await q`SELECT COALESCE(SUM(due_amount),0) AS expected,
          COALESCE(SUM(paid_amount),0) AS collected,
          COUNT(*) FILTER (WHERE paid_amount < due_amount)::int AS missing_count
        FROM kamyti_payments WHERE cycle_id = ${c.id}`;
      const expected = money(pool[0].expected), collected = money(pool[0].collected);
      if (pool[0].missing_count > 0 || collected < expected) {
        return json(req, {
          error: 'Payout cannot be marked until the full pool is collected',
          collected, expected, missingCount: pool[0].missing_count,
        }, 403);
      }
    }
    let payoutStatus, payoutAt, givenAt, confirmedAt;
    if (paid) {
      // Manual members and the host-as-member cannot confirm in-app, so the
      // host marking it given confirms it straight away.
      const selfConfirm = !c.turn_user_id || c.turn_user_id === user.id;
      payoutStatus = currentStatus === 'confirmed' ? 'confirmed'
        : selfConfirm ? 'confirmed' : 'given';
      payoutAt = c.payout_at || new Date().toISOString();
      givenAt = c.payout_given_at || payoutAt;
      confirmedAt = payoutStatus === 'confirmed'
        ? (c.payout_confirmed_at || payoutAt) : null;
    } else {
      payoutStatus = 'pending'; payoutAt = null; givenAt = null; confirmedAt = null;
    }
    await q`UPDATE kamyti_cycles SET payout_paid = ${paid}, payout_method = ${methodUsed},
      payout_note = ${note}, payout_at = ${payoutAt}, payout_status = ${payoutStatus},
      payout_given_at = ${givenAt}, payout_confirmed_at = ${confirmedAt}
      WHERE id = ${c.id}`;
    await logActivity(c.kamyti_id, paid ? 'payout_paid' : 'payout_undone',
      paid && payoutStatus === 'given'
        ? `Cycle ${c.cycle_no} pot given to ${c.turn_name} — awaiting confirmation`
        : `Cycle ${c.cycle_no} pot to ${c.turn_name}`, c.turn_member_id);
    if (c.turn_user_id && c.turn_user_id !== user.id
      && currentStatus !== payoutStatus) {
      if (paid && payoutStatus === 'given') {
        await notify(c.turn_user_id, 'payout_given', 'Payout given 🎉',
          `The host marked your cycle ${c.cycle_no} pot in ${c.kamyti_name} as given. Please confirm you received it.`,
          kamytiUrl(c.kamyti_id), c.kamyti_id);
      } else if (!paid) {
        await notify(c.turn_user_id, 'payout_undone', 'Payout updated',
          `The host un-marked your cycle ${c.cycle_no} payout in ${c.kamyti_name}.`,
          kamytiUrl(c.kamyti_id), c.kamyti_id);
      }
    }
    let status = c.kamyti_status;
    if (paid) {
      status = await maybeCompleteCommittee(c.kamyti_id);
    } else if (status === 'completed') {
      await q`UPDATE kamytis SET status = 'active', ended_at = NULL, delete_after = NULL
        WHERE id = ${c.kamyti_id}`;
      status = 'active';
    }
    return json(req, {
      cycle: cycleOut(c, {
        payoutPaid: paid, payoutMethod: methodUsed, payoutNote: note, payoutAt,
        payoutStatus, payoutGivenAt: givenAt, payoutConfirmedAt: confirmedAt,
      }),
      kamytiStatus: status,
    });
  }

  // ---- Late fee: host waives or marks collected (v13) ----
  const lateFeeMatch = path.match(
    /^\/kamytis\/([0-9a-f-]{36})\/members\/([0-9a-f-]{36})\/late-fee\/(waive|pay)$/i);
  if (lateFeeMatch && method === 'POST') {
    const k = await ownedKamyti(user.id, lateFeeMatch[1]);
    const kind = lateFeeMatch[3] === 'waive' ? 'waived' : 'paid';
    const memberRows = await q`SELECT * FROM kamyti_members
      WHERE id = ${lateFeeMatch[2]} AND kamyti_id = ${k.id}`;
    if (!memberRows.length) throw err('Member not found.', 404);
    const member = memberRows[0];
    if (!lateFeeAmountOf(k)) throw err('No late fee is set for this committee.');
    const payRows = await q`SELECT * FROM kamyti_payments
      WHERE kamyti_id = ${k.id} AND member_id = ${member.id}`;
    const late = lateFeeSummary(k, payRows, await resolvedLateFeeIds(k.id));
    if (!late.lateFeeCount) {
      return json(req, { ok: true, kind, amount: 0, count: 0 });
    }
    for (const paymentId of late.latePaymentIds) {
      await q`INSERT INTO kamyti_late_fee_waivers
          (id, kamyti_id, member_id, payment_id, kind, amount)
        VALUES (${randomUUID()}, ${k.id}, ${member.id}, ${paymentId},
          ${kind}, ${lateFeeAmountOf(k)})
        ON CONFLICT (payment_id) DO NOTHING`;
    }
    await logActivity(k.id,
      kind === 'waived' ? 'late_fee_waived' : 'late_fee_paid',
      kind === 'waived'
        ? `Host waived ${member.name}'s late fee ${fmtMoney(k.currency, late.lateFeeDue)} (${late.lateFeeCount} late collection${late.lateFeeCount === 1 ? '' : 's'})`
        : `${member.name} paid late fee ${fmtMoney(k.currency, late.lateFeeDue)} (${late.lateFeeCount} late collection${late.lateFeeCount === 1 ? '' : 's'})`,
      member.id);
    if (member.user_id && member.user_id !== user.id) {
      await notify(member.user_id,
        kind === 'waived' ? 'late_fee_waived' : 'late_fee_paid',
        kind === 'waived' ? 'Late fee waived 🎉' : 'Late fee recorded ✅',
        kind === 'waived'
          ? `The host waived your ${fmtMoney(k.currency, late.lateFeeDue)} late fee in ${k.name}.`
          : `The host recorded your ${fmtMoney(k.currency, late.lateFeeDue)} late fee payment in ${k.name}.`,
        kamytiUrl(k.id), k.id);
    }
    return json(req, { ok: true, kind, amount: late.lateFeeDue, count: late.lateFeeCount });
  }

  // ---- Turn swaps (v13) ----
  const swapCreateMatch = path.match(/^\/kamytis\/([0-9a-f-]{36})\/turn-swaps$/i);
  if (swapCreateMatch && method === 'POST') {
    const k = await kamytiById(swapCreateMatch[1]);
    if (!['open', 'active'].includes(k.status)) {
      throw err('Turns can only be swapped in an open or running committee.');
    }
    const isHostUser = k.owner_id === user.id;
    const mine = await myJoinedMember(k.id, user.id);
    if (!isHostUser && !mine) {
      throw err('You are not a member of this committee.', 403);
    }
    const b = await readBody(req);
    const members = await participatingMembers(k.id);
    const memberById = new Map(members.map((m) => [m.id, m]));
    // Resolve the two turns (cycle numbers when started, planned
    // positions before start).
    let turns; // [{turn, memberId, cycleId}]
    if (k.status === 'open') {
      const ids = await ensurePlannedTurns(k, members);
      turns = ids.map((memberId, i) => ({ turn: i + 1, memberId, cycleId: null }));
    } else {
      const cycles = await q`SELECT * FROM kamyti_cycles
        WHERE kamyti_id = ${k.id} ORDER BY cycle_no`;
      turns = cycles.map((c) => ({
        turn: c.cycle_no, memberId: c.turn_member_id, cycleId: c.id,
        payoutStatus: c.payout_status || 'pending',
      }));
    }
    const findTurn = (turnNo, cycleId) => turns.find((t) => cycleId
      ? t.cycleId === cycleId : t.turn === clampInt(turnNo, 1, 100000, -1));
    const from = findTurn(b.fromTurn, b.fromCycleId);
    const to = findTurn(b.toTurn, b.toCycleId);
    if (!from || !to) throw err('Choose two valid turns to swap.');
    if (from.turn === to.turn) throw err('Choose two different turns.');
    const fromMember = memberById.get(from.memberId);
    const toMember = memberById.get(to.memberId);
    if (!fromMember || !toMember) throw err('Turn member not found.', 404);
    if (fromMember.id === toMember.id) {
      throw err('You cannot swap turns with yourself.');
    }
    if (from.payoutStatus && from.payoutStatus !== 'pending'
      || to.payoutStatus && to.payoutStatus !== 'pending') {
      throw err('A payout has already been given for one of these turns, so they cannot be swapped.');
    }
    // Requester must own the from-turn, unless they are the host
    // (host can arrange swaps for manual members too).
    if (!isHostUser && (!mine || mine.id !== fromMember.id)) {
      throw err('You can only request a swap for your own turn.', 403);
    }
    const pending = await q`SELECT id FROM kamyti_turn_swaps
      WHERE kamyti_id = ${k.id} AND status = 'pending'
        AND (from_member_id IN (${fromMember.id}, ${toMember.id})
          OR to_member_id IN (${fromMember.id}, ${toMember.id}))`;
    if (pending.length) {
      throw err('One of these members already has a pending turn swap request.');
    }
    const hostIsParty = isHostUser
      || fromMember.user_id === k.owner_id
      || toMember.user_id === k.owner_id;
    // Manual target (no account): the host decides for them. If the
    // host is also the requester/party that decision is already made.
    const targetStatus = !toMember.user_id || toMember.user_id === user.id
      ? (isHostUser ? 'accepted' : 'pending')
      : 'pending';
    const hostStatus = hostIsParty ? 'approved' : 'pending';
    const swapId = randomUUID();
    await q`INSERT INTO kamyti_turn_swaps
        (id, kamyti_id, from_member_id, to_member_id, from_cycle_id,
         to_cycle_id, from_turn, to_turn, requested_by_user_id,
         status, target_status, host_status)
      VALUES (${swapId}, ${k.id}, ${fromMember.id}, ${toMember.id},
        ${from.cycleId}, ${to.cycleId}, ${from.turn}, ${to.turn},
        ${user.id}, 'pending', ${targetStatus}, ${hostStatus})`;
    const swRows = await q`SELECT * FROM kamyti_turn_swaps WHERE id = ${swapId}`;
    const sw = swRows[0];
    await logActivity(k.id, 'turn_swap_requested',
      `${fromMember.name} requested to swap turn ${from.turn} with ${toMember.name}'s turn ${to.turn}`,
      fromMember.id);
    const done = await finishTurnSwapIfReady(sw, k);
    if (!done) {
      if (toMember.user_id && toMember.user_id !== user.id) {
        await notify(toMember.user_id, 'turn_swap_request',
          'Turn swap request 🔁',
          `${fromMember.name} wants to swap their turn ${from.turn} with your turn ${to.turn} in ${k.name}.`,
          kamytiUrl(k.id), k.id);
      }
      if (!hostIsParty) {
        await notify(k.owner_id, 'turn_swap_request',
          'Turn swap needs your approval 🔁',
          `${fromMember.name} (turn ${from.turn}) wants to swap with ${toMember.name} (turn ${to.turn}) in ${k.name}.`,
          kamytiUrl(k.id), k.id);
      }
    }
    const fresh = await q`SELECT s.*, fm.name AS from_name, tm.name AS to_name,
        fm.user_id AS from_user_id, tm.user_id AS to_user_id
      FROM kamyti_turn_swaps s
      JOIN kamyti_members fm ON fm.id = s.from_member_id
      JOIN kamyti_members tm ON tm.id = s.to_member_id
      WHERE s.id = ${swapId}`;
    return json(req, { ok: true, swapped: done, swap: turnSwapOut(fresh[0], k) }, 201);
  }
  if (path === '/turn-swaps' && method === 'GET') {
    const rows = await q`SELECT s.*, fm.name AS from_name, tm.name AS to_name,
        fm.user_id AS from_user_id, tm.user_id AS to_user_id,
        k.name AS kamyti_name, k.committee_code, k.currency, k.owner_id
      FROM kamyti_turn_swaps s
      JOIN kamytis k ON k.id = s.kamyti_id
      JOIN kamyti_members fm ON fm.id = s.from_member_id
      JOIN kamyti_members tm ON tm.id = s.to_member_id
      WHERE s.status = 'pending'
        AND (s.requested_by_user_id = ${user.id}
          OR fm.user_id = ${user.id} OR tm.user_id = ${user.id}
          OR k.owner_id = ${user.id})
      ORDER BY s.created_at DESC`;
    return json(req, { swaps: rows.map((r) => turnSwapOut(r)) });
  }
  const swapActionMatch = path.match(
    /^\/turn-swaps\/([0-9a-f-]{36})\/(accept|reject|cancel|host-approve|host-reject)$/i);
  if (swapActionMatch && method === 'POST') {
    const rows = await q`SELECT s.*, fm.name AS from_name, tm.name AS to_name,
        fm.user_id AS from_user_id, tm.user_id AS to_user_id,
        k.name AS kamyti_name, k.committee_code, k.currency, k.owner_id
      FROM kamyti_turn_swaps s
      JOIN kamytis k ON k.id = s.kamyti_id
      JOIN kamyti_members fm ON fm.id = s.from_member_id
      JOIN kamyti_members tm ON tm.id = s.to_member_id
      WHERE s.id = ${swapActionMatch[1]}`;
    if (!rows.length) throw err('Turn swap request not found.', 404);
    const sw = rows[0];
    if (sw.status !== 'pending') {
      throw err('This turn swap request is no longer pending.');
    }
    const k = await kamytiById(sw.kamyti_id);
    const action = swapActionMatch[2];
    const isHostUser = k.owner_id === user.id;
    const isTarget = sw.to_user_id === user.id
      || (!sw.to_user_id && isHostUser);
    const notifySwap = async (type, title, body) => {
      for (const uid of new Set(
        [sw.from_user_id, sw.to_user_id, k.owner_id].filter(Boolean))) {
        if (uid !== user.id) {
          await notify(uid, type, title, body, kamytiUrl(k.id), k.id);
        }
      }
    };
    if (action === 'cancel') {
      if (sw.requested_by_user_id !== user.id && !isHostUser) {
        throw err('Only the requester can cancel this swap.', 403);
      }
      await q`UPDATE kamyti_turn_swaps SET status = 'cancelled',
        updated_at = now() WHERE id = ${sw.id}`;
      await logActivity(k.id, 'turn_swap_cancelled',
        `${sw.from_name}'s turn swap request with ${sw.to_name} was cancelled`,
        sw.from_member_id);
      await notifySwap('turn_swap_cancelled', 'Turn swap cancelled',
        `The turn swap request between ${sw.from_name} and ${sw.to_name} in ${k.name} was cancelled.`);
      return json(req, { ok: true, status: 'cancelled' });
    }
    if (action === 'reject' || action === 'host-reject') {
      const allowed = action === 'reject' ? isTarget : isHostUser;
      if (!allowed) throw err('You cannot reject this swap.', 403);
      await q`UPDATE kamyti_turn_swaps SET status = 'rejected',
        target_status = ${action === 'reject' ? 'rejected' : sw.target_status},
        host_status = ${action === 'host-reject' ? 'rejected' : sw.host_status},
        updated_at = now() WHERE id = ${sw.id}`;
      await logActivity(k.id, 'turn_swap_rejected',
        `${sw.from_name}'s turn swap request with ${sw.to_name} was rejected`,
        sw.from_member_id);
      await notifySwap('turn_swap_rejected', 'Turn swap rejected',
        `The turn swap request between ${sw.from_name} and ${sw.to_name} in ${k.name} was rejected.`);
      return json(req, { ok: true, status: 'rejected' });
    }
    // accept / host-approve
    if (action === 'accept') {
      if (!isTarget) throw err('Only the member being asked can accept this swap.', 403);
      await q`UPDATE kamyti_turn_swaps SET target_status = 'accepted',
        updated_at = now() WHERE id = ${sw.id}`;
      sw.target_status = 'accepted';
    } else {
      if (!isHostUser) throw err('Only the host can approve this swap.', 403);
      await q`UPDATE kamyti_turn_swaps SET host_status = 'approved',
        updated_at = now() WHERE id = ${sw.id}`;
      sw.host_status = 'approved';
    }
    const done = await finishTurnSwapIfReady(sw, k);
    if (!done) {
      await notifySwap('turn_swap_request', 'Turn swap update 🔁',
        `The turn swap between ${sw.from_name} (turn ${sw.from_turn}) and ${sw.to_name} (turn ${sw.to_turn}) in ${k.name} is waiting for ${sw.target_status === 'pending' ? sw.to_name : 'the host'}.`);
    }
    const fresh = await q`SELECT s.*, fm.name AS from_name, tm.name AS to_name,
        fm.user_id AS from_user_id, tm.user_id AS to_user_id
      FROM kamyti_turn_swaps s
      JOIN kamyti_members fm ON fm.id = s.from_member_id
      JOIN kamyti_members tm ON tm.id = s.to_member_id
      WHERE s.id = ${sw.id}`;
    return json(req, {
      ok: true, swapped: done,
      status: done ? 'accepted' : 'pending',
      swap: turnSwapOut(fresh[0], k),
    });
  }

  // ---- Admin panel (v13) ----
  if (path.startsWith('/admin/')) {
    requireAdmin(user);
    if (path === '/admin/overview' && method === 'GET') {
      const rows = await q`SELECT
        (SELECT COUNT(*)::int FROM kamyti_users) AS users,
        (SELECT COUNT(*)::int FROM kamyti_users WHERE blocked) AS blocked_users,
        (SELECT COUNT(*)::int FROM kamyti_users WHERE is_admin) AS admins,
        (SELECT COUNT(*)::int FROM kamytis) AS committees,
        (SELECT COUNT(*)::int FROM kamytis WHERE status = 'open') AS open_committees,
        (SELECT COUNT(*)::int FROM kamytis WHERE status = 'active') AS active_committees,
        (SELECT COUNT(*)::int FROM kamytis WHERE status = 'completed') AS completed_committees,
        (SELECT COUNT(*)::int FROM kamyti_members
          WHERE status IN ('manual', 'joined')) AS members,
        (SELECT COALESCE(SUM(paid_amount),0) FROM kamyti_payments) AS collected,
        (SELECT COALESCE(SUM(due_amount),0) FROM kamyti_payments) AS expected,
        (SELECT COUNT(*)::int FROM kamyti_notifications) AS notifications,
        (SELECT COUNT(*)::int FROM kamyti_push_subscriptions) AS push_subscriptions`;
      const r = rows[0];
      return json(req, {
        overview: {
          users: r.users, blockedUsers: r.blocked_users, admins: r.admins,
          committees: r.committees, openCommittees: r.open_committees,
          activeCommittees: r.active_committees,
          completedCommittees: r.completed_committees,
          members: r.members, totalCollected: money(r.collected),
          totalExpected: money(r.expected),
          notifications: r.notifications,
          pushSubscriptions: r.push_subscriptions,
        },
      });
    }
    if (path === '/admin/users' && method === 'GET') {
      const rows = await q`SELECT u.id, u.name, u.username, u.email,
          u.is_admin, u.blocked, u.created_at,
          (SELECT COUNT(*)::int FROM kamytis k WHERE k.owner_id = u.id) AS hosted,
          (SELECT COUNT(DISTINCT m.kamyti_id)::int FROM kamyti_members m
            WHERE m.user_id = u.id AND m.status = 'joined') AS joined
        FROM kamyti_users u ORDER BY u.created_at`;
      return json(req, {
        users: rows.map((u) => ({
          id: u.id, name: u.name, username: u.username || null,
          email: u.email, isAdmin: !!u.is_admin, is_admin: !!u.is_admin,
          blocked: !!u.blocked, joinedAt: u.created_at,
          hostedCount: u.hosted, joinedCount: u.joined,
          isMe: u.id === user.id,
        })),
      });
    }
    const adminUserMatch = path.match(
      /^\/admin\/users\/([0-9a-f-]{36})\/(block|unblock|admin)$/i);
    if (adminUserMatch && method === 'POST') {
      const targetId = adminUserMatch[1];
      const action = adminUserMatch[2];
      const rows = await q`SELECT id, name, username, is_admin, blocked
        FROM kamyti_users WHERE id = ${targetId}`;
      if (!rows.length) throw err('User not found.', 404);
      const target = rows[0];
      if (action === 'block' || action === 'unblock') {
        if (targetId === user.id) throw err('You cannot block yourself.');
        const blocked = action === 'block';
        await q`UPDATE kamyti_users SET blocked = ${blocked} WHERE id = ${targetId}`;
        if (blocked) {
          await q`DELETE FROM kamyti_sessions WHERE user_id = ${targetId}`;
        }
        return json(req, { ok: true, userId: targetId, blocked });
      }
      // admin toggle
      const b = await readBody(req);
      const makeAdmin = b.isAdmin !== undefined ? !!b.isAdmin : !target.is_admin;
      if (!makeAdmin && targetId === user.id) {
        throw err('You cannot remove your own admin access.');
      }
      await q`UPDATE kamyti_users SET is_admin = ${makeAdmin} WHERE id = ${targetId}`;
      return json(req, { ok: true, userId: targetId, isAdmin: makeAdmin });
    }
    const adminUserDelete = path.match(/^\/admin\/users\/([0-9a-f-]{36})$/i);
    if (adminUserDelete && method === 'DELETE') {
      const targetId = adminUserDelete[1];
      if (targetId === user.id) throw err('You cannot delete yourself.');
      const rows = await q`SELECT id, name FROM kamyti_users WHERE id = ${targetId}`;
      if (!rows.length) throw err('User not found.', 404);
      // Committees they host go too (FK cascades clear members, cycles,
      // payments, activity, swaps, waivers); then the user row cascades
      // sessions/friends/notifications/push subs/auto-accept, and their
      // member rows in other committees lose the account link.
      const hosted = await q`DELETE FROM kamytis WHERE owner_id = ${targetId}
        RETURNING id`;
      await q`DELETE FROM kamyti_users WHERE id = ${targetId}`;
      return json(req, { ok: true, deletedCommittees: hosted.length });
    }
    if (path === '/admin/kamytis' && method === 'GET') {
      const rows = await q`SELECT k.id, k.name, k.committee_code, k.status,
          k.amount, k.currency, k.created_at, k.late_fee_amount,
          host.username AS host_username, host.name AS host_name,
          (SELECT COUNT(*)::int FROM kamyti_members m
            WHERE m.kamyti_id = k.id AND m.status IN ('manual', 'joined')) AS members,
          (SELECT COALESCE(SUM(paid_amount),0) FROM kamyti_payments p
            WHERE p.kamyti_id = k.id) AS collected,
          (SELECT COALESCE(SUM(due_amount),0) FROM kamyti_payments p
            WHERE p.kamyti_id = k.id) AS expected
        FROM kamytis k JOIN kamyti_users host ON host.id = k.owner_id
        ORDER BY k.created_at DESC`;
      return json(req, {
        kamytis: rows.map((k) => ({
          id: k.id, name: k.name, committeeCode: k.committee_code || null,
          status: k.status, amount: Number(k.amount), currency: k.currency,
          hostUsername: k.host_username || null, hostName: k.host_name,
          memberCount: k.members, collected: money(k.collected),
          expected: money(k.expected),
          lateFeeAmount: Number(k.late_fee_amount || 0),
          createdAt: k.created_at,
        })),
      });
    }
    const adminKamytiDelete = path.match(/^\/admin\/kamytis\/([0-9a-f-]{36})$/i);
    if (adminKamytiDelete && method === 'DELETE') {
      const rows = await q`SELECT id, name, owner_id FROM kamytis
        WHERE id = ${adminKamytiDelete[1]}`;
      if (!rows.length) throw err('Committee not found.', 404);
      await notifyCommitteeMembers(rows[0].id, user.id, 'committee_deleted',
        'Committee deleted',
        `The committee ${rows[0].name} was deleted by the admin.`);
      await q`DELETE FROM kamytis WHERE id = ${rows[0].id}`;
      return json(req, { ok: true });
    }
    throw err('Not found.', 404);
  }

  throw err('Not found.', 404);
}

export default {
  async fetch(req) {
    try {
      return await handle(req);
    } catch (e) {
      const status = e.status || 500;
      if (status >= 500) console.error('kamyti-api error:', e.message);
      return json(req, {
        error: status >= 500 ? 'Something went wrong. Please try again.' : e.message,
        ...(status < 500 && e.code ? { code: e.code } : {}),
      }, status);
    }
  },
};
