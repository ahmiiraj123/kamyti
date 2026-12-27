// Kamyti API — Neon Function. DATABASE_URL is injected by Neon.
// Digital kamyti (committee / kameti): rotating savings groups.
import { neon } from '@neondatabase/serverless';
import { randomBytes, randomUUID, scrypt, timingSafeEqual, createHash } from 'node:crypto';
import { promisify } from 'node:util';

const VERSION = 'kamyti-api-v1';
const ALLOWED_ORIGINS = new Set([
  'https://ahmiiraj123.github.io',
  'http://localhost:8000', 'http://localhost:5173', 'http://127.0.0.1:8000', 'http://127.0.0.1:5173',
]);
const kdf = promisify(scrypt);
const sha = (t) => createHash('sha256').update(String(t)).digest('hex');
const err = (message, status = 400) => Object.assign(new Error(message), { status });
const str = (v, max) => (typeof v === 'string' ? v.trim().slice(0, max) : '');
const money = (v) => Math.round(Number(v) * 100) / 100;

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
      await q`CREATE INDEX IF NOT EXISTS idx_kamytis_owner ON kamytis(owner_id)`;
      await q`CREATE INDEX IF NOT EXISTS idx_payments_kamyti ON kamyti_payments(kamyti_id)`;
      await q`CREATE INDEX IF NOT EXISTS idx_cycles_kamyti ON kamyti_cycles(kamyti_id)`;
    })().catch((e) => { schemaReady = undefined; throw e; });
  }
  return schemaReady;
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

async function requireUser(req) {
  const auth = req.headers.get('authorization') || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
  if (!token) throw err('Please sign in.', 401);
  const rows = await sql()`
    SELECT u.id, u.name, u.email FROM kamyti_sessions s
    JOIN kamyti_users u ON u.id = s.user_id
    WHERE s.token_hash = ${sha(token)} AND s.expires_at > now()`;
  if (!rows.length) throw err('Session expired. Please sign in again.', 401);
  return rows[0];
}

const dateStr = (d) => (d instanceof Date ? d.toISOString().slice(0, 10) : String(d).slice(0, 10));
function addMonths(dateISO, months, dueDay) {
  const [y, m] = dateISO.split('-').map(Number);
  const total = (y * 12 + (m - 1)) + months;
  const yy = Math.floor(total / 12), mm = (total % 12) + 1;
  const lastDay = new Date(Date.UTC(yy, mm, 0)).getUTCDate();
  const dd = Math.min(Math.max(dueDay || 1, 1), lastDay);
  return `${yy}-${String(mm).padStart(2, '0')}-${String(dd).padStart(2, '0')}`;
}

async function logActivity(kamytiId, action, detail) {
  await sql()`INSERT INTO kamyti_activity (id, kamyti_id, action, detail)
    VALUES (${randomUUID()}, ${kamytiId}, ${action}, ${detail || ''})`;
}

async function ownedKamyti(userId, id) {
  const rows = await sql()`SELECT * FROM kamytis WHERE id = ${id} AND owner_id = ${userId}`;
  if (!rows.length) throw err('Kamyti not found.', 404);
  return rows[0];
}

async function kamytiDetail(k, { hidePhones = false, hideShare = false } = {}) {
  const q = sql();
  const [members, cycles, payments, activity] = await Promise.all([
    q`SELECT * FROM kamyti_members WHERE kamyti_id = ${k.id} ORDER BY sort_order, name`,
    q`SELECT c.*, m.name AS turn_name FROM kamyti_cycles c
      JOIN kamyti_members m ON m.id = c.turn_member_id
      WHERE c.kamyti_id = ${k.id} ORDER BY c.cycle_no`,
    q`SELECT * FROM kamyti_payments WHERE kamyti_id = ${k.id}`,
    q`SELECT * FROM kamyti_activity WHERE kamyti_id = ${k.id} ORDER BY created_at DESC LIMIT 100`,
  ]);
  const totalShares = members.reduce((s, m) => s + m.shares, 0);
  const amount = Number(k.amount);
  return {
    kamyti: {
      id: k.id, name: k.name, currency: k.currency, amount,
      totalShares, pot: money(amount * totalShares),
      startDate: dateStr(k.start_date), dueDay: k.due_day, note: k.note,
      status: k.status, shareToken: hideShare ? null : k.share_token,
      createdAt: k.created_at,
    },
    members: members.map((m) => ({
      id: m.id, name: m.name, phone: hidePhones ? '' : m.phone,
      shares: m.shares, sortOrder: m.sort_order,
    })),
    cycles: cycles.map((c) => ({
      id: c.id, cycleNo: c.cycle_no, dueDate: dateStr(c.due_date),
      turnMemberId: c.turn_member_id, turnName: c.turn_name,
      payoutPaid: c.payout_paid, payoutMethod: c.payout_method,
      payoutNote: c.payout_note, payoutAt: c.payout_at,
    })),
    payments: payments.map((p) => ({
      id: p.id, cycleId: p.cycle_id, memberId: p.member_id,
      dueAmount: Number(p.due_amount), paidAmount: Number(p.paid_amount),
      method: p.method, note: p.note, paidAt: p.paid_at,
    })),
    activity: activity.map((a) => ({
      id: a.id, action: a.action, detail: a.detail, createdAt: a.created_at,
    })),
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

async function readBody(req) {
  const text = await req.text();
  if (text.length > 65536) throw err('Request too large.', 413);
  if (!text) return {};
  try { return JSON.parse(text); } catch { throw err('Invalid request.'); }
}

const CURRENCIES = new Set(['GBP', 'PKR', 'USD', 'EUR', 'AED', 'SAR', 'CAD', 'AUD', 'INR', 'BDT']);

async function handle(req) {
  const url = new URL(req.url);
  const path = url.pathname.replace(/\/+$/, '') || '/';
  const method = req.method.toUpperCase();
  if (method === 'OPTIONS') return new Response(null, { status: 204, headers: corsHeaders(req) });
  if (path === '/' || path === '/health') {
    return json(req, { ok: true, service: 'kamyti-api', version: VERSION });
  }
  await ensureSchema();
  const q = sql();

  // ---- Auth ----
  if (path === '/auth/signup' && method === 'POST') {
    const b = await readBody(req);
    const name = str(b.name, 80), email = str(b.email, 160).toLowerCase(), password = String(b.password || '');
    if (!name) throw err('Enter your name.');
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw err('Enter a valid email.');
    if (password.length < 6) throw err('Password must be at least 6 characters.');
    rateLimit(`signup:${email}`);
    const existing = await q`SELECT id FROM kamyti_users WHERE email = ${email}`;
    if (existing.length) throw err('An account with this email already exists. Sign in instead.', 409);
    const id = randomUUID();
    await q`INSERT INTO kamyti_users (id, name, email, password_hash)
      VALUES (${id}, ${name}, ${email}, ${await hashPassword(password)})`;
    const token = await createSession(id);
    return json(req, { token, user: { id, name, email } }, 201);
  }
  if (path === '/auth/login' && method === 'POST') {
    const b = await readBody(req);
    const email = str(b.email, 160).toLowerCase(), password = String(b.password || '');
    rateLimit(`login:${email}`);
    const rows = await q`SELECT * FROM kamyti_users WHERE email = ${email}`;
    if (!rows.length || !(await verifyPassword(password, rows[0].password_hash))) {
      throw err('Wrong email or password.', 401);
    }
    const u = rows[0];
    const token = await createSession(u.id);
    return json(req, { token, user: { id: u.id, name: u.name, email: u.email } });
  }
  if (path === '/auth/logout' && method === 'POST') {
    const auth = req.headers.get('authorization') || '';
    const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
    if (token) await q`DELETE FROM kamyti_sessions WHERE token_hash = ${sha(token)}`;
    return json(req, { ok: true });
  }
  if (path === '/me' && method === 'GET') {
    const user = await requireUser(req);
    return json(req, { user });
  }

  // ---- Public share view ----
  const shareMatch = path.match(/^\/share\/([A-Za-z0-9_-]{16,64})$/);
  if (shareMatch && method === 'GET') {
    const rows = await q`SELECT * FROM kamytis WHERE share_token = ${shareMatch[1]}`;
    if (!rows.length) throw err('This share link is not active.', 404);
    return json(req, await kamytiDetail(rows[0], { hidePhones: true, hideShare: true }));
  }

  // Everything below needs auth.
  const user = await requireUser(req);

  if (path === '/kamytis' && method === 'GET') {
    const rows = await q`
      SELECT k.*,
        (SELECT COUNT(*)::int FROM kamyti_members m WHERE m.kamyti_id = k.id) AS member_count,
        (SELECT COALESCE(SUM(shares),0)::int FROM kamyti_members m WHERE m.kamyti_id = k.id) AS total_shares,
        (SELECT COUNT(*)::int FROM kamyti_cycles c WHERE c.kamyti_id = k.id) AS cycle_count,
        (SELECT COALESCE(SUM(paid_amount),0) FROM kamyti_payments p WHERE p.kamyti_id = k.id) AS collected,
        (SELECT COALESCE(SUM(due_amount),0) FROM kamyti_payments p WHERE p.kamyti_id = k.id) AS expected
      FROM kamytis k WHERE k.owner_id = ${user.id} ORDER BY k.created_at DESC`;
    const today = new Date().toISOString().slice(0, 10);
    const out = [];
    for (const k of rows) {
      const next = await q`
        SELECT c.cycle_no, c.due_date, m.name AS turn_name FROM kamyti_cycles c
        JOIN kamyti_members m ON m.id = c.turn_member_id
        WHERE c.kamyti_id = ${k.id} AND c.payout_paid = false
        ORDER BY c.cycle_no LIMIT 1`;
      const amount = Number(k.amount);
      out.push({
        id: k.id, name: k.name, currency: k.currency, amount,
        totalShares: k.total_shares, pot: money(amount * k.total_shares),
        startDate: dateStr(k.start_date), dueDay: k.due_day, status: k.status,
        memberCount: k.member_count, cycleCount: k.cycle_count,
        currentCycle: next.length ? next[0].cycle_no : k.cycle_count,
        collectedTotal: Number(k.collected), expectedTotal: Number(k.expected),
        nextTurnName: next.length ? next[0].turn_name : null,
        nextDueDate: next.length ? dateStr(next[0].due_date) : null,
        overdue: next.length ? dateStr(next[0].due_date) < today : false,
        createdAt: k.created_at,
      });
    }
    return json(req, { kamytis: out });
  }

  if (path === '/kamytis' && method === 'POST') {
    const b = await readBody(req);
    const name = str(b.name, 100);
    const currency = CURRENCIES.has(String(b.currency || '').toUpperCase())
      ? String(b.currency).toUpperCase() : 'GBP';
    const amount = money(b.amount);
    const startDate = str(b.startDate, 10);
    const dueDay = Math.min(28, Math.max(1, parseInt(b.dueDay, 10) || 1));
    const note = str(b.note, 500);
    if (!name) throw err('Give your kamyti a name.');
    if (!Number.isFinite(amount) || amount <= 0) throw err('Enter a valid monthly amount per share.');
    if (!/^\d{4}-\d{2}-\d{2}$/.test(startDate)) throw err('Choose a start date.');
    if (!Array.isArray(b.members) || b.members.length < 2 || b.members.length > 100) {
      throw err('Add at least 2 members.');
    }
    const members = b.members.map((m, i) => ({
      id: randomUUID(),
      name: str(m?.name, 80),
      phone: str(m?.phone, 30),
      shares: Math.min(10, Math.max(1, parseInt(m?.shares, 10) || 1)),
      sortOrder: i,
    }));
    if (members.some((m) => !m.name)) throw err('Every member needs a name.');
    const totalShares = members.reduce((s, m) => s + m.shares, 0);
    if (totalShares > 120) throw err('Too many shares (max 120).');

    // Turn order: one turn per share.
    let turns = [];
    for (const m of members) for (let i = 0; i < m.shares; i++) turns.push(m);
    if (b.shuffle) {
      for (let i = turns.length - 1; i > 0; i--) {
        const j = Math.floor(Math.random() * (i + 1));
        [turns[i], turns[j]] = [turns[j], turns[i]];
      }
      // Avoid the same member twice in a row where a simple swap fixes it.
      for (let i = 1; i < turns.length; i++) {
        if (turns[i].id === turns[i - 1].id) {
          const j = turns.findIndex((t, idx) => idx > i && t.id !== turns[i].id);
          if (j > i) [turns[i], turns[j]] = [turns[j], turns[i]];
        }
      }
    }

    const kamytiId = randomUUID();
    const queries = [
      q`INSERT INTO kamytis (id, owner_id, name, currency, amount, start_date, due_day, note)
        VALUES (${kamytiId}, ${user.id}, ${name}, ${currency}, ${amount}, ${startDate}, ${dueDay}, ${note})`,
    ];
    for (const m of members) {
      queries.push(q`INSERT INTO kamyti_members (id, kamyti_id, name, phone, shares, sort_order)
        VALUES (${m.id}, ${kamytiId}, ${m.name}, ${m.phone}, ${m.shares}, ${m.sortOrder})`);
    }
    const cycles = turns.map((turnMember, i) => ({
      id: randomUUID(), cycleNo: i + 1,
      dueDate: addMonths(startDate, i, dueDay), turnMemberId: turnMember.id,
    }));
    for (const c of cycles) {
      queries.push(q`INSERT INTO kamyti_cycles (id, kamyti_id, cycle_no, due_date, turn_member_id)
        VALUES (${c.id}, ${kamytiId}, ${c.cycleNo}, ${c.dueDate}, ${c.turnMemberId})`);
    }
    for (const c of cycles) {
      for (const m of members) {
        queries.push(q`INSERT INTO kamyti_payments (id, kamyti_id, cycle_id, member_id, due_amount)
          VALUES (${randomUUID()}, ${kamytiId}, ${c.id}, ${m.id}, ${money(amount * m.shares)})`);
      }
    }
    queries.push(q`INSERT INTO kamyti_activity (id, kamyti_id, action, detail)
      VALUES (${randomUUID()}, ${kamytiId}, 'created',
        ${`${members.length} members, ${totalShares} shares, pot ${currency} ${money(amount * totalShares)}`})`);
    await q.transaction(queries);

    const k = await ownedKamyti(user.id, kamytiId);
    return json(req, await kamytiDetail(k), 201);
  }

  const kMatch = path.match(/^\/kamytis\/([0-9a-f-]{36})$/i);
  if (kMatch && method === 'GET') {
    return json(req, await kamytiDetail(await ownedKamyti(user.id, kMatch[1])));
  }
  if (kMatch && method === 'PATCH') {
    const k = await ownedKamyti(user.id, kMatch[1]);
    const b = await readBody(req);
    const name = b.name !== undefined ? str(b.name, 100) : k.name;
    const note = b.note !== undefined ? str(b.note, 500) : k.note;
    const status = ['active', 'completed', 'archived'].includes(b.status) ? b.status : k.status;
    if (!name) throw err('Name cannot be empty.');
    await q`UPDATE kamytis SET name = ${name}, note = ${note}, status = ${status} WHERE id = ${k.id}`;
    await logActivity(k.id, 'updated', `Status: ${status}`);
    return json(req, await kamytiDetail(await ownedKamyti(user.id, k.id)));
  }
  if (kMatch && method === 'DELETE') {
    const k = await ownedKamyti(user.id, kMatch[1]);
    await q`DELETE FROM kamytis WHERE id = ${k.id}`;
    return json(req, { ok: true });
  }

  const shareToggle = path.match(/^\/kamytis\/([0-9a-f-]{36})\/share$/i);
  if (shareToggle && method === 'POST') {
    const k = await ownedKamyti(user.id, shareToggle[1]);
    const b = await readBody(req);
    const token = b.enabled ? randomBytes(18).toString('base64url') : null;
    await q`UPDATE kamytis SET share_token = ${token} WHERE id = ${k.id}`;
    await logActivity(k.id, token ? 'share_enabled' : 'share_disabled', '');
    return json(req, { shareToken: token });
  }

  const memberMatch = path.match(/^\/members\/([0-9a-f-]{36})$/i);
  if (memberMatch && method === 'PATCH') {
    const rows = await q`
      SELECT m.* FROM kamyti_members m JOIN kamytis k ON k.id = m.kamyti_id
      WHERE m.id = ${memberMatch[1]} AND k.owner_id = ${user.id}`;
    if (!rows.length) throw err('Member not found.', 404);
    const b = await readBody(req);
    const name = b.name !== undefined ? str(b.name, 80) : rows[0].name;
    const phone = b.phone !== undefined ? str(b.phone, 30) : rows[0].phone;
    if (!name) throw err('Member name cannot be empty.');
    await q`UPDATE kamyti_members SET name = ${name}, phone = ${phone} WHERE id = ${rows[0].id}`;
    return json(req, { member: { id: rows[0].id, name, phone, shares: rows[0].shares } });
  }

  const payMatch = path.match(/^\/payments\/([0-9a-f-]{36})$/i);
  if (payMatch && method === 'POST') {
    const rows = await q`
      SELECT p.*, m.name AS member_name, c.cycle_no FROM kamyti_payments p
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
    const methodUsed = str(b.method, 40), note = str(b.note, 300);
    const paidAt = paidAmount > 0 ? new Date().toISOString() : null;
    await q`UPDATE kamyti_payments SET paid_amount = ${paidAmount}, method = ${methodUsed},
      note = ${note}, paid_at = ${paidAt} WHERE id = ${p.id}`;
    await logActivity(p.kamyti_id, paidAmount >= Number(p.due_amount) ? 'payment_paid' : 'payment_updated',
      `${p.member_name} — cycle ${p.cycle_no}: ${paidAmount} / ${Number(p.due_amount)}`);
    return json(req, {
      payment: {
        id: p.id, cycleId: p.cycle_id, memberId: p.member_id,
        dueAmount: Number(p.due_amount), paidAmount, method: methodUsed, note, paidAt,
      },
    });
  }

  const payoutMatch = path.match(/^\/cycles\/([0-9a-f-]{36})\/payout$/i);
  if (payoutMatch && method === 'POST') {
    const rows = await q`
      SELECT c.*, m.name AS turn_name FROM kamyti_cycles c
      JOIN kamytis k ON k.id = c.kamyti_id
      JOIN kamyti_members m ON m.id = c.turn_member_id
      WHERE c.id = ${payoutMatch[1]} AND k.owner_id = ${user.id}`;
    if (!rows.length) throw err('Cycle not found.', 404);
    const c = rows[0];
    const b = await readBody(req);
    const paid = !!b.paid;
    const methodUsed = str(b.method, 40), note = str(b.note, 300);
    const payoutAt = paid ? new Date().toISOString() : null;
    await q`UPDATE kamyti_cycles SET payout_paid = ${paid}, payout_method = ${methodUsed},
      payout_note = ${note}, payout_at = ${payoutAt} WHERE id = ${c.id}`;
    await logActivity(c.kamyti_id, paid ? 'payout_paid' : 'payout_undone',
      `Cycle ${c.cycle_no} pot to ${c.turn_name}`);
    // Auto-complete when every payout is done.
    const remaining = await q`SELECT COUNT(*)::int AS n FROM kamyti_cycles
      WHERE kamyti_id = ${c.kamyti_id} AND payout_paid = false`;
    if (remaining[0].n === 0) {
      await q`UPDATE kamytis SET status = 'completed' WHERE id = ${c.kamyti_id} AND status = 'active'`;
    }
    return json(req, {
      cycle: {
        id: c.id, cycleNo: c.cycle_no, dueDate: dateStr(c.due_date),
        turnMemberId: c.turn_member_id, turnName: c.turn_name,
        payoutPaid: paid, payoutMethod: methodUsed, payoutNote: note, payoutAt,
      },
    });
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
      return json(req, { error: status >= 500 ? 'Something went wrong. Please try again.' : e.message }, status);
    }
  },
};
