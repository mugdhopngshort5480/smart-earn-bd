// Smart Earn BD — Cloudflare Worker backend
// Telegram bot webhook + Mini App API + Admin API. Money is integer paisa (1 BDT = 100).

const DEFAULTS = {
  // switches (1 = on)
  maintenance: 0, earning_enabled: 1, ads_enabled: 1, withdraw_enabled: 1, referral_enabled: 1,
  // ads
  ad_provider: 'monetag', ad_zone: '', ad_reward: 0.15, ad_daily_limit: 30,
  ad_min_seconds: 15, ad_cooldown: 20, ad_require_postback: 0, ad_revenue_per_view: 0,
  // referral
  ref_reward: 1, ref_min_ads: 3,
  // withdrawal (BDT)
  min_withdraw: 20, max_withdraw: 1000, min_valid_refs: 5,
  fee_table: { 20: 5, 55: 5, 100: 5, 200: 10, 500: 50, 1000: 50 },
  fee_tiers: [[100, 5], [200, 10], [1000, 50]], // used for amounts not in fee_table: [maxAmount, fee]
  withdraw_limits: { 20: 2, 55: 2, 100: 5, 200: 2, 500: 1, 1000: 1 }, // max PAID withdrawals per amount
  methods: ['bkash', 'nagad', 'recharge'],
  // links
  channel: '', channel_link: '', support_link: '',
};

const enc = new TextEncoder();
const hex = (b) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, '0')).join('');
const json = (d, s = 200) => new Response(JSON.stringify(d), { status: s, headers: { 'content-type': 'application/json', 'cache-control': 'no-store' } });
const err = (m, s = 400, extra = {}) => json({ error: m, ...extra }, s);
const now = () => Math.floor(Date.now() / 1000);
const dayKey = () => new Date(Date.now() + 6 * 3600e3).toISOString().slice(0, 10); // Asia/Dhaka
const P = (bdt) => Math.round(Number(bdt) * 100);

// ---------- crypto helpers ----------
async function hmac(keyBytes, msg) {
  const k = await crypto.subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await crypto.subtle.sign('HMAC', k, enc.encode(msg)));
}
function safeEq(a, b) {
  if (a.length !== b.length) return false;
  let r = 0;
  for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}
async function ipHash(req, env) {
  const ip = req.headers.get('cf-connecting-ip') || '';
  return hex(await crypto.subtle.digest('SHA-256', enc.encode(ip + (env.SESSION_SECRET || '')))).slice(0, 16);
}

// Telegram Mini App initData validation (HMAC, per Telegram docs)
async function verifyInitData(initData, botToken) {
  if (!initData || !botToken) return null;
  const p = new URLSearchParams(initData);
  const hash = p.get('hash');
  if (!hash) return null;
  p.delete('hash');
  const dcs = [...p.entries()].map(([k, v]) => `${k}=${v}`).sort().join('\n');
  const secret = await hmac(enc.encode('WebAppData'), botToken);
  const sig = hex(await hmac(secret, dcs));
  if (!safeEq(sig, hash)) return null;
  const authDate = Number(p.get('auth_date') || 0);
  if (!authDate || now() - authDate > 86400) return null; // expire after 24h
  try {
    const user = JSON.parse(p.get('user') || 'null');
    if (!user || !user.id) return null;
    return { user, start_param: p.get('start_param') || '' };
  } catch { return null; }
}

// Admin session token: "<expiry>.<hmac>"
async function makeAdminToken(env) {
  const exp = now() + 6 * 3600;
  return `${exp}.${hex(await hmac(enc.encode(env.SESSION_SECRET), 'admin.' + exp))}`;
}
async function adminOk(req, env) {
  const t = (req.headers.get('authorization') || '').replace(/^Bearer /, '');
  const [exp, sig] = t.split('.');
  if (!exp || !sig || Number(exp) < now() || !env.SESSION_SECRET) return false;
  return safeEq(sig, hex(await hmac(enc.encode(env.SESSION_SECRET), 'admin.' + exp)));
}

// ---------- settings ----------
async function getSettings(env) {
  const { results } = await env.DB.prepare('SELECT key,value FROM settings').all();
  const S = JSON.parse(JSON.stringify(DEFAULTS));
  for (const r of results) {
    if (!(r.key in DEFAULTS)) continue;
    const d = DEFAULTS[r.key];
    try { S[r.key] = typeof d === 'string' ? r.value : typeof d === 'number' ? Number(r.value) : JSON.parse(r.value); } catch { /* keep default */ }
  }
  return S;
}
async function saveSetting(env, key, val) {
  const d = DEFAULTS[key];
  let out;
  if (typeof d === 'number') { if (!Number.isFinite(Number(val))) throw new Error('bad number: ' + key); out = String(Number(val)); }
  else if (typeof d === 'string') out = String(val ?? '').trim();
  else {
    const v = typeof val === 'string' ? JSON.parse(val) : val;
    if (Array.isArray(d) !== Array.isArray(v) || typeof v !== 'object' || v === null) throw new Error('bad json: ' + key);
    out = JSON.stringify(v);
  }
  await env.DB.prepare('INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value').bind(key, out).run();
}
const publicSettings = (S, env) => ({
  bot_username: env.BOT_USERNAME, ad_provider: S.ad_provider, ad_reward: S.ad_reward, ad_daily_limit: S.ad_daily_limit,
  ref_reward: S.ref_reward, ref_min_ads: S.ref_min_ads, min_withdraw: S.min_withdraw, max_withdraw: S.max_withdraw,
  min_valid_refs: S.min_valid_refs, fee_table: S.fee_table, fee_tiers: S.fee_tiers, methods: S.methods,
  channel_link: S.channel_link, support_link: S.support_link,
  ads_enabled: S.ads_enabled, earning_enabled: S.earning_enabled, withdraw_enabled: S.withdraw_enabled, referral_enabled: S.referral_enabled,
});

// ---------- money helpers (all atomic at the SQL level) ----------
async function addBalance(env, uid, amt, type, note = '', earn = false) {
  await env.DB.batch([
    env.DB.prepare('UPDATE users SET balance=balance+?, total_earned=total_earned+? WHERE id=?').bind(amt, earn ? amt : 0, uid),
    env.DB.prepare('INSERT INTO transactions(user_id,type,amount,balance_after,note,created_at) SELECT id,?,?,balance,?,? FROM users WHERE id=?').bind(type, amt, note, now(), uid),
  ]);
}
// returns false if balance is not enough (never goes negative)
async function spend(env, uid, amt, type, note = '') {
  const r = await env.DB.prepare('UPDATE users SET balance=balance-? WHERE id=? AND balance>=?').bind(amt, uid, amt).run();
  if (!r.meta.changes) return false;
  await env.DB.prepare('INSERT INTO transactions(user_id,type,amount,balance_after,note,created_at) SELECT id,?,?,balance,?,? FROM users WHERE id=?').bind(type, -amt, note, now(), uid).run();
  return true;
}
const log = (env, action, detail = '') => env.DB.prepare('INSERT INTO admin_log(action,detail,created_at) VALUES(?,?,?)').bind(action, String(detail).slice(0, 500), now()).run();

function feeFor(amount, S) {
  const t = S.fee_table[String(amount)];
  if (t !== undefined) return Number(t);
  for (const [max, fee] of S.fee_tiers) if (amount <= max) return Number(fee);
  return Number(S.fee_tiers[S.fee_tiers.length - 1][1]);
}

// ---------- Telegram API ----------
async function tg(env, method, body) {
  const r = await fetch(`https://api.telegram.org/bot${env.BOT_TOKEN}/${method}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
  return r.json().catch(() => ({ ok: false }));
}
async function isMember(env, S, uid) {
  if (!S.channel) return true; // admin has not set a channel yet -> no gate
  const r = await tg(env, 'getChatMember', { chat_id: S.channel, user_id: uid });
  if (!r.ok) return false;
  const s = r.result.status;
  return s === 'member' || s === 'administrator' || s === 'creator' || (s === 'restricted' && r.result.is_member);
}

// ---------- entry ----------
export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    try {
      if (url.pathname === '/webhook' && req.method === 'POST') return await webhook(req, env, url);
      if (url.pathname.startsWith('/api/')) return await api(req, env, url);
      return env.ASSETS.fetch(req);
    } catch (e) {
      console.error(e);
      return err('server_error', 500);
    }
  },
};

// ---------- Telegram bot webhook ----------
async function webhook(req, env, url) {
  if (!env.WEBHOOK_SECRET || req.headers.get('x-telegram-bot-api-secret-token') !== env.WEBHOOK_SECRET) return new Response('forbidden', { status: 403 });
  const up = await req.json().catch(() => null);
  const msg = up && up.message;
  if (!msg || !msg.text || !msg.from) return json({ ok: true });
  const S = await getSettings(env);
  if (msg.text.startsWith('/start')) {
    const payload = msg.text.split(/\s+/)[1] || '';
    if (payload.startsWith('ref_')) {
      const ref = Number(payload.slice(4));
      if (ref && ref !== msg.from.id) await env.DB.prepare('INSERT OR IGNORE INTO pending_refs(user_id,referrer_id,created_at) VALUES(?,?,?)').bind(msg.from.id, ref, now()).run();
    }
    const rows = [[{ text: '🚀 Smart Earn BD খুলুন', web_app: { url: url.origin + '/' } }]];
    if (S.channel_link) rows.unshift([{ text: '📢 চ্যানেলে জয়েন করুন', url: S.channel_link }]);
    await tg(env, 'sendMessage', {
      chat_id: msg.chat.id,
      text: '👋 Smart Earn BD-তে স্বাগতম!\n\n১) আগে অফিসিয়াল চ্যানেলে জয়েন করুন\n২) তারপর অ্যাপ খুলে Verify করুন\n৩) বিজ্ঞাপন দেখে ও রেফার করে ইনকাম করুন 💰',
      reply_markup: { inline_keyboard: rows },
    });
  }
  return json({ ok: true });
}

// ---------- router ----------
async function api(req, env, url) {
  const path = url.pathname;
  if (path === '/api/health') return json({ ok: true });
  if (path === '/api/ad/postback') return postback(env, url);
  if (path.startsWith('/api/admin/')) return admin(req, env, url, path);
  return userApi(req, env, url, path);
}

// Provider server-to-server postback. Configure the provider to call:
//   https://YOUR-DOMAIN/api/ad/postback?secret=POSTBACK_SECRET&ymid={ymid}
async function postback(env, url) {
  if (!env.POSTBACK_SECRET || !safeEq(url.searchParams.get('secret') || '', env.POSTBACK_SECRET)) return err('forbidden', 403);
  const token = url.searchParams.get('ymid') || url.searchParams.get('token') || '';
  if (token) await env.DB.prepare('UPDATE ad_views SET verified=1 WHERE token=?').bind(token).run();
  return json({ ok: true });
}

// ---------- user API ----------
async function loadUser(env, S, req, auth) {
  const tu = auth.user, id = tu.id, t = now();
  const name = (tu.first_name || '') + (tu.last_name ? ' ' + tu.last_name : '');
  const u = await env.DB.prepare('SELECT * FROM users WHERE id=?').bind(id).first();
  if (u) {
    await env.DB.prepare('UPDATE users SET last_seen=?, first_name=?, username=?, photo_url=? WHERE id=?').bind(t, name, tu.username || '', tu.photo_url || '', id).run();
    return u;
  }
  const iph = await ipHash(req, env);
  let ref = null;
  const sp = auth.start_param || '';
  if (sp.startsWith('ref_')) ref = Number(sp.slice(4)) || null;
  if (!ref) {
    const p = await env.DB.prepare('SELECT referrer_id FROM pending_refs WHERE user_id=?').bind(id).first();
    if (p) ref = p.referrer_id;
  }
  let status = 'none';
  if (ref && ref !== id && S.referral_enabled) {
    const r = await env.DB.prepare('SELECT id, ip_hash FROM users WHERE id=?').bind(ref).first();
    if (r) status = r.ip_hash && r.ip_hash === iph ? 'invalid' : 'pending'; // same network as referrer -> flagged
    else ref = null;
  } else ref = null;
  await env.DB.prepare('INSERT OR IGNORE INTO users(id,first_name,username,photo_url,referrer_id,ref_status,ip_hash,created_at,last_seen) VALUES(?,?,?,?,?,?,?,?,?)')
    .bind(id, name, tu.username || '', tu.photo_url || '', ref, status, iph, t, t).run();
  return env.DB.prepare('SELECT * FROM users WHERE id=?').bind(id).first();
}

// A referral becomes VALID once the invited user verified the channel and watched enough ads.
async function checkReferralValid(env, S, uid) {
  const u = await env.DB.prepare('SELECT * FROM users WHERE id=?').bind(uid).first();
  if (!u || !u.referrer_id || u.ref_status !== 'pending' || !u.channel_verified || u.ad_views < S.ref_min_ads) return;
  const r = await env.DB.prepare("UPDATE users SET ref_status='valid' WHERE id=? AND ref_status='pending'").bind(uid).run();
  if (r.meta.changes === 1 && S.referral_enabled) await addBalance(env, u.referrer_id, P(S.ref_reward), 'referral', `Referral #${uid}`, true);
}

async function userApi(req, env, url, path) {
  const S = await getSettings(env);
  if (S.maintenance) return err('maintenance', 503);
  const auth = await verifyInitData(req.headers.get('x-init-data') || '', env.BOT_TOKEN);
  if (!auth) return err('unauthorized', 401);
  let u = await loadUser(env, S, req, auth);
  if (u.banned) return err('banned', 403);
  if (u.disabled) return err('disabled', 403);
  const DB = env.DB, t = now(), m = req.method;
  const body = m === 'POST' ? await req.json().catch(() => ({})) : {};
  const key = `${m} ${path}`;

  if (key === 'GET /api/me') {
    const [a, b, c, d, e] = await DB.batch([
      DB.prepare('SELECT COUNT(*) c FROM users WHERE referrer_id=?').bind(u.id),
      DB.prepare("SELECT COUNT(*) c FROM users WHERE referrer_id=? AND ref_status='valid'").bind(u.id),
      DB.prepare("SELECT COUNT(*) c, COALESCE(SUM(amount),0) s FROM withdrawals WHERE user_id=? AND status='paid'").bind(u.id),
      DB.prepare("SELECT COUNT(*) c, COALESCE(SUM(amount),0) s FROM withdrawals WHERE user_id=? AND status IN ('pending','approved')").bind(u.id),
      DB.prepare("SELECT COUNT(*) c FROM ad_views WHERE user_id=? AND day=? AND status='done'").bind(u.id, dayKey()),
    ]);
    return json({
      user: { id: u.id, name: u.first_name, username: u.username, photo: u.photo_url, balance: u.balance, total_earned: u.total_earned, ad_views: u.ad_views, verified: !!u.channel_verified, ref_status: u.ref_status },
      stats: { referrals: a.results[0].c, valid_referrals: b.results[0].c, paid_count: c.results[0].c, paid_sum: c.results[0].s, pending_count: d.results[0].c, pending_sum: d.results[0].s, ads_today: e.results[0].c },
      link: `https://t.me/${env.BOT_USERNAME}?start=ref_${u.id}`,
      settings: publicSettings(S, env),
    });
  }

  if (key === 'POST /api/verify') {
    if (!(await isMember(env, S, u.id))) return err('not_member', 403);
    await DB.prepare('UPDATE users SET channel_verified=1 WHERE id=?').bind(u.id).run();
    await checkReferralValid(env, S, u.id);
    return json({ ok: true });
  }

  if (!u.channel_verified) return err('not_verified', 403);

  if (key === 'POST /api/ad/start') {
    if (!S.ads_enabled || !S.earning_enabled) return err('ads_disabled', 403);
    const day = dayKey();
    const cnt = (await DB.prepare("SELECT COUNT(*) c FROM ad_views WHERE user_id=? AND day=? AND status='done'").bind(u.id, day).first()).c;
    if (cnt >= S.ad_daily_limit) return err('daily_limit', 429);
    const last = await DB.prepare('SELECT created_at FROM ad_views WHERE user_id=? ORDER BY id DESC LIMIT 1').bind(u.id).first();
    if (last && t - last.created_at < S.ad_cooldown) return err('cooldown', 429, { wait: S.ad_cooldown - (t - last.created_at) });
    const token = crypto.randomUUID();
    await DB.prepare('INSERT INTO ad_views(user_id,token,reward,day,created_at) VALUES(?,?,?,?,?)').bind(u.id, token, P(S.ad_reward), day, t).run();
    return json({ token, provider: S.ad_provider, zone: S.ad_zone, min_seconds: S.ad_min_seconds });
  }

  if (key === 'POST /api/ad/complete') {
    const v = await DB.prepare('SELECT * FROM ad_views WHERE token=? AND user_id=?').bind(String(body.token || ''), u.id).first();
    if (!v || v.status !== 'pending') return err('invalid_token', 400);
    if (t - v.created_at < S.ad_min_seconds) return err('too_fast', 400, { wait: S.ad_min_seconds - (t - v.created_at) });
    if (S.ad_require_postback && !v.verified) return err('pending_verification', 409);
    const cnt = (await DB.prepare("SELECT COUNT(*) c FROM ad_views WHERE user_id=? AND day=? AND status='done'").bind(u.id, v.day).first()).c;
    if (cnt >= S.ad_daily_limit) { await DB.prepare("UPDATE ad_views SET status='rejected' WHERE id=?").bind(v.id).run(); return err('daily_limit', 429); }
    const r = await DB.prepare("UPDATE ad_views SET status='done', completed_at=? WHERE id=? AND status='pending'").bind(t, v.id).run();
    if (r.meta.changes !== 1) return err('invalid_token', 400); // already processed -> no double reward
    await addBalance(env, u.id, v.reward, 'ad', 'Ad reward', true);
    await DB.prepare('UPDATE users SET ad_views=ad_views+1 WHERE id=?').bind(u.id).run();
    await checkReferralValid(env, S, u.id);
    const nb = await DB.prepare('SELECT balance FROM users WHERE id=?').bind(u.id).first();
    return json({ ok: true, reward: v.reward, balance: nb.balance });
  }

  if (key === 'GET /api/ads') {
    const { results } = await DB.prepare("SELECT reward, status, created_at FROM ad_views WHERE user_id=? AND status='done' ORDER BY id DESC LIMIT 50").bind(u.id).all();
    return json({ items: results });
  }
  if (key === 'GET /api/transactions') {
    const { results } = await DB.prepare('SELECT type, amount, balance_after, note, created_at FROM transactions WHERE user_id=? ORDER BY id DESC LIMIT 100').bind(u.id).all();
    return json({ items: results });
  }
  if (key === 'GET /api/referrals') {
    const { results } = await DB.prepare('SELECT first_name, username, ref_status, created_at FROM users WHERE referrer_id=? ORDER BY created_at DESC LIMIT 100').bind(u.id).all();
    return json({ items: results });
  }
  if (key === 'GET /api/withdrawals') {
    const { results } = await DB.prepare('SELECT id, method, number, amount, fee, total, status, created_at FROM withdrawals WHERE user_id=? ORDER BY id DESC LIMIT 50').bind(u.id).all();
    return json({ items: results });
  }

  if (key === 'GET /api/quote') {
    const amount = Number(url.searchParams.get('amount'));
    if (!Number.isInteger(amount) || amount < S.min_withdraw || amount > S.max_withdraw) return err('bad_amount', 400);
    const fee = feeFor(amount, S);
    return json({ amount, fee, required: amount + fee, receive: amount });
  }

  if (key === 'POST /api/withdraw') {
    if (!S.withdraw_enabled) return err('withdraw_disabled', 403);
    const method = String(body.method || ''), number = String(body.number || '').replace(/\s|-/g, '');
    const amount = Number(body.amount);
    if (!S.methods.includes(method)) return err('bad_method', 400);
    if (!/^01[3-9]\d{8}$/.test(number)) return err('bad_number', 400);
    if (!Number.isInteger(amount) || amount < S.min_withdraw || amount > S.max_withdraw) return err('bad_amount', 400);
    const open = await DB.prepare("SELECT 1 x FROM withdrawals WHERE user_id=? AND status IN ('pending','approved') LIMIT 1").bind(u.id).first();
    if (open) return err('request_open', 409);
    const valid = (await DB.prepare("SELECT COUNT(*) c FROM users WHERE referrer_id=? AND ref_status='valid'").bind(u.id).first()).c;
    if (valid < S.min_valid_refs) return err('need_referrals', 403, { have: valid, need: S.min_valid_refs });
    const lim = Number(S.withdraw_limits[String(amount)] || 0);
    if (lim > 0) {
      const used = (await DB.prepare("SELECT COUNT(*) c FROM withdrawals WHERE user_id=? AND amount=? AND status='paid'").bind(u.id, P(amount)).first()).c;
      if (used >= lim) return err('limit_reached', 403, { limit: lim });
    }
    if (!(await isMember(env, S, u.id))) { await DB.prepare('UPDATE users SET channel_verified=0 WHERE id=?').bind(u.id).run(); return err('not_verified', 403); }
    const fee = feeFor(amount, S), total = P(amount + fee);
    if (!(await spend(env, u.id, total, 'withdraw_hold', `Withdraw ${amount} via ${method}`))) return err('insufficient', 402, { required: amount + fee });
    const r = await DB.prepare('INSERT INTO withdrawals(user_id,method,number,amount,fee,total,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)').bind(u.id, method, number, P(amount), P(fee), total, t, t).run();
    return json({ ok: true, id: r.meta.last_row_id, amount, fee, required: amount + fee });
  }

  return err('not_found', 404);
}

// ---------- admin API ----------
async function admin(req, env, url, path) {
  const DB = env.DB, m = req.method, q = url.searchParams;
  const body = m === 'POST' ? await req.json().catch(() => ({})) : {};
  const key = `${m} ${path.replace('/api/admin', '')}`;

  if (key === 'POST /login') {
    if (!env.ADMIN_PASSWORD || !env.SESSION_SECRET) return err('admin_not_configured', 500);
    const iph = await ipHash(req, env), t = now();
    const f = (await DB.prepare('SELECT COUNT(*) c FROM login_fails WHERE ip_hash=? AND ts>?').bind(iph, t - 900).first()).c;
    if (f >= 5) return err('too_many_attempts', 429);
    if (!safeEq(String(body.password || ''), env.ADMIN_PASSWORD)) {
      await DB.prepare('INSERT INTO login_fails(ip_hash,ts) VALUES(?,?)').bind(iph, t).run();
      return err('wrong_password', 401);
    }
    await DB.prepare('DELETE FROM login_fails WHERE ip_hash=?').bind(iph).run();
    await log(env, 'login', 'admin logged in');
    return json({ token: await makeAdminToken(env) });
  }

  if (!(await adminOk(req, env))) return err('unauthorized', 401);
  const S = await getSettings(env);

  if (key === 'GET /stats') {
    const t = now();
    const [users, active, banned, ads, adPaid, wd, bal] = await DB.batch([
      DB.prepare('SELECT COUNT(*) c FROM users'),
      DB.prepare('SELECT COUNT(*) c FROM users WHERE last_seen>?').bind(t - 86400),
      DB.prepare('SELECT COUNT(*) c FROM users WHERE banned=1'),
      DB.prepare("SELECT COUNT(*) c FROM ad_views WHERE status='done'"),
      DB.prepare("SELECT COALESCE(SUM(amount),0) s FROM transactions WHERE type='ad'"),
      DB.prepare('SELECT status, COUNT(*) c, COALESCE(SUM(amount),0) s FROM withdrawals GROUP BY status'),
      DB.prepare('SELECT COALESCE(SUM(balance),0) s, COALESCE(SUM(total_earned),0) e FROM users'),
    ]);
    return json({
      users: users.results[0].c, active_24h: active.results[0].c, banned: banned.results[0].c,
      ad_views: ads.results[0].c, ad_rewards_paid: adPaid.results[0].s,
      ad_revenue_est: Math.round(ads.results[0].c * Number(S.ad_revenue_per_view) * 100),
      withdrawals: wd.results, user_balances: bal.results[0].s, total_user_earnings: bal.results[0].e,
    });
  }

  if (key === 'GET /users') {
    const s = (q.get('q') || '').trim(), like = `%${s}%`, off = Math.max(0, Number(q.get('page') || 0)) * 30;
    const { results } = await DB.prepare(
      "SELECT id, first_name, username, balance, total_earned, ad_views, ref_status, channel_verified, banned, disabled, last_seen FROM users WHERE (?1='' OR CAST(id AS TEXT) LIKE ?2 OR username LIKE ?2 OR first_name LIKE ?2) ORDER BY created_at DESC LIMIT 30 OFFSET ?3"
    ).bind(s, like, off).all();
    return json({ items: results });
  }

  if (key === 'GET /user') {
    const id = Number(q.get('id'));
    const [u, tx, refs, wds, ads] = await DB.batch([
      DB.prepare('SELECT * FROM users WHERE id=?').bind(id),
      DB.prepare('SELECT type, amount, balance_after, note, created_at FROM transactions WHERE user_id=? ORDER BY id DESC LIMIT 50').bind(id),
      DB.prepare('SELECT id, first_name, username, ref_status, created_at FROM users WHERE referrer_id=? ORDER BY created_at DESC LIMIT 100').bind(id),
      DB.prepare('SELECT id, method, number, amount, fee, status, created_at FROM withdrawals WHERE user_id=? ORDER BY id DESC LIMIT 50').bind(id),
      DB.prepare("SELECT COUNT(*) c, COALESCE(SUM(reward),0) s FROM ad_views WHERE user_id=? AND status='done'").bind(id),
    ]);
    if (!u.results[0]) return err('not_found', 404);
    return json({ user: u.results[0], transactions: tx.results, referrals: refs.results, withdrawals: wds.results, ad_count: ads.results[0].c, ad_earned: ads.results[0].s });
  }

  if (key === 'POST /user/action') {
    const id = Number(body.id);
    const map = { ban: ['banned', 1], unban: ['banned', 0], disable: ['disabled', 1], enable: ['disabled', 0] };
    const a = map[body.action];
    if (!a) return err('bad_action', 400);
    await DB.prepare(`UPDATE users SET ${a[0]}=? WHERE id=?`).bind(a[1], id).run();
    await log(env, 'user_' + body.action, `user ${id}`);
    return json({ ok: true });
  }

  if (key === 'POST /user/balance') {
    const id = Number(body.id), amt = P(body.amount), reason = String(body.reason || '').trim();
    if (!(amt > 0) || !reason) return err('amount_and_reason_required', 400);
    if (body.mode === 'add') await addBalance(env, id, amt, 'admin_add', reason);
    else if (body.mode === 'deduct') { if (!(await spend(env, id, amt, 'admin_deduct', reason))) return err('insufficient', 402); }
    else return err('bad_mode', 400);
    await log(env, 'balance_' + body.mode, `user ${id} amount ${body.amount} reason: ${reason}`);
    return json({ ok: true });
  }

  if (key === 'GET /withdrawals') {
    const st = q.get('status') || '';
    const { results } = await DB.prepare(
      "SELECT w.*, u.first_name, u.username FROM withdrawals w LEFT JOIN users u ON u.id=w.user_id WHERE (?1='' OR w.status=?1) ORDER BY w.id DESC LIMIT 100"
    ).bind(st).all();
    return json({ items: results });
  }

  if (key === 'POST /withdrawals/action') {
    const id = Number(body.id), note = String(body.note || ''), t = now();
    const w = await DB.prepare('SELECT * FROM withdrawals WHERE id=?').bind(id).first();
    if (!w) return err('not_found', 404);
    let sql, ok;
    if (body.action === 'approve') sql = "UPDATE withdrawals SET status='approved', admin_note=?, updated_at=? WHERE id=? AND status='pending'";
    else if (body.action === 'paid') sql = "UPDATE withdrawals SET status='paid', admin_note=?, updated_at=? WHERE id=? AND status IN ('pending','approved')";
    else if (body.action === 'reject') sql = "UPDATE withdrawals SET status='rejected', admin_note=?, updated_at=? WHERE id=? AND status IN ('pending','approved')";
    else return err('bad_action', 400);
    ok = (await DB.prepare(sql).bind(note, t, id).run()).meta.changes === 1; // only one request can win -> no double processing
    if (!ok) return err('already_processed', 409);
    if (body.action === 'reject') await addBalance(env, w.user_id, w.total, 'withdraw_refund', `Refund withdraw #${id}`);
    await log(env, 'withdraw_' + body.action, `#${id} user ${w.user_id}`);
    return json({ ok: true });
  }

  if (key === 'GET /settings') return json({ settings: S, defaults: DEFAULTS });
  if (key === 'POST /settings') {
    const changed = [];
    try {
      for (const [k, v] of Object.entries(body.settings || {})) {
        if (!(k in DEFAULTS)) continue;
        await saveSetting(env, k, v);
        changed.push(k);
      }
    } catch (e) { return err(String(e.message || e), 400); }
    await log(env, 'settings', changed.join(', '));
    return json({ ok: true, changed });
  }

  if (key === 'GET /referrals') {
    const st = q.get('status') || '', off = Math.max(0, Number(q.get('page') || 0)) * 50;
    const [list, sum] = await DB.batch([
      DB.prepare("SELECT u.id, u.first_name, u.username, u.ref_status, u.referrer_id, u.created_at, u.ad_views, u.ip_hash FROM users u WHERE u.referrer_id IS NOT NULL AND (?1='' OR u.ref_status=?1) ORDER BY u.created_at DESC LIMIT 50 OFFSET ?2").bind(st, off),
      DB.prepare("SELECT ref_status s, COUNT(*) c FROM users WHERE referrer_id IS NOT NULL GROUP BY ref_status"),
    ]);
    // fake-referral hint: many accounts on one network
    const dup = await DB.prepare('SELECT ip_hash, COUNT(*) c FROM users WHERE ip_hash IS NOT NULL GROUP BY ip_hash HAVING c>=4 ORDER BY c DESC LIMIT 20').all();
    return json({ items: list.results, summary: sum.results, suspicious_networks: dup.results });
  }
  if (key === 'POST /referral/status') {
    if (!['pending', 'valid', 'invalid'].includes(body.status)) return err('bad_status', 400);
    const id = Number(body.user_id);
    const u = await DB.prepare('SELECT ref_status, referrer_id FROM users WHERE id=?').bind(id).first();
    if (!u || !u.referrer_id) return err('not_found', 404);
    await DB.prepare('UPDATE users SET ref_status=? WHERE id=?').bind(body.status, id).run();
    await log(env, 'referral_status', `user ${id} -> ${body.status}`);
    return json({ ok: true });
  }

  if (key === 'GET /logs') {
    const { results } = await DB.prepare('SELECT action, detail, created_at FROM admin_log ORDER BY id DESC LIMIT 200').all();
    return json({ items: results });
  }

  // One-click: register the webhook + Mini App menu button with Telegram
  if (key === 'POST /setup') {
    const origin = url.origin;
    const wh = await tg(env, 'setWebhook', { url: origin + '/webhook', secret_token: env.WEBHOOK_SECRET, allowed_updates: ['message'] });
    const mb = await tg(env, 'setChatMenuButton', { menu_button: { type: 'web_app', text: 'Smart Earn BD', web_app: { url: origin + '/' } } });
    return json({ webhook: wh, menu_button: mb });
  }

  return err('not_found', 404);
}
