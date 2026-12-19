// NS TEAM — Together We Work
// Single-file Cloudflare Worker: backend + user panel + admin panel.
// Bindings: DB (D1), HUB (Durable Object, SQLite-backed, WebSocket Hibernation), BACKUPS (R2)
// Secrets: BOT_TOKEN, TG_WEBHOOK_SECRET, SECRETS_KEY   Vars: MAIN_ADMIN_ID, BOT_USERNAME
import { DurableObject } from "cloudflare:workers";

/* ───────────── constants & helpers ───────────── */
const SCHEMA_VERSION = 1;
const DAY = 86400000, UNIT = 10000; // money is stored as integer units (1 BDT = 10000 units)
const PERMS = ["users", "services", "numbers", "rates", "api", "withdrawals", "reports", "settings", "premium"];
const DEFAULTS = { premium_enabled: "0", withdraw_enabled: "0", min_withdraw: String(50 * UNIT), max_numbers: "3", assign_minutes: "20", ref_normal_pct: "10", ref_premium_pct: "15" };
const SEC = { "x-content-type-options": "nosniff", "referrer-policy": "same-origin", "x-frame-options": "DENY", "strict-transport-security": "max-age=31536000" };
const enc = new TextEncoder();
const J = (o, s = 200, h = {}) => new Response(JSON.stringify(o), { status: s, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...SEC, ...h } });
const notFound = () => new Response("Not Found", { status: 404, headers: { "content-type": "text/plain;charset=UTF-8", ...SEC } });
const hex = (b) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
const sha256 = async (s) => hex(await crypto.subtle.digest("SHA-256", enc.encode(s)));
async function hmac(key, data) {
  const k = await crypto.subtle.importKey("raw", enc.encode(key), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return hex(await crypto.subtle.sign("HMAC", k, enc.encode(data)));
}
function safeEq(a, b) { if (a.length !== b.length) return false; let r = 0; for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i); return r === 0; }
const rnd = (n) => btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(n)))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const code6 = () => String(crypto.getRandomValues(new Uint32Array(1))[0] % 1000000).padStart(6, "0");
async function aesKey(env) { return crypto.subtle.importKey("raw", await crypto.subtle.digest("SHA-256", enc.encode(env.SECRETS_KEY)), "AES-GCM", false, ["encrypt", "decrypt"]); }
async function encrypt(env, text) { const iv = crypto.getRandomValues(new Uint8Array(12)); const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await aesKey(env), enc.encode(text))); const o = new Uint8Array(12 + ct.length); o.set(iv); o.set(ct, 12); return btoa(String.fromCharCode(...o)); }
async function decrypt(env, b64) { const raw = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0)); return new TextDecoder().decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv: raw.slice(0, 12) }, await aesKey(env), raw.slice(12))); }

// Asia/Dhaka is UTC+6 with no DST
const dhakaDay = (ms = Date.now()) => new Date(ms + 6 * 3600000).toISOString().slice(0, 10);
const addDays = (d, n) => { const t = new Date(d + "T00:00:00Z"); t.setUTCDate(t.getUTCDate() + n); return t.toISOString().slice(0, 10); };
const toUnits = (x) => Math.round(parseFloat(x) * UNIT);
const validDay = (d) => /^\d{4}-\d{2}-\d{2}$/.test(d || "");

const q = (env, sql, ...p) => env.DB.prepare(sql).bind(...p);
const all = async (env, sql, ...p) => (await q(env, sql, ...p).all()).results;
const one = (env, sql, ...p) => q(env, sql, ...p).first();
const run = (env, sql, ...p) => q(env, sql, ...p).run();
const ip = (req) => req.headers.get("cf-connecting-ip") || "0";
const body = async (req) => { try { const t = await req.text(); if (t.length > 3_000_000) return null; return JSON.parse(t || "{}"); } catch { return null; } };

async function settings(env) { const s = { ...DEFAULTS }; for (const r of await all(env, "SELECT key,value FROM settings")) s[r.key] = r.value; return s; }
async function rateLimit(env, key, max, sec) {
  const now = Math.floor(Date.now() / 1000);
  const r = await one(env, "INSERT INTO rate_limits(k,n,reset_at) VALUES(?,1,?) ON CONFLICT(k) DO UPDATE SET n=CASE WHEN reset_at<? THEN 1 ELSE n+1 END, reset_at=CASE WHEN reset_at<? THEN ? ELSE reset_at END RETURNING n",
    key, now + sec, now, now, now + sec);
  return r.n <= max;
}

/* ───────────── countries (calling-code prefix detection) ───────────── */
const CC = "1:US:United States|7:RU:Russia|20:EG:Egypt|27:ZA:South Africa|30:GR:Greece|31:NL:Netherlands|32:BE:Belgium|33:FR:France|34:ES:Spain|36:HU:Hungary|39:IT:Italy|40:RO:Romania|41:CH:Switzerland|43:AT:Austria|44:GB:United Kingdom|45:DK:Denmark|46:SE:Sweden|47:NO:Norway|48:PL:Poland|49:DE:Germany|51:PE:Peru|52:MX:Mexico|53:CU:Cuba|54:AR:Argentina|55:BR:Brazil|56:CL:Chile|57:CO:Colombia|58:VE:Venezuela|60:MY:Malaysia|61:AU:Australia|62:ID:Indonesia|63:PH:Philippines|64:NZ:New Zealand|65:SG:Singapore|66:TH:Thailand|81:JP:Japan|82:KR:South Korea|84:VN:Vietnam|86:CN:China|90:TR:Turkey|91:IN:India|92:PK:Pakistan|93:AF:Afghanistan|94:LK:Sri Lanka|95:MM:Myanmar|98:IR:Iran|212:MA:Morocco|213:DZ:Algeria|216:TN:Tunisia|218:LY:Libya|221:SN:Senegal|225:CI:Ivory Coast|233:GH:Ghana|234:NG:Nigeria|237:CM:Cameroon|244:AO:Angola|249:SD:Sudan|250:RW:Rwanda|251:ET:Ethiopia|254:KE:Kenya|255:TZ:Tanzania|256:UG:Uganda|258:MZ:Mozambique|260:ZM:Zambia|261:MG:Madagascar|263:ZW:Zimbabwe|351:PT:Portugal|352:LU:Luxembourg|353:IE:Ireland|354:IS:Iceland|356:MT:Malta|357:CY:Cyprus|358:FI:Finland|359:BG:Bulgaria|370:LT:Lithuania|371:LV:Latvia|372:EE:Estonia|374:AM:Armenia|375:BY:Belarus|380:UA:Ukraine|381:RS:Serbia|385:HR:Croatia|386:SI:Slovenia|420:CZ:Czechia|421:SK:Slovakia|502:GT:Guatemala|503:SV:El Salvador|504:HN:Honduras|505:NI:Nicaragua|506:CR:Costa Rica|507:PA:Panama|591:BO:Bolivia|593:EC:Ecuador|595:PY:Paraguay|598:UY:Uruguay|673:BN:Brunei|852:HK:Hong Kong|853:MO:Macau|855:KH:Cambodia|856:LA:Laos|880:BD:Bangladesh|886:TW:Taiwan|960:MV:Maldives|961:LB:Lebanon|962:JO:Jordan|963:SY:Syria|964:IQ:Iraq|965:KW:Kuwait|966:SA:Saudi Arabia|967:YE:Yemen|968:OM:Oman|971:AE:United Arab Emirates|972:IL:Israel|973:BH:Bahrain|974:QA:Qatar|975:BT:Bhutan|976:MN:Mongolia|977:NP:Nepal|992:TJ:Tajikistan|993:TM:Turkmenistan|994:AZ:Azerbaijan|995:GE:Georgia|996:KG:Kyrgyzstan|998:UZ:Uzbekistan";
const CCMAP = new Map(CC.split("|").map((x) => { const [d, i, n] = x.split(":"); return [d, { iso: i, name: n }]; }));
function detectCountry(num) { for (let l = 3; l >= 1; l--) { const c = CCMAP.get(num.slice(0, l)); if (c) return c; } return null; }
function normNum(s) { let d = String(s || "").replace(/\D/g, ""); if (d.startsWith("00")) d = d.slice(2); return d; }
// Authorized non-verification policy: messages that look like verification/OTP codes are rejected and never stored or shown.
const VERIF = /(otp|one[- ]?time|verification|verify|security code|confirmation code|login code|passcode|\bpin\b|is your .{0,30}code|code is|\bcode\b.{0,25}\d{4,8}|\d{4,8}.{0,25}\bcode\b|\b\d{3}[- ]\d{3}\b|\bFB-\d{4,8}\b)/i;
const isVerification = (m) => VERIF.test(m);

/* ───────────── auth / session ───────────── */
function getCookie(req, name) { const m = (req.headers.get("cookie") || "").match(new RegExp("(?:^|; )" + name + "=([^;]*)")); return m ? m[1] : null; }
async function auth(req, env) {
  const t = getCookie(req, "__Host-sid"); if (!t || t.length < 20) return null;
  return await one(env, "SELECT s.id sid,s.csrf,u.* FROM user_sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.revoked=0 AND s.expires_at>?", await sha256(t), Date.now());
}
function csrfOK(req, u) {
  if (req.method === "GET" || req.method === "HEAD") return true;
  const o = req.headers.get("origin"); if (o && o !== new URL(req.url).origin) return false;
  return !!u && req.headers.get("x-csrf") === u.csrf;
}
async function adminOf(env, u) {
  if (!u || u.blocked) return null;
  if (String(u.tg_id) === String(env.MAIN_ADMIN_ID)) return { main: true, perms: new Set(PERMS) };
  const a = await one(env, "SELECT id,active FROM admin_users WHERE user_id=?", u.id);
  if (!a || !a.active) return null;
  return { main: false, id: a.id, perms: new Set((await all(env, "SELECT perm FROM admin_permissions WHERE admin_id=?", a.id)).map((x) => x.perm)) };
}
const logAdmin = (env, req, u, action, target, details) => run(env, "INSERT INTO admin_activity_logs(admin_user_id,action,target,details,ip,created_at) VALUES(?,?,?,?,?,?)", u.id, action, String(target ?? ""), String(details ?? "").slice(0, 500), ip(req), Date.now());

async function tg(env, method, payload) {
  try { const r = await fetch("https://api.telegram.org/bot" + env.BOT_TOKEN + "/" + method, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(payload) }); return await r.json(); } catch { return {}; }
}
const hubStub = (env) => env.HUB.get(env.HUB.idFromName("main"));
const push = (env, ctx, tag, payload) => ctx.waitUntil(hubStub(env).fetch("https://hub/send", { method: "POST", body: JSON.stringify({ tag, payload }) }).catch(() => {}));

/* ───────────── Telegram bot webhook ───────────── */
async function tgHook(req, env, ctx) {
  const upd = await body(req); const m = upd && upd.message;
  if (!m || !m.text || !m.from || m.chat.type !== "private") return J({ ok: true });
  const text = m.text.trim();
  if (text.startsWith("/start")) {
    const arg = (text.split(/\s+/)[1] || "");
    const f = m.from, tgId = String(f.id), now = Date.now();
    const name = [f.first_name, f.last_name].filter(Boolean).join(" ").slice(0, 80) || "User";
    const existing = await one(env, "SELECT id FROM users WHERE tg_id=?", tgId);
    if (existing) {
      await run(env, "UPDATE users SET name=?,username=? WHERE id=?", name, f.username || null, existing.id);
    } else {
      const ref = rnd(6).replace(/[-_]/g, "x").toLowerCase();
      const ins = await run(env, "INSERT INTO users(tg_id,name,username,ref_code,created_at) VALUES(?,?,?,?,?)", tgId, name, f.username || null, ref, now);
      const uid = ins.meta.last_row_id;
      await run(env, "INSERT OR IGNORE INTO balances(user_id) VALUES(?)", uid);
      if (arg.startsWith("ref_")) {
        const rr = await one(env, "SELECT id FROM users WHERE ref_code=?", arg.slice(4));
        if (rr && rr.id !== uid) await run(env, "INSERT OR IGNORE INTO referrals(referrer_id,referred_id,created_at) VALUES(?,?,?)", rr.id, uid, now);
      }
    }
    const ph = await tg(env, "getUserProfilePhotos", { user_id: f.id, limit: 1 });
    const sizes = ph.result && ph.result.photos && ph.result.photos[0];
    if (sizes) await run(env, "UPDATE users SET photo_file_id=? WHERE tg_id=?", sizes[Math.min(1, sizes.length - 1)].file_id, tgId);
    await tg(env, "sendMessage", { chat_id: f.id, text: "✅ NS TEAM — Together We Work\nYour Telegram ID: " + tgId + "\nUse this ID to log in at https://nsteam.site" });
  }
  return J({ ok: true });
}

/* ───────────── user auth API ───────────── */
async function authRequest(req, env) {
  const b = await body(req); const id = String((b && b.tg_id) || "").trim();
  if (!/^\d{3,15}$/.test(id)) return J({ error: "invalid_id" }, 400);
  if (!(await rateLimit(env, "lr:ip:" + ip(req), 10, 600)) || !(await rateLimit(env, "lr:id:" + id, 5, 600))) return J({ error: "too_many" }, 429);
  const u = await one(env, "SELECT id,blocked FROM users WHERE tg_id=?", id);
  if (u && !u.blocked) {
    const code = code6(), now = Date.now();
    await run(env, "UPDATE login_codes SET used=1 WHERE tg_id=? AND used=0", id);
    await run(env, "INSERT INTO login_codes(tg_id,code_hash,expires_at,created_at) VALUES(?,?,?,?)", id, await sha256(code + ":" + id + ":" + env.SECRETS_KEY), now + 5 * 60000, now);
    await tg(env, "sendMessage", { chat_id: Number(id), text: "🔐 NS TEAM login code: " + code + "\nValid for 5 minutes. Never share this code." });
  }
  return J({ ok: true }); // same response whether or not the account exists
}
async function authVerify(req, env) {
  const b = await body(req); const id = String((b && b.tg_id) || "").trim(), code = String((b && b.code) || "").trim();
  if (!/^\d{3,15}$/.test(id) || !/^\d{6}$/.test(code)) return J({ error: "invalid" }, 400);
  if (!(await rateLimit(env, "vr:ip:" + ip(req), 20, 600)) || !(await rateLimit(env, "vr:id:" + id, 8, 600))) return J({ error: "too_many" }, 429);
  const lc = await one(env, "SELECT * FROM login_codes WHERE tg_id=? AND used=0 AND expires_at>? ORDER BY id DESC LIMIT 1", id, Date.now());
  if (!lc) return J({ error: "invalid_code" }, 401);
  if (lc.attempts >= 5) { await run(env, "UPDATE login_codes SET used=1 WHERE id=?", lc.id); return J({ error: "invalid_code" }, 401); }
  if (!safeEq(lc.code_hash, await sha256(code + ":" + id + ":" + env.SECRETS_KEY))) { await run(env, "UPDATE login_codes SET attempts=attempts+1 WHERE id=?", lc.id); return J({ error: "invalid_code" }, 401); }
  const claim = await run(env, "UPDATE login_codes SET used=1 WHERE id=? AND used=0", lc.id);
  if (!claim.meta.changes) return J({ error: "invalid_code" }, 401);
  const u = await one(env, "SELECT id,blocked FROM users WHERE tg_id=?", id);
  if (!u || u.blocked) return J({ error: "invalid_code" }, 401);
  const tok = rnd(32), now = Date.now();
  await run(env, "INSERT INTO user_sessions(user_id,token_hash,csrf,created_at,expires_at,ip) VALUES(?,?,?,?,?,?)", u.id, await sha256(tok), rnd(18), now, now + 14 * DAY, ip(req));
  await run(env, "UPDATE users SET last_seen=? WHERE id=?", now, u.id);
  return J({ ok: true }, 200, { "set-cookie": "__Host-sid=" + tok + "; Path=/; Max-Age=" + 14 * 86400 + "; HttpOnly; Secure; SameSite=Lax" });
}
const clearCookie = { "set-cookie": "__Host-sid=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax" };

/* ───────────── assignments ───────────── */
async function releaseAsg(env, aid, status) {
  const now = Date.now();
  const ids = (await all(env, "SELECT id FROM numbers WHERE assignment_id=?", aid)).map((x) => x.id);
  await env.DB.batch([
    q(env, "UPDATE numbers SET status='available',assignment_id=NULL,user_id=NULL WHERE assignment_id=? AND status='assigned'", aid),
    q(env, "UPDATE number_assignments SET status=?,ended_at=? WHERE id=? AND status='active'", status, now, aid),
  ]);
  return ids;
}
async function expireFor(env, uid) {
  for (const a of await all(env, "SELECT id FROM number_assignments WHERE user_id=? AND status='active' AND expires_at<?", uid, Date.now())) await releaseAsg(env, a.id, "expired");
}
async function rateFor(env, sid, rid, u, set) {
  const r = await one(env, "SELECT normal_rate,premium_rate FROM service_range_rates WHERE service_id=? AND range_id=?", sid, rid);
  if (!r) return 0; return set.premium_enabled === "1" && u.premium === 1 ? r.premium_rate : r.normal_rate;
}
async function doAssign(env, u, sel, exclude = []) {
  const set = await settings(env), now = Date.now();
  const sid = +sel.service_id, rid = +sel.range_id, cc = String(sel.country || "").toUpperCase();
  if (!sid || !rid || !/^[A-Z]{2}$/.test(cc)) return { error: "invalid" };
  const sr = await one(env, "SELECT sr.id FROM service_range_rates sr JOIN services s ON s.id=sr.service_id WHERE sr.service_id=? AND sr.range_id=? AND sr.active=1 AND s.active=1", sid, rid);
  const cn = await one(env, "SELECT country_name FROM numbers WHERE service_id=? AND range_id=? AND country_code=? LIMIT 1", sid, rid, cc);
  if (!sr || !cn) return { error: "unavailable" };
  let aid;
  try {
    aid = (await run(env, "INSERT INTO number_assignments(user_id,service_id,range_id,country_code,country_name,status,created_at,expires_at) VALUES(?,?,?,?,?,'active',?,?)", u.id, sid, rid, cc, cn.country_name, now, now + Math.max(1, +set.assign_minutes || 20) * 60000)).meta.last_row_id;
  } catch { return { error: "active_exists" }; }
  const max = Math.max(1, Math.min(20, +set.max_numbers || 3));
  const sql = "UPDATE numbers SET status='assigned',assignment_id=?,user_id=? WHERE id IN (SELECT n.id FROM numbers n WHERE n.status='available' AND n.service_id=? AND n.range_id=? AND n.country_code=?" +
    (exclude.length ? " AND n.id NOT IN (" + exclude.map(() => "?").join(",") + ")" : "") +
    " AND NOT EXISTS (SELECT 1 FROM numbers x JOIN number_assignments xa ON xa.id=x.assignment_id WHERE x.number=n.number AND x.id!=n.id AND xa.status='active') ORDER BY RANDOM() LIMIT ?) AND status='available' RETURNING id";
  const r = await q(env, sql, aid, u.id, sid, rid, cc, ...exclude, max).all();
  if (!r.results.length) { await run(env, "UPDATE number_assignments SET status='cancelled',ended_at=? WHERE id=?", now, aid); return { error: "no_numbers" }; }
  return { id: aid };
}
async function assignmentView(env, u) {
  await expireFor(env, u.id);
  const set = await settings(env);
  const a = await one(env, "SELECT a.*,s.name service_name,r.name range_name FROM number_assignments a JOIN services s ON s.id=a.service_id JOIN number_ranges r ON r.id=a.range_id WHERE a.user_id=? AND a.status='active' ORDER BY a.id DESC LIMIT 1", u.id);
  if (!a) return null;
  const rate = await rateFor(env, a.service_id, a.range_id, u, set);
  const nums = await all(env, "SELECT number FROM numbers WHERE assignment_id=? ORDER BY id", a.id);
  const msgs = await all(env, "SELECT id,number,message,country_code,country_name,created_at FROM messages WHERE assignment_id=? ORDER BY id DESC LIMIT 200", a.id);
  return { assignment: { id: a.id, service_id: a.service_id, range_id: a.range_id, service: a.service_name, range: a.range_name, country_code: a.country_code, country_name: a.country_name, expires_at: a.expires_at, status: a.status }, numbers: nums.map((n) => ({ number: n.number, rate: rate / UNIT })), messages: msgs };
}

/* ───────────── authorized event processing ───────────── */
function parseTs(t) { if (t == null || t === "") return Date.now(); let n = Number(t); if (!isNaN(n)) { if (n < 1e12) n *= 1000; } else n = Date.parse(t); if (isNaN(n) || n > Date.now() + 5 * 60000 || n < Date.now() - DAY) return 0; return n; }
async function processEvent(env, ctx, apiId, ev) {
  const set = await settings(env);
  const number = normNum(ev.number), msg = String(ev.message || "").trim().slice(0, 1000), eid = String(ev.event_id || "").slice(0, 128);
  if (!eid || number.length < 7 || !msg) return "invalid";
  if (isVerification(msg)) return "rejected_verification";
  const ts = parseTs(ev.timestamp); if (!ts) return "invalid_timestamp";
  const row = await one(env, "SELECT n.id nid,n.service_id,n.range_id,n.country_code,n.country_name,n.assignment_id,a.user_id FROM numbers n JOIN number_assignments a ON a.id=n.assignment_id WHERE n.number=? AND a.status='active' AND a.expires_at>? AND n.status IN ('assigned','used') ORDER BY a.id DESC LIMIT 1", number, Date.now());
  if (!row) return "no_match";
  const user = await one(env, "SELECT * FROM users WHERE id=?", row.user_id);
  if (!user || user.blocked) return "blocked_user";
  const rates = await one(env, "SELECT normal_rate,premium_rate FROM service_range_rates WHERE service_id=? AND range_id=?", row.service_id, row.range_id);
  if (!rates) return "no_rate";
  const rate = set.premium_enabled === "1" && user.premium === 1 ? rates.premium_rate : rates.normal_rate;
  const now = Date.now(), day = dhakaDay(), ref = apiId + ":" + eid;
  const st = [
    q(env, "INSERT INTO authorized_events(api_id,event_id,number_id,user_id,rate,message_hash,event_ts,created_at) VALUES(?,?,?,?,?,?,?,?)", apiId, eid, row.nid, user.id, rate, await sha256(msg), ts, now),
    q(env, "INSERT INTO messages(assignment_id,user_id,number,message,country_code,country_name,created_at) VALUES(?,?,?,?,?,?,?)", row.assignment_id, user.id, number, msg, row.country_code, row.country_name, now),
    q(env, "UPDATE numbers SET status='used' WHERE id=?", row.nid),
    q(env, "INSERT INTO traffic_records(user_id,day,service_id,api_id,event_id,created_at) VALUES(?,?,?,?,?,?)", user.id, day, row.service_id, apiId, eid, now),
    q(env, "UPDATE balances SET notification_balance=notification_balance+? WHERE user_id=?", rate, user.id),
    q(env, "INSERT INTO transactions(user_id,type,amount,rate,ref,created_at) VALUES(?,?,?,?,?,?)", user.id, "notification", rate, rate, ref, now),
  ];
  const rr = await one(env, "SELECT r.referrer_id,u.premium,u.blocked FROM referrals r JOIN users u ON u.id=r.referrer_id WHERE r.referred_id=?", user.id);
  if (rr && !rr.blocked) {
    const pct = parseFloat(set.premium_enabled === "1" && rr.premium === 1 ? set.ref_premium_pct : set.ref_normal_pct) || 0;
    const com = Math.floor(rate * pct / 100);
    if (com > 0) st.push(
      q(env, "UPDATE balances SET referral_balance=referral_balance+? WHERE user_id=?", com, rr.referrer_id),
      q(env, "INSERT INTO transactions(user_id,type,amount,rate,ref,related_user_id,created_at) VALUES(?,?,?,?,?,?,?)", rr.referrer_id, "referral_commission", com, pct, ref, user.id, now),
      q(env, "INSERT INTO referral_commissions(referrer_id,referred_id,ref,amount,pct,created_at) VALUES(?,?,?,?,?,?)", rr.referrer_id, user.id, ref, com, pct, now));
  }
  try { await env.DB.batch(st); } catch (e) { return /UNIQUE/i.test(String(e.message)) ? "duplicate" : "error"; }
  push(env, ctx, "u:" + user.id, { type: "message", assignment_id: row.assignment_id, number, message: msg, country_code: row.country_code, country_name: row.country_name, created_at: now });
  push(env, ctx, "public", { type: "leaderboard" });
  return "accepted";
}

/* ───────────── API ingest (webhook + generic poll adapters) ───────────── */
const getPath = (o, p) => String(p || "").split(".").filter(Boolean).reduce((a, k) => (a == null ? a : a[k]), o);
async function getSecret(env, id) { const r = await one(env, "SELECT data FROM api_secrets WHERE api_id=?", id); if (!r) return {}; try { return JSON.parse(await decrypt(env, r.data)); } catch { return {}; } }
const apiLog = (env, id, status, detail) => run(env, "INSERT INTO api_logs(api_id,status,detail,created_at) VALUES(?,?,?,?)", id, status, String(detail || "").slice(0, 300), Date.now());
function mapItems(cfg, data) {
  const f = cfg.fields || { event_id: "id", number: "number", message: "message", timestamp: "timestamp" };
  const arr = cfg.items_path ? getPath(data, cfg.items_path) : data;
  return (Array.isArray(arr) ? arr : [arr]).filter(Boolean).slice(0, 200).map((it) => ({ event_id: getPath(it, f.event_id), number: getPath(it, f.number), message: getPath(it, f.message), timestamp: getPath(it, f.timestamp) }));
}
async function ingest(req, env, ctx, id) {
  if (req.method !== "POST") return notFound();
  const api = await one(env, "SELECT * FROM api_configs WHERE id=? AND enabled=1", id);
  if (!api) return notFound();
  const cfg = JSON.parse(api.config || "{}"), sec = await getSecret(env, id);
  const raw = await req.text(); if (raw.length > 200000) return J({ error: "too_large" }, 413);
  const sig = (req.headers.get((cfg.signature_header || "x-signature").toLowerCase()) || "").toLowerCase();
  if (!sec.webhook_secret || !safeEq(sig, await hmac(sec.webhook_secret, raw))) { await apiLog(env, id, "unauthorized", ip(req)); return J({ error: "unauthorized" }, 401); }
  let data; try { data = JSON.parse(raw); } catch { return J({ error: "bad_json" }, 400); }
  const out = {};
  for (const ev of mapItems(cfg, data)) { const r = await processEvent(env, ctx, id, ev); out[r] = (out[r] || 0) + 1; await apiLog(env, id, r, "event " + String(ev.event_id).slice(0, 60)); }
  return J({ ok: true, result: out });
}
async function pollApis(env, ctx) {
  for (const api of await all(env, "SELECT * FROM api_configs WHERE enabled=1")) {
    const cfg = JSON.parse(api.config || "{}"); if (cfg.mode !== "poll" || !cfg.url) continue;
    try {
      const sec = await getSecret(env, api.id);
      const r = await fetch(cfg.url, { headers: { accept: "application/json", ...(sec.headers || {}) }, signal: AbortSignal.timeout(10000) });
      if (!r.ok) { await apiLog(env, api.id, "http_" + r.status, "poll"); continue; }
      for (const ev of mapItems(cfg, await r.json())) { const s = await processEvent(env, ctx, api.id, ev); if (s !== "duplicate" && s !== "no_match") await apiLog(env, api.id, s, "event " + String(ev.event_id).slice(0, 60)); }
    } catch (e) { await apiLog(env, api.id, "poll_error", e.message); }
  }
}

/* ───────────── leaderboard / public ───────────── */
function range(period) {
  const t = dhakaDay();
  if (period === "yesterday") return [addDays(t, -1), addDays(t, -1)];
  if (period === "week") return [addDays(t, -7), addDays(t, -1)];
  return [t, t];
}
async function leaderboard(env, period) {
  const [a, b] = range(period);
  return all(env, "SELECT u.id,u.name,u.username,COUNT(*) traffic FROM traffic_records t JOIN users u ON u.id=t.user_id WHERE t.day BETWEEN ? AND ? GROUP BY u.id ORDER BY traffic DESC,u.id LIMIT 100", a, b);
}
async function publicProfile(env, id) {
  const u = await one(env, "SELECT id,name,username FROM users WHERE id=?", id); if (!u) return null;
  const c = async (p) => { const [a, b] = range(p); return (await one(env, "SELECT COUNT(*) c FROM traffic_records WHERE user_id=? AND day BETWEEN ? AND ?", id, a, b)).c; };
  const [wa, wb] = range("week");
  const best = await one(env, "SELECT day,COUNT(*) c FROM traffic_records WHERE user_id=? AND day BETWEEN ? AND ? GROUP BY day ORDER BY c DESC,day DESC LIMIT 1", id, wa, wb);
  return { id: u.id, name: u.name, username: u.username, today: await c("today"), yesterday: await c("yesterday"), week: await c("week"), best_day: best ? { day: best.day, count: best.c } : null };
}

/* ───────────── withdrawals ───────────── */
async function submitWithdraw(env, u, b) {
  const set = await settings(env);
  if (set.withdraw_enabled !== "1") return { error: "withdraw_off" };
  const amount = toUnits(b.amount), min = +set.min_withdraw;
  const acct = String(b.account || "").trim();
  if (!(amount > 0) || amount < min) return { error: "below_min" };
  if (acct.length < 3 || acct.length > 64 || /[<>"'\\]/.test(acct)) return { error: "bad_account" };
  const pm = await one(env, "SELECT id,name FROM payment_methods WHERE id=? AND active=1", +b.method_id);
  if (!pm) return { error: "bad_method" };
  const hold = await run(env, "UPDATE balances SET held=held+? WHERE user_id=? AND notification_balance+referral_balance-held>=?", amount, u.id, amount);
  if (!hold.meta.changes) return { error: "insufficient" };
  const now = Date.now();
  try {
    await env.DB.batch([
      q(env, "INSERT INTO withdrawals(user_id,method_id,method_name,account,amount,status,created_at) VALUES(?,?,?,?,?,'pending',?)", u.id, pm.id, pm.name, acct, amount, now),
      q(env, "INSERT INTO transactions(user_id,type,amount,ref,created_at) VALUES(?,'withdraw_hold',?,?,?)", u.id, -amount, "wd", now),
    ]);
  } catch { await run(env, "UPDATE balances SET held=held-? WHERE user_id=?", amount, u.id); return { error: "failed" }; }
  return { ok: true };
}
async function decideWithdraw(env, id, approve, adminUser) {
  const w = await one(env, "SELECT * FROM withdrawals WHERE id=?", id); if (!w) return { error: "not_found" };
  const now = Date.now();
  const claim = await run(env, "UPDATE withdrawals SET status=?,decided_by=?,decided_at=? WHERE id=? AND status='pending'", approve ? "approved" : "rejected", adminUser.id, now, id);
  if (!claim.meta.changes) return { error: "already_decided" };
  if (approve) {
    await env.DB.batch([
      q(env, "UPDATE balances SET held=held-?,notification_balance=notification_balance-MIN(notification_balance,?),referral_balance=referral_balance-(?-MIN(notification_balance,?)) WHERE user_id=?", w.amount, w.amount, w.amount, w.amount, w.user_id),
      q(env, "INSERT INTO transactions(user_id,type,amount,ref,created_at) VALUES(?,'withdraw_paid',0,?,?)", w.user_id, "wd:" + id, now),
    ]);
  } else {
    await env.DB.batch([
      q(env, "UPDATE balances SET held=held-? WHERE user_id=?", w.amount, w.user_id),
      q(env, "INSERT INTO transactions(user_id,type,amount,ref,created_at) VALUES(?,'withdraw_release',?,?,?)", w.user_id, w.amount, "wd:" + id, now),
    ]);
  }
  return { ok: true };
}

/* ───────────── user API router ───────────── */
async function userApi(req, env, ctx, p) {
  const url = new URL(req.url), m = req.method;
  if (p === "/api/auth/request" && m === "POST") return authRequest(req, env);
  if (p === "/api/auth/verify" && m === "POST") return authVerify(req, env);
  if (p === "/api/public/leaderboard") { const per = ["today", "yesterday", "week"].includes(url.searchParams.get("period")) ? url.searchParams.get("period") : "today"; return J({ rows: await leaderboard(env, per) }); }
  let mt;
  if ((mt = p.match(/^\/api\/public\/user\/(\d+)$/))) { const r = await publicProfile(env, +mt[1]); return r ? J(r) : J({ error: "not_found" }, 404); }
  if ((mt = p.match(/^\/api\/avatar\/(\d+)$/))) {
    const u = await one(env, "SELECT photo_file_id FROM users WHERE id=?", +mt[1]); if (!u || !u.photo_file_id) return notFound();
    const f = await tg(env, "getFile", { file_id: u.photo_file_id }); if (!f.result) return notFound();
    const r = await fetch("https://api.telegram.org/file/bot" + env.BOT_TOKEN + "/" + f.result.file_path);
    return new Response(r.body, { headers: { "content-type": "image/jpeg", "cache-control": "public, max-age=3600", ...SEC } });
  }
  if ((mt = p.match(/^\/api\/pm-logo\/(\d+)$/))) {
    const r = await one(env, "SELECT logo,logo_mime FROM payment_methods WHERE id=?", +mt[1]); if (!r || !r.logo) return notFound();
    return new Response(Uint8Array.from(atob(r.logo), (c) => c.charCodeAt(0)), { headers: { "content-type": r.logo_mime, "cache-control": "public, max-age=3600", ...SEC } });
  }
  const u = await auth(req, env);
  if (p === "/api/me") { if (!u) return J({ user: null, bot: env.BOT_USERNAME }); await run(env, "UPDATE users SET last_seen=? WHERE id=?", Date.now(), u.id); const adm = await adminOf(env, u); return J({ user: { id: u.id, name: u.name, username: u.username, premium: u.premium === 1, blocked: !!u.blocked, ref_code: u.ref_code }, csrf: u.csrf, bot: env.BOT_USERNAME, admin: !!adm }); }
  if (!u) return J({ error: "unauthorized" }, 401);
  if (!csrfOK(req, u)) return J({ error: "csrf" }, 403);
  if (p === "/api/auth/logout") { await run(env, "UPDATE user_sessions SET revoked=1 WHERE id=?", u.sid); return J({ ok: true }, 200, clearCookie); }
  if (p === "/api/auth/logout-all") { await run(env, "UPDATE user_sessions SET revoked=1 WHERE user_id=?", u.id); return J({ ok: true }, 200, clearCookie); }
  const set = await settings(env);
  if (p === "/api/services") return J({ rows: await all(env, "SELECT id,name FROM services WHERE active=1 ORDER BY name") });
  if (p === "/api/combos") {
    const sid = +url.searchParams.get("service_id");
    const rows = await all(env, "SELECT r.id range_id,r.name range_name,n.country_code,n.country_name,COUNT(*) available,sr.normal_rate,sr.premium_rate FROM numbers n JOIN number_ranges r ON r.id=n.range_id JOIN service_range_rates sr ON sr.service_id=n.service_id AND sr.range_id=n.range_id AND sr.active=1 JOIN services s ON s.id=n.service_id AND s.active=1 WHERE n.service_id=? AND n.status='available' GROUP BY n.range_id,n.country_code ORDER BY n.country_name,r.name", sid);
    const prem = set.premium_enabled === "1" && u.premium === 1;
    return J({ rows: rows.map((x) => ({ range_id: x.range_id, range: x.range_name, country_code: x.country_code, country_name: x.country_name, available: x.available, rate: (prem ? x.premium_rate : x.normal_rate) / UNIT })) });
  }
  if (p === "/api/assignment") return J(await assignmentView(env, u) || { assignment: null });
  if (p === "/api/assign" && m === "POST") {
    if (u.blocked) return J({ error: "blocked" }, 403);
    if (!(await rateLimit(env, "as:" + u.id, 30, 60))) return J({ error: "too_many" }, 429);
    const b = await body(req); if (!b) return J({ error: "bad_request" }, 400);
    await expireFor(env, u.id);
    if (await one(env, "SELECT id FROM number_assignments WHERE user_id=? AND status='active'", u.id)) return J({ error: "active_exists" }, 409);
    const r = await doAssign(env, u, b); if (r.error) return J(r, 400);
    push(env, ctx, "u:" + u.id, { type: "assignment" }); return J({ ok: true });
  }
  if (p === "/api/assign/change" && m === "POST") {
    if (u.blocked) return J({ error: "blocked" }, 403);
    if (!(await rateLimit(env, "as:" + u.id, 30, 60))) return J({ error: "too_many" }, 429);
    const a = await one(env, "SELECT * FROM number_assignments WHERE user_id=? AND status='active' ORDER BY id DESC LIMIT 1", u.id);
    if (!a) return J({ error: "no_assignment" }, 400);
    const sel = { service_id: a.service_id, range_id: a.range_id, country: a.country_code };
    const old = await releaseAsg(env, a.id, "changed");
    let r = await doAssign(env, u, sel, old);
    if (r.error === "no_numbers") r = await doAssign(env, u, sel, []);
    if (r.error) return J(r, 400);
    push(env, ctx, "u:" + u.id, { type: "assignment" }); return J({ ok: true });
  }
  if (p === "/api/assign/release" && m === "POST") {
    const a = await one(env, "SELECT id FROM number_assignments WHERE user_id=? AND status='active'", u.id);
    if (a) await releaseAsg(env, a.id, "cancelled");
    return J({ ok: true });
  }
  if (p === "/api/balance") {
    const b = await one(env, "SELECT * FROM balances WHERE user_id=?", u.id);
    const tx = await all(env, "SELECT type,amount,rate,created_at FROM transactions WHERE user_id=? ORDER BY id DESC LIMIT 60", u.id);
    return J({ notification: b.notification_balance / UNIT, referral: b.referral_balance / UNIT, total: (b.notification_balance + b.referral_balance) / UNIT, held: b.held / UNIT, available: (b.notification_balance + b.referral_balance - b.held) / UNIT, tx: tx.map((t) => ({ ...t, amount: t.amount / UNIT })) });
  }
  if (p === "/api/referrals") {
    const cnt = await one(env, "SELECT COUNT(*) c FROM referrals WHERE referrer_id=?", u.id);
    const rows = await all(env, "SELECT c.amount,c.pct,c.created_at,x.name FROM referral_commissions c JOIN users x ON x.id=c.referred_id WHERE c.referrer_id=? ORDER BY c.id DESC LIMIT 60", u.id);
    const sum = await one(env, "SELECT COALESCE(SUM(amount),0) s FROM referral_commissions WHERE referrer_id=?", u.id);
    return J({ link: "https://t.me/" + env.BOT_USERNAME + "?start=ref_" + u.ref_code, count: cnt.c, total: sum.s / UNIT, rows: rows.map((r) => ({ ...r, amount: r.amount / UNIT })) });
  }
  if (p === "/api/withdraw/info") return J({ enabled: set.withdraw_enabled === "1", min: +set.min_withdraw / UNIT, methods: await all(env, "SELECT id,name,(logo IS NOT NULL) has_logo FROM payment_methods WHERE active=1 ORDER BY sort,id") });
  if (p === "/api/withdraw" && m === "POST") {
    if (u.blocked) return J({ error: "blocked" }, 403);
    if (!(await rateLimit(env, "wd:" + u.id, 5, 600))) return J({ error: "too_many" }, 429);
    const b = await body(req); if (!b) return J({ error: "bad_request" }, 400);
    const r = await submitWithdraw(env, u, b); return J(r, r.error ? 400 : 200);
  }
  if (p === "/api/withdrawals") return J({ rows: (await all(env, "SELECT method_name,account,amount,status,created_at FROM withdrawals WHERE user_id=? ORDER BY id DESC LIMIT 50", u.id)).map((x) => ({ ...x, amount: x.amount / UNIT })) });
  return notFound();
}

/* ───────────── backup & restore ───────────── */
// Order respects foreign keys (parents first). Secrets (api_secrets), sessions, login codes and rate limits are NEVER exported.
const BK_TABLES = ["settings", "users", "services", "number_ranges", "service_range_rates", "number_assignments", "numbers", "authorized_events", "messages", "traffic_records", "balances", "payment_methods", "withdrawals", "transactions", "referrals", "referral_commissions", "api_configs", "api_logs", "admin_users", "admin_permissions", "admin_activity_logs"];
const SNAP_LIMIT = 20000;
async function makeBackup(env, kind) {
  const info = {}; for (const t of BK_TABLES) info[t] = (await all(env, "PRAGMA table_info(" + t + ")")).map((c) => c.name);
  // One D1 batch = one transaction snapshot → consistent across all tables when every table fits in a single page.
  const first = await env.DB.batch(BK_TABLES.map((t) => q(env, "SELECT rowid AS _r,* FROM " + t + " ORDER BY rowid LIMIT " + SNAP_LIMIT)));
  const tables = {}; let consistent = true;
  for (let i = 0; i < BK_TABLES.length; i++) {
    const t = BK_TABLES[i]; let rows = first[i].results; let all_ = rows.slice();
    while (rows.length === SNAP_LIMIT) { consistent = false; rows = await all(env, "SELECT rowid AS _r,* FROM " + t + " WHERE rowid>? ORDER BY rowid LIMIT " + SNAP_LIMIT, rows[rows.length - 1]._r); all_ = all_.concat(rows); }
    tables[t] = { columns: info[t], rows: all_.map((r) => info[t].map((c) => r[c])) };
  }
  const schema = (await all(env, "SELECT type,name,sql FROM sqlite_master WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_cf_%' AND name NOT IN ('api_secrets','user_sessions','login_codes','rate_limits')")).map((s) => s.sql);
  const now = new Date();
  const doc = JSON.stringify({ format: "nsteam-backup", schema_version: SCHEMA_VERSION, created_at: now.toISOString(), consistent, schema, tables });
  const key = "backups/nsteam-" + now.toISOString().replace(/[-:]/g, "").replace(/\..+/, "").replace("T", "-") + "-" + kind + ".json";
  await env.BACKUPS.put(key, doc, { httpMetadata: { contentType: "application/json" }, customMetadata: { kind, created: now.toISOString() } });
  return { key, doc, size: doc.length };
}
async function listBackups(env) {
  const l = await env.BACKUPS.list({ prefix: "backups/", limit: 500, include: ["customMetadata"] });
  return l.objects.map((o) => ({ key: o.key, size: o.size, uploaded: o.uploaded, kind: (o.customMetadata && o.customMetadata.kind) || "" })).sort((a, b) => (a.key < b.key ? 1 : -1));
}
async function validateBackup(env, data) {
  if (!data || data.format !== "nsteam-backup") return "Not an NS TEAM backup file";
  if (data.schema_version !== SCHEMA_VERSION) return "Incompatible schema version " + data.schema_version + " (expected " + SCHEMA_VERSION + ")";
  if (!data.tables || typeof data.tables !== "object") return "Missing tables";
  for (const t of BK_TABLES) {
    const bt = data.tables[t]; if (!bt || !Array.isArray(bt.columns) || !Array.isArray(bt.rows)) return "Missing table: " + t;
    const cur = (await all(env, "PRAGMA table_info(" + t + ")")).map((c) => c.name);
    if (cur.length !== bt.columns.length || cur.some((c, i) => c !== bt.columns[i])) return "Column mismatch in table " + t;
    for (const r of bt.rows) if (!Array.isArray(r) || r.length !== cur.length) return "Corrupt row in table " + t;
  }
  return null;
}
async function applyBackup(env, data) {
  const PR = () => q(env, "PRAGMA defer_foreign_keys=ON");
  await env.DB.batch([PR(), q(env, "DELETE FROM user_sessions"), q(env, "DELETE FROM login_codes"), ...[...BK_TABLES].reverse().map((t) => q(env, "DELETE FROM " + t))]);
  for (const t of BK_TABLES) {
    const { columns, rows } = data.tables[t]; if (!rows.length) continue;
    const sql = "INSERT INTO " + t + "(" + columns.join(",") + ") VALUES(" + columns.map(() => "?").join(",") + ")";
    for (let i = 0; i < rows.length; i += 200) await env.DB.batch([PR(), ...rows.slice(i, i + 200).map((r) => q(env, sql, ...r))]);
  }
}
async function verifyDb(env, data) {
  const ic = await all(env, "PRAGMA integrity_check"); if (!ic.length || ic[0].integrity_check !== "ok") return "integrity_check failed";
  if ((await all(env, "PRAGMA foreign_key_check")).length) return "foreign_key_check failed";
  for (const t of BK_TABLES) { const c = (await one(env, "SELECT COUNT(*) c FROM " + t)).c; if (c !== data.tables[t].rows.length) return "row count mismatch in " + t; }
  return null;
}
async function restoreBackup(env, data) {
  const bad = await validateBackup(env, data); if (bad) return { error: bad };
  const pre = await makeBackup(env, "pre-restore"); // 1) safety copy of the current database
  try {
    await applyBackup(env, data);
    const v = await verifyDb(env, data); if (v) throw new Error(v);
  } catch (e) {
    try { await applyBackup(env, JSON.parse(pre.doc)); } catch {}
    return { error: "Restore failed and was rolled back: " + e.message, pre_restore: pre.key };
  }
  return { ok: true, pre_restore: pre.key };
}
async function autoBackup(env) {
  await makeBackup(env, "auto");
  const autos = (await listBackups(env)).filter((b) => b.kind === "auto");
  for (const b of autos.slice(30)) await env.BACKUPS.delete(b.key);
}

/* ───────────── admin API ───────────── */
const rangeMs = (from, to) => [Date.parse(from + "T00:00:00+06:00"), Date.parse(to + "T23:59:59.999+06:00")];
const DAYX = "strftime('%Y-%m-%d',(created_at+21600000)/1000,'unixepoch')";
function imgFromDataUrl(s) {
  const m = /^data:(image\/(png|jpeg|webp));base64,([A-Za-z0-9+/=]+)$/.exec(s || ""); if (!m || m[3].length > 200000) return null;
  const b = Uint8Array.from(atob(m[3]), (c) => c.charCodeAt(0));
  const ok = (m[2] === "png" && b[0] === 0x89 && b[1] === 0x50) || (m[2] === "jpeg" && b[0] === 0xff && b[1] === 0xd8) || (m[2] === "webp" && b[0] === 0x52 && b[1] === 0x49);
  return ok ? { mime: m[1], b64: m[3] } : null;
}
async function uploadNumbers(env, b) {
  const sid = +b.service_id, name = String(b.range || "").trim().toUpperCase();
  if (!(await one(env, "SELECT id FROM services WHERE id=?", sid))) return { error: "service_required" };
  if (!/^[A-Z0-9 _-]{1,30}$/.test(name)) return { error: "bad_range" };
  const nr = toUnits(b.normal_rate), pr = toUnits(b.premium_rate);
  if (!(nr >= 0) || !(pr >= 0)) return { error: "bad_rate" };
  const lines = String(b.text || "").split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
  if (!lines.length) return { error: "empty_file" }; if (lines.length > 10000) return { error: "max_10000_lines_per_upload" };
  await run(env, "INSERT OR IGNORE INTO number_ranges(name) VALUES(?)", name);
  const rid = (await one(env, "SELECT id FROM number_ranges WHERE name=?", name)).id, now = Date.now();
  await run(env, "INSERT INTO service_range_rates(service_id,range_id,normal_rate,premium_rate,active) VALUES(?,?,?,?,1) ON CONFLICT(service_id,range_id) DO UPDATE SET normal_rate=excluded.normal_rate,premium_rate=excluded.premium_rate", sid, rid, nr, pr);
  const res = { total: lines.length, uploaded: 0, duplicate: 0, failed: 0 }, seen = new Set(), stm = [];
  for (const ln of lines) {
    const n = normNum(ln), c = /^\d{7,15}$/.test(n) ? detectCountry(n) : null;
    if (!c) { res.failed++; continue; }
    const k = n + "|" + c.iso; if (seen.has(k)) { res.duplicate++; continue; } seen.add(k);
    stm.push(q(env, "INSERT OR IGNORE INTO numbers(number,service_id,range_id,country_code,country_name,status,created_at) VALUES(?,?,?,?,?,'available',?)", n, sid, rid, c.iso, c.name, now));
  }
  for (let i = 0; i < stm.length; i += 250) for (const r of await env.DB.batch(stm.slice(i, i + 250))) { if (r.meta.changes) res.uploaded++; else res.duplicate++; }
  return res;
}
async function adminStats(env) {
  const t = dhakaDay(), since = Date.now() - DAY, ms30 = Date.now() - 30 * DAY;
  const c = async (sql, ...p) => (await one(env, sql, ...p)).c;
  return {
    total_users: await c("SELECT COUNT(*) c FROM users"), active_users: await c("SELECT COUNT(*) c FROM users WHERE last_seen>?", since),
    today_notifications: await c("SELECT COUNT(*) c FROM traffic_records WHERE day=?", t),
    assigned_numbers: await c("SELECT COUNT(*) c FROM numbers WHERE status='assigned'"), pending_withdrawals: await c("SELECT COUNT(*) c FROM withdrawals WHERE status='pending'"),
    number_status: await all(env, "SELECT status,COUNT(*) c FROM numbers GROUP BY status"),
    daily: await all(env, "SELECT " + DAYX + " d,COUNT(*) c FROM transactions WHERE type='notification' AND created_at>? GROUP BY d ORDER BY d", ms30),
    monthly: await all(env, "SELECT substr(" + DAYX + ",1,7) d,COUNT(*) c FROM transactions WHERE type='notification' AND created_at>? GROUP BY d ORDER BY d", Date.now() - 365 * DAY),
    registrations: await all(env, "SELECT " + DAYX + " d,COUNT(*) c FROM users WHERE created_at>? GROUP BY d ORDER BY d", Date.now() - 7 * DAY),
    top_users: await all(env, "SELECT u.id,u.name,COUNT(*) c FROM traffic_records t JOIN users u ON u.id=t.user_id WHERE t.day=? GROUP BY u.id ORDER BY c DESC LIMIT 5", t),
    recent: await all(env, "SELECT t.type,t.created_at,u.name FROM transactions t JOIN users u ON u.id=t.user_id ORDER BY t.id DESC LIMIT 8"),
    apis: await all(env, "SELECT a.id,a.name,a.enabled,(SELECT status FROM api_logs WHERE api_id=a.id ORDER BY id DESC LIMIT 1) last_status,(SELECT created_at FROM api_logs WHERE api_id=a.id ORDER BY id DESC LIMIT 1) last_at FROM api_configs a"),
    admin_activity: await all(env, "SELECT l.action,l.target,l.created_at,u.name FROM admin_activity_logs l JOIN users u ON u.id=l.admin_user_id ORDER BY l.id DESC LIMIT 6"),
  };
}
async function report(env, type, from, to) {
  const [a, b] = rangeMs(from, to); const M = (c) => "ROUND(" + c + "/10000.0,4)";
  if (type === "daily") return { title: "Daily Traffic Report", cols: ["Date", "Events", "Earnings"], rows: (await all(env, "SELECT " + DAYX + " d,COUNT(*) e," + M("SUM(amount)") + " s FROM transactions WHERE type='notification' AND created_at BETWEEN ? AND ? GROUP BY d ORDER BY d", a, b)).map((r) => [r.d, r.e, r.s]) };
  if (type === "users") return { title: "User Report", cols: ["ID", "Name", "Events", "Earnings", "Balance"], rows: (await all(env, "SELECT u.id,u.name,COUNT(t.id) e," + M("COALESCE(SUM(t.amount),0)") + " s," + M("(b.notification_balance+b.referral_balance)") + " bal FROM users u LEFT JOIN transactions t ON t.user_id=u.id AND t.type='notification' AND t.created_at BETWEEN ? AND ? JOIN balances b ON b.user_id=u.id GROUP BY u.id ORDER BY e DESC LIMIT 2000", a, b)).map((r) => [r.id, r.name, r.e, r.s, r.bal]) };
  if (type === "transactions") return { title: "Transaction Report", cols: ["Time", "User", "Type", "Amount"], rows: (await all(env, "SELECT t.created_at,u.name," + "t.type," + M("t.amount") + " amt FROM transactions t JOIN users u ON u.id=t.user_id WHERE t.created_at BETWEEN ? AND ? ORDER BY t.id DESC LIMIT 3000", a, b)).map((r) => [new Date(r.created_at + 6 * 3600000).toISOString().slice(0, 16).replace("T", " "), r.name, r.type, r.amt]) };
  if (type === "withdrawals") return { title: "Withdrawal Report", cols: ["Time", "User", "Method", "Amount", "Status"], rows: (await all(env, "SELECT w.created_at,u.name,w.method_name," + M("w.amount") + " amt,w.status FROM withdrawals w JOIN users u ON u.id=w.user_id WHERE w.created_at BETWEEN ? AND ? ORDER BY w.id DESC LIMIT 3000", a, b)).map((r) => [new Date(r.created_at + 6 * 3600000).toISOString().slice(0, 16).replace("T", " "), r.name, r.method_name, r.amt, r.status]) };
  if (type === "referrals") return { title: "Referral Report", cols: ["Referrer", "Referred users", "Commission events", "Commission"], rows: (await all(env, "SELECT u.name,(SELECT COUNT(*) FROM referrals r WHERE r.referrer_id=u.id) refs,COUNT(c.id) ev," + M("COALESCE(SUM(c.amount),0)") + " s FROM referral_commissions c JOIN users u ON u.id=c.referrer_id WHERE c.created_at BETWEEN ? AND ? GROUP BY u.id ORDER BY s DESC LIMIT 2000", a, b)).map((r) => [r.name, r.refs, r.ev, r.s]) };
  return null;
}
async function adminApi(req, env, ctx, p) {
  const u = await auth(req, env), adm = await adminOf(env, u);
  if (!adm) return notFound();
  if (!csrfOK(req, u)) return J({ error: "csrf" }, 403);
  const url = new URL(req.url), m = req.method, sp = url.searchParams;
  const need = (perm) => (adm.perms.has(perm) ? null : J({ error: "forbidden" }, 403));
  const mainOnly = () => (adm.main ? null : J({ error: "forbidden" }, 403));
  const log = (a, t, d) => logAdmin(env, req, u, a, t, d);
  let f;
  if (p === "/admin/api/whoami") return J({ main: adm.main, perms: [...adm.perms], csrf: u.csrf, name: u.name });
  if (p === "/admin/api/stats") return J(await adminStats(env));

  if (p === "/admin/api/users") {
    if ((f = need("users"))) return f; const s = "%" + (sp.get("q") || "").replace(/[%_]/g, "") + "%", off = Math.max(0, +sp.get("page") || 0) * 40;
    return J({ rows: await all(env, "SELECT id,tg_id,name,username,premium,blocked,created_at,last_seen,(SELECT COUNT(*) FROM traffic_records t WHERE t.user_id=users.id AND t.day=?) today FROM users WHERE name LIKE ? OR username LIKE ? OR tg_id LIKE ? ORDER BY id DESC LIMIT 40 OFFSET ?", dhakaDay(), s, s, s, off) });
  }
  if (p === "/admin/api/user") {
    if ((f = need("users"))) return f; const id = +sp.get("id"); const usr = await one(env, "SELECT id,tg_id,name,username,premium,blocked,block_reason,blocked_at,created_at,last_seen FROM users WHERE id=?", id); if (!usr) return J({ error: "not_found" }, 404);
    const bal = await one(env, "SELECT * FROM balances WHERE user_id=?", id);
    return J({ user: usr, profile: await publicProfile(env, id), balance: { notification: bal.notification_balance / UNIT, referral: bal.referral_balance / UNIT, held: bal.held / UNIT, total: (bal.notification_balance + bal.referral_balance) / UNIT },
      referrer: await one(env, "SELECT u.id,u.name FROM referrals r JOIN users u ON u.id=r.referrer_id WHERE r.referred_id=?", id), referred_count: (await one(env, "SELECT COUNT(*) c FROM referrals WHERE referrer_id=?", id)).c,
      withdrawals: (await all(env, "SELECT id,method_name,account,amount,status,created_at FROM withdrawals WHERE user_id=? ORDER BY id DESC LIMIT 30", id)).map((w) => ({ ...w, amount: w.amount / UNIT })) });
  }
  if (p === "/admin/api/user/block" && m === "POST") {
    if ((f = need("users"))) return f; const b = await body(req) || {}; const id = +b.id;
    const t = await one(env, "SELECT id,tg_id FROM users WHERE id=?", id); if (!t) return J({ error: "not_found" }, 404);
    if (String(t.tg_id) === String(env.MAIN_ADMIN_ID)) return J({ error: "cannot_block_main_admin" }, 400);
    if (b.block) {
      await run(env, "UPDATE users SET blocked=1,block_reason=?,blocked_at=? WHERE id=?", String(b.reason || "").slice(0, 200), Date.now(), id);
      await run(env, "UPDATE user_sessions SET revoked=1 WHERE user_id=?", id);
      const a = await one(env, "SELECT id FROM number_assignments WHERE user_id=? AND status='active'", id); if (a) await releaseAsg(env, a.id, "cancelled");
    } else await run(env, "UPDATE users SET blocked=0,block_reason=NULL,blocked_at=NULL WHERE id=?", id);
    await log(b.block ? "block_user" : "unblock_user", id, b.reason); return J({ ok: true });
  }

  if (p === "/admin/api/services") {
    if ((f = need("services"))) return f;
    return J({ services: await all(env, "SELECT * FROM services ORDER BY name"), ranges: await all(env, "SELECT * FROM number_ranges ORDER BY name"),
      rates: (await all(env, "SELECT sr.*,s.name service,r.name range FROM service_range_rates sr JOIN services s ON s.id=sr.service_id JOIN number_ranges r ON r.id=sr.range_id ORDER BY s.name,r.name")).map((x) => ({ ...x, normal_rate: x.normal_rate / UNIT, premium_rate: x.premium_rate / UNIT })) });
  }
  if (p === "/admin/api/service" && m === "POST") {
    if ((f = need("services"))) return f; const b = await body(req) || {}; const name = String(b.name || "").trim();
    if (!/^[\w .&-]{1,40}$/.test(name)) return J({ error: "bad_name" }, 400);
    try { if (b.id) await run(env, "UPDATE services SET name=?,active=? WHERE id=?", name, b.active ? 1 : 0, +b.id); else await run(env, "INSERT INTO services(name,active,created_at) VALUES(?,?,?)", name, b.active === false ? 0 : 1, Date.now()); } catch { return J({ error: "name_exists" }, 400); }
    await log(b.id ? "edit_service" : "create_service", b.id || name, name); return J({ ok: true });
  }
  if (p === "/admin/api/service/delete" && m === "POST") {
    if ((f = need("services"))) return f; const b = await body(req) || {};
    if ((await one(env, "SELECT COUNT(*) c FROM numbers WHERE service_id=?", +b.id)).c) return J({ error: "service_has_numbers_deactivate_instead" }, 400);
    await env.DB.batch([q(env, "DELETE FROM service_range_rates WHERE service_id=?", +b.id), q(env, "DELETE FROM services WHERE id=?", +b.id)]); await log("delete_service", b.id, ""); return J({ ok: true });
  }
  if (p === "/admin/api/rate" && m === "POST") {
    if ((f = need("rates"))) return f; const b = await body(req) || {}; const nr = toUnits(b.normal_rate), pr = toUnits(b.premium_rate);
    if (!(nr >= 0) || !(pr >= 0)) return J({ error: "bad_rate" }, 400);
    await run(env, "UPDATE service_range_rates SET normal_rate=?,premium_rate=?,active=? WHERE id=?", nr, pr, b.active ? 1 : 0, +b.id); await log("edit_rate", b.id, nr + "/" + pr); return J({ ok: true });
  }
  if (p === "/admin/api/numbers/overview") {
    if ((f = need("numbers"))) return f;
    return J({ rows: await all(env, "SELECT s.name service,r.name range,n.country_name,n.status,COUNT(*) c FROM numbers n JOIN services s ON s.id=n.service_id JOIN number_ranges r ON r.id=n.range_id GROUP BY n.service_id,n.range_id,n.country_code,n.status ORDER BY s.name,r.name,n.country_name") });
  }
  if (p === "/admin/api/numbers/upload" && m === "POST") {
    if ((f = need("numbers"))) return f; const b = await body(req); if (!b) return J({ error: "too_large" }, 413);
    const r = await uploadNumbers(env, b); if (r.error) return J(r, 400); await log("upload_numbers", b.service_id, JSON.stringify(r)); return J(r);
  }

  if (p === "/admin/api/apis") {
    if ((f = need("api"))) return f; const origin = url.origin;
    return J({ rows: (await all(env, "SELECT id,name,enabled,config FROM api_configs ORDER BY id")).map((a) => ({ id: a.id, name: a.name, enabled: a.enabled, config: JSON.parse(a.config || "{}"), ingest_url: origin + "/api/ingest/" + a.id })) });
  }
  if (p === "/admin/api/api" && m === "POST") {
    if ((f = need("api"))) return f; const b = await body(req) || {}; const name = String(b.name || "").trim().slice(0, 40);
    if (!name || !["webhook", "poll"].includes(b.mode)) return J({ error: "bad_input" }, 400);
    if (b.mode === "poll" && !/^https:\/\/[a-z0-9.-]+\.[a-z]{2,}(\/|$)/i.test(b.url || "")) return J({ error: "https_url_required" }, 400);
    const fl = b.fields || {}; const cfg = { mode: b.mode, url: b.url || "", signature_header: String(b.signature_header || "x-signature").slice(0, 40), items_path: String(b.items_path || "").slice(0, 80), fields: { event_id: fl.event_id || "id", number: fl.number || "number", message: fl.message || "message", timestamp: fl.timestamp || "timestamp" } };
    let id = +b.id;
    if (id) await run(env, "UPDATE api_configs SET name=?,config=? WHERE id=?", name, JSON.stringify(cfg), id);
    else id = (await run(env, "INSERT INTO api_configs(name,config,enabled,created_at) VALUES(?,?,0,?)", name, JSON.stringify(cfg), Date.now())).meta.last_row_id;
    if (b.webhook_secret || b.headers) {
      const cur = await getSecret(env, id); if (b.webhook_secret) cur.webhook_secret = String(b.webhook_secret);
      if (b.headers) { try { const h = JSON.parse(b.headers); if (typeof h === "object") cur.headers = h; } catch { return J({ error: "headers_must_be_json" }, 400); } }
      await run(env, "INSERT INTO api_secrets(api_id,data) VALUES(?,?) ON CONFLICT(api_id) DO UPDATE SET data=excluded.data", id, await encrypt(env, JSON.stringify(cur)));
    }
    await log(b.id ? "edit_api" : "add_api", id, name); return J({ ok: true, id });
  }
  if (p === "/admin/api/api/toggle" && m === "POST") { if ((f = need("api"))) return f; const b = await body(req) || {}; await run(env, "UPDATE api_configs SET enabled=? WHERE id=?", b.enabled ? 1 : 0, +b.id); await log("toggle_api", b.id, b.enabled); return J({ ok: true }); }
  if (p === "/admin/api/api/delete" && m === "POST") { if ((f = need("api"))) return f; const b = await body(req) || {}; await env.DB.batch([q(env, "DELETE FROM api_secrets WHERE api_id=?", +b.id), q(env, "DELETE FROM api_logs WHERE api_id=?", +b.id), q(env, "DELETE FROM api_configs WHERE id=?", +b.id)]); await log("delete_api", b.id, ""); return J({ ok: true }); }
  if (p === "/admin/api/api/test" && m === "POST") {
    if ((f = need("api"))) return f; const b = await body(req) || {}; const a = await one(env, "SELECT * FROM api_configs WHERE id=?", +b.id); if (!a) return J({ error: "not_found" }, 404);
    const cfg = JSON.parse(a.config);
    if (cfg.mode !== "poll") return J({ ok: true, note: "Webhook mode: send a signed POST (HMAC-SHA256 of raw body in header " + cfg.signature_header + ") to the ingest URL." });
    const t0 = Date.now(); try { const r = await fetch(cfg.url, { headers: { accept: "application/json", ...((await getSecret(env, a.id)).headers || {}) }, signal: AbortSignal.timeout(10000) }); let n = null; try { n = mapItems(cfg, await r.json()).length; } catch {} await apiLog(env, a.id, "test_" + r.status, ""); return J({ ok: r.ok, http_status: r.status, items: n, ms: Date.now() - t0 }); } catch (e) { return J({ ok: false, error: e.message }); }
  }
  if (p === "/admin/api/api/logs") { if ((f = need("api"))) return f; return J({ rows: await all(env, "SELECT status,detail,created_at FROM api_logs WHERE api_id=? ORDER BY id DESC LIMIT 100", +sp.get("id")) }); }

  if (p === "/admin/api/withdrawals") {
    if ((f = need("withdrawals"))) return f; const st = ["pending", "approved", "rejected"].includes(sp.get("status")) ? sp.get("status") : "pending";
    return J({ rows: (await all(env, "SELECT w.id,w.method_name,w.account,w.amount,w.status,w.created_at,u.name,u.tg_id FROM withdrawals w JOIN users u ON u.id=w.user_id WHERE w.status=? ORDER BY w.id DESC LIMIT 100", st)).map((w) => ({ ...w, amount: w.amount / UNIT })) });
  }
  if (p === "/admin/api/withdrawal/decide" && m === "POST") { if ((f = need("withdrawals"))) return f; const b = await body(req) || {}; const r = await decideWithdraw(env, +b.id, !!b.approve, u); if (r.error) return J(r, 400); await log(b.approve ? "approve_withdrawal" : "reject_withdrawal", b.id, ""); return J(r); }
  if (p === "/admin/api/methods") { if ((f = need("withdrawals"))) return f; return J({ rows: await all(env, "SELECT id,name,active,(logo IS NOT NULL) has_logo FROM payment_methods ORDER BY sort,id") }); }
  if (p === "/admin/api/method" && m === "POST") {
    if ((f = need("withdrawals"))) return f; const b = await body(req); if (!b) return J({ error: "too_large" }, 413); const name = String(b.name || "").trim();
    if (!/^[\w .&-]{1,40}$/.test(name)) return J({ error: "bad_name" }, 400);
    const img = b.logo ? imgFromDataUrl(b.logo) : null; if (b.logo && !img) return J({ error: "bad_logo_png_jpg_webp_max_150kb" }, 400);
    if (b.id) { await run(env, "UPDATE payment_methods SET name=?,active=? WHERE id=?", name, b.active ? 1 : 0, +b.id); if (img) await run(env, "UPDATE payment_methods SET logo=?,logo_mime=? WHERE id=?", img.b64, img.mime, +b.id); }
    else await run(env, "INSERT INTO payment_methods(name,active,logo,logo_mime,created_at) VALUES(?,?,?,?,?)", name, 1, img ? img.b64 : null, img ? img.mime : null, Date.now());
    await log(b.id ? "edit_method" : "add_method", b.id || name, name); return J({ ok: true });
  }
  if (p === "/admin/api/method/delete" && m === "POST") { if ((f = need("withdrawals"))) return f; const b = await body(req) || {}; if ((await one(env, "SELECT COUNT(*) c FROM withdrawals WHERE method_id=?", +b.id)).c) return J({ error: "method_has_history_disable_instead" }, 400); await run(env, "DELETE FROM payment_methods WHERE id=?", +b.id); await log("delete_method", b.id, ""); return J({ ok: true }); }

  if (p === "/admin/api/settings") {
    if ((f = need("settings"))) return f; const s = await settings(env);
    if (m === "POST") {
      const b = await body(req) || {}; const w = [];
      const num = (v, lo, hi) => { const n = parseFloat(v); return isNaN(n) || n < lo || n > hi ? null : n; };
      const put = (k, v) => w.push(q(env, "INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", k, String(v)));
      if ("withdraw_enabled" in b) put("withdraw_enabled", b.withdraw_enabled ? "1" : "0");
      if ("min_withdraw" in b) { const n = num(b.min_withdraw, 0, 1e7); if (n === null) return J({ error: "bad_value" }, 400); put("min_withdraw", Math.round(n * UNIT)); }
      if ("max_numbers" in b) { const n = num(b.max_numbers, 1, 20); if (n === null) return J({ error: "bad_value" }, 400); put("max_numbers", Math.round(n)); }
      if ("assign_minutes" in b) { const n = num(b.assign_minutes, 1, 1440); if (n === null) return J({ error: "bad_value" }, 400); put("assign_minutes", Math.round(n)); }
      for (const k of ["ref_normal_pct", "ref_premium_pct"]) if (k in b) { const n = num(b[k], 0, 100); if (n === null) return J({ error: "bad_value" }, 400); put(k, n); }
      if ("premium_enabled" in b) { if ((f = need("premium"))) return f; put("premium_enabled", b.premium_enabled ? "1" : "0"); }
      if (w.length) await env.DB.batch(w); await log("edit_settings", "", JSON.stringify(b).slice(0, 300)); return J({ ok: true });
    }
    return J({ ...s, min_withdraw: +s.min_withdraw / UNIT });
  }
  if (p === "/admin/api/premium" && m === "POST") {
    if ((f = need("premium"))) return f; const b = await body(req) || {}; const id = String(b.tg_id || "").trim(); if (!/^\d{3,15}$/.test(id)) return J({ error: "invalid_id" }, 400);
    const r = await run(env, "UPDATE users SET premium=? WHERE tg_id=?", b.on ? 1 : 0, id); if (!r.meta.changes) return J({ error: "user_not_found" }, 404);
    await log(b.on ? "grant_premium" : "remove_premium", id, ""); return J({ ok: true });
  }
  if (p === "/admin/api/report") {
    if ((f = need("reports"))) return f; const from = sp.get("from"), to = sp.get("to"); if (!validDay(from) || !validDay(to) || from > to) return J({ error: "bad_range" }, 400);
    const r = await report(env, sp.get("type"), from, to); return r ? J({ ...r, from, to }) : J({ error: "bad_type" }, 400);
  }

  if (p === "/admin/api/admins") {
    if ((f = mainOnly())) return f;
    if (m === "POST") {
      const b = await body(req) || {}; const id = String(b.tg_id || "").trim(); const t = await one(env, "SELECT id FROM users WHERE tg_id=?", id);
      if (!t) return J({ error: "user_not_found_must_start_bot" }, 404); if (id === String(env.MAIN_ADMIN_ID)) return J({ error: "is_main_admin" }, 400);
      const perms = (b.perms || []).filter((x) => PERMS.includes(x));
      await run(env, "INSERT INTO admin_users(user_id,active,created_at) VALUES(?,?,?) ON CONFLICT(user_id) DO UPDATE SET active=excluded.active", t.id, b.active === false ? 0 : 1, Date.now());
      const a = await one(env, "SELECT id FROM admin_users WHERE user_id=?", t.id);
      await env.DB.batch([q(env, "DELETE FROM admin_permissions WHERE admin_id=?", a.id), ...perms.map((x) => q(env, "INSERT INTO admin_permissions(admin_id,perm) VALUES(?,?)", a.id, x))]);
      await log("save_subadmin", id, perms.join(",")); return J({ ok: true });
    }
    const rows = await all(env, "SELECT a.id,a.active,u.tg_id,u.name FROM admin_users a JOIN users u ON u.id=a.user_id ORDER BY a.id");
    for (const r of rows) r.perms = (await all(env, "SELECT perm FROM admin_permissions WHERE admin_id=?", r.id)).map((x) => x.perm);
    return J({ rows, all_perms: PERMS });
  }
  if (p === "/admin/api/admins/delete" && m === "POST") { if ((f = mainOnly())) return f; const b = await body(req) || {}; await env.DB.batch([q(env, "DELETE FROM admin_permissions WHERE admin_id=?", +b.id), q(env, "DELETE FROM admin_users WHERE id=?", +b.id)]); await log("delete_subadmin", b.id, ""); return J({ ok: true }); }
  if (p === "/admin/api/logs") { if ((f = mainOnly())) return f; return J({ rows: await all(env, "SELECT l.action,l.target,l.details,l.ip,l.created_at,u.name FROM admin_activity_logs l JOIN users u ON u.id=l.admin_user_id ORDER BY l.id DESC LIMIT 200") }); }

  // backups: main admin only
  if (p.startsWith("/admin/api/backup")) {
    if ((f = mainOnly())) return f;
    if (p === "/admin/api/backups") return J({ rows: await listBackups(env), auto: (await settings(env)).auto_backup !== "0" });
    if (p === "/admin/api/backup/create" && m === "POST") { const r = await makeBackup(env, "manual"); await log("create_backup", r.key, r.size + " bytes"); return J({ ok: true, key: r.key, size: r.size }); }
    if (p === "/admin/api/backup/export") { // create + download straight to the admin's phone/computer
      const r = await makeBackup(env, "manual"); await log("export_backup", r.key, r.size + " bytes");
      return new Response(r.doc, { headers: { "content-type": "application/json", "content-disposition": 'attachment; filename="' + r.key.split("/").pop() + '"', "cache-control": "no-store", ...SEC } });
    }
    if (p === "/admin/api/backup/download") {
      const key = sp.get("key") || ""; if (!/^backups\/[\w.-]+\.json$/.test(key)) return J({ error: "bad_key" }, 400);
      const o = await env.BACKUPS.get(key); if (!o) return notFound(); await log("download_backup", key, "");
      return new Response(o.body, { headers: { "content-type": "application/json", "content-length": String(o.size), "content-disposition": 'attachment; filename="' + key.split("/").pop() + '"', "cache-control": "no-store", ...SEC } });
    }
    if (p === "/admin/api/backup/delete" && m === "POST") { const b = await body(req) || {}; if (!/^backups\/[\w.-]+\.json$/.test(b.key || "")) return J({ error: "bad_key" }, 400); await env.BACKUPS.delete(b.key); await log("delete_backup", b.key, ""); return J({ ok: true }); }
    if (p === "/admin/api/backup/auto" && m === "POST") { const b = await body(req) || {}; await run(env, "INSERT INTO settings(key,value) VALUES('auto_backup',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", b.on ? "1" : "0"); await log("auto_backup", "", b.on); return J({ ok: true }); }
    if (p === "/admin/api/backup/restore" && m === "POST") {
      const raw = await req.text(); if (raw.length > 40_000_000) return J({ error: "too_large" }, 413);
      let b; try { b = JSON.parse(raw); } catch { return J({ error: "bad_json" }, 400); }
      let data = b.data;
      if (b.key) { if (!/^backups\/[\w.-]+\.json$/.test(b.key)) return J({ error: "bad_key" }, 400); const o = await env.BACKUPS.get(b.key); if (!o) return J({ error: "not_found" }, 404); data = JSON.parse(await o.text()); }
      const bad = await validateBackup(env, data); if (bad) return J({ error: bad }, 400);
      if (b.validate_only) return J({ ok: true, validated: true, created_at: data.created_at });
      if (b.confirm !== "RESTORE") return J({ error: "confirm_required" }, 400);
      await log("restore_backup_start", b.key || "uploaded", "");
      const r = await restoreBackup(env, data); try { await log("restore_backup_" + (r.ok ? "done" : "failed"), b.key || "uploaded", r.error || ""); } catch {} return J(r, r.error ? 500 : 200);
    }
  }
  return notFound();
}

/* ───────────── Durable Object: realtime hub (WebSocket Hibernation API) ───────────── */
export class Hub extends DurableObject {
  async fetch(request) {
    const url = new URL(request.url);
    if (url.pathname === "/ws") {
      const pair = new WebSocketPair(), uid = request.headers.get("x-user-id");
      this.ctx.acceptWebSocket(pair[1], uid ? ["public", "u:" + uid] : ["public"]);
      return new Response(null, { status: 101, webSocket: pair[0] });
    }
    if (url.pathname === "/send" && request.method === "POST") {
      const { tag, payload } = await request.json(), s = JSON.stringify(payload);
      for (const ws of this.ctx.getWebSockets(tag)) { try { ws.send(s); } catch {} }
      return new Response("ok");
    }
    return new Response("not found", { status: 404 });
  }
  webSocketMessage(ws, msg) { if (msg === "ping") ws.send("pong"); }
  webSocketClose(ws, code) { try { ws.close(code, "bye"); } catch {} }
  webSocketError(ws) { try { ws.close(1011, "error"); } catch {} }
}

/* ───────────── cron ───────────── */
async function cron(ev, env, ctx) {
  if (ev.cron === "0 20 * * *") { // 02:00 Asia/Dhaka
    if ((await settings(env)).auto_backup !== "0") await autoBackup(env);
    const keepFrom = addDays(dhakaDay(), -7), now = Date.now();
    await env.DB.batch([
      q(env, "DELETE FROM traffic_records WHERE day<?", keepFrom), // only traffic older than 7 days; users, balances, transactions, referrals, withdrawals, services, numbers and admin logs are kept
      q(env, "DELETE FROM messages WHERE created_at<?", now - 7 * DAY),
      q(env, "DELETE FROM api_logs WHERE created_at<?", now - 30 * DAY),
      q(env, "DELETE FROM login_codes WHERE expires_at<?", now), q(env, "DELETE FROM user_sessions WHERE expires_at<? OR revoked=1", now),
      q(env, "DELETE FROM rate_limits WHERE reset_at<?", Math.floor(now / 1000)),
    ]);
    return;
  }
  for (const a of await all(env, "SELECT id FROM number_assignments WHERE status='active' AND expires_at<? LIMIT 200", Date.now())) await releaseAsg(env, a.id, "expired");
  await pollApis(env, ctx);
}

/* ───────────── router ───────────── */
function htmlPage(title, script, host) {
  const nonce = rnd(16);
  const html = '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><meta name="theme-color" content="#1e9bf0"><title>' + title + '</title><link rel="icon" href="/logo.png"><style>' + CSS + '</style></head><body><div id="app"></div><script nonce="' + nonce + '">var __name=function(t){return t};(' + script.toString() + ')()</script></body></html>';
  return new Response(html, { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "content-security-policy": "default-src 'none'; script-src 'nonce-" + nonce + "'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self' wss://" + host + "; base-uri 'none'; form-action 'none'; frame-ancestors 'none'", ...SEC } });
}
async function wsUpgrade(req, env) {
  if (req.headers.get("upgrade") !== "websocket") return new Response("Expected websocket", { status: 426 });
  const o = req.headers.get("origin"); if (o && o !== new URL(req.url).origin) return new Response("Forbidden", { status: 403 });
  const u = await auth(req, env), h = new Headers();
  for (const k of ["upgrade", "connection", "sec-websocket-key", "sec-websocket-version", "sec-websocket-protocol", "sec-websocket-extensions"]) if (req.headers.get(k)) h.set(k, req.headers.get(k));
  if (u && !u.blocked) h.set("x-user-id", String(u.id)); // set server-side only; client-supplied value is never forwarded
  return hubStub(env).fetch("https://hub/ws", { headers: h });
}
async function route(req, env, ctx) {
  const url = new URL(req.url), p = url.pathname;
  if (p === "/tg/" + env.TG_WEBHOOK_SECRET && req.method === "POST") return tgHook(req, env, ctx);
  if (p === "/ws") return wsUpgrade(req, env);
  if (p === "/logo.png") { const o = await env.BACKUPS.get("assets/logo.png"); return o ? new Response(o.body, { headers: { "content-type": "image/png", "cache-control": "public, max-age=3600", ...SEC } }) : notFound(); }
  let mt; if ((mt = p.match(/^\/api\/ingest\/(\d+)$/))) return ingest(req, env, ctx, +mt[1]);
  if (p.startsWith("/api/")) return userApi(req, env, ctx, p);
  if (p === "/admin" || p === "/admin/") { const u = await auth(req, env); return (await adminOf(env, u)) ? htmlPage("NS TEAM Admin", adminClient, url.host) : notFound(); }
  if (p.startsWith("/admin/api/")) return adminApi(req, env, ctx, p);
  if (p === "/" || p === "/login") return htmlPage("NS TEAM — Together We Work", userClient, url.host);
  return notFound();
}
export default {
  async fetch(req, env, ctx) { try { return await route(req, env, ctx); } catch (e) { console.error(e); return J({ error: "server_error" }, 500); } },
  async scheduled(ev, env, ctx) { ctx.waitUntil(cron(ev, env, ctx)); },
};

/* ───────────── CSS (Sky Blue theme) ───────────── */
const CSS = `
:root{--sky:#e8f5fe;--sky2:#c9e8fb;--blue:#1e9bf0;--blue2:#0b7fd1;--navy:#0b2447;--mut:#5b7189;--line:#d4e8f6;--ok:#12a36b;--bad:#e5484d;--r:16px;--sh:0 4px 18px rgba(30,155,240,.14)}
*{box-sizing:border-box;-webkit-tap-highlight-color:transparent}html,body{margin:0;background:#fff;color:var(--navy);font:15px/1.45 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
#app{max-width:760px;margin:0 auto;padding:0 12px 40px;padding-bottom:calc(40px + env(safe-area-inset-bottom))}
header.top{position:sticky;top:0;z-index:20;background:#fff;display:flex;align-items:center;gap:10px;padding:10px 0;padding-top:calc(10px + env(safe-area-inset-top));border-bottom:1px solid var(--line)}
.logo{height:36px;max-width:150px;object-fit:contain}.logotxt{font-weight:800;color:var(--blue2);font-size:20px}.sp{flex:1}
.ib{position:relative;border:0;background:var(--sky);width:40px;height:40px;border-radius:12px;font-size:19px;cursor:pointer;color:var(--navy)}
.ib .dot{position:absolute;top:-4px;right:-4px;background:var(--bad);color:#fff;border-radius:10px;font-size:11px;min-width:18px;padding:1px 4px}
.menu{position:absolute;right:0;top:56px;background:#fff;border:1px solid var(--line);border-radius:var(--r);box-shadow:var(--sh);min-width:200px;padding:6px;display:none;z-index:30}.menu.open{display:block}
.menu a,.menu button{display:block;width:100%;text-align:left;padding:10px 12px;border:0;background:none;color:var(--navy);font:inherit;border-radius:10px;text-decoration:none;cursor:pointer}.menu a:hover,.menu button:hover{background:var(--sky)}
h1,h2,h3{margin:14px 0 8px}h2{font-size:21px}h3{font-size:16px}.mut{color:var(--mut);font-size:13px}.slogan{color:var(--mut);font-size:12px;letter-spacing:.3px}
.card{background:var(--sky);border-radius:var(--r);padding:12px;margin:10px 0;box-shadow:var(--sh)}.card.w{background:#fff;border:1px solid var(--line)}
.btn{display:inline-block;border:0;background:var(--blue);color:#fff;padding:11px 18px;border-radius:12px;font:600 15px inherit;cursor:pointer;text-decoration:none;text-align:center}.btn:hover{background:var(--blue2)}.btn.alt{background:#fff;color:var(--blue2);border:1px solid var(--blue)}.btn.sm{padding:6px 12px;font-size:13px;border-radius:10px}.btn.bad{background:var(--bad)}.btn.ok{background:var(--ok)}.btn:disabled{opacity:.5}
.btn.full{display:block;width:100%}
input,select,textarea{width:100%;padding:11px 12px;border:1px solid var(--line);border-radius:12px;font:inherit;background:#fff;color:var(--navy);margin:4px 0 8px}label{font-size:13px;color:var(--mut)}
.tabs{display:flex;gap:6px;overflow-x:auto;margin:10px 0}.tab{white-space:nowrap;border:0;background:var(--sky);color:var(--navy);padding:8px 14px;border-radius:20px;font:600 14px inherit;cursor:pointer}.tab.on{background:var(--blue);color:#fff}
.row{display:flex;align-items:center;gap:10px;padding:10px;border-radius:12px;background:#fff;border:1px solid var(--line);margin:6px 0;cursor:pointer}.rank{width:26px;text-align:center;font-weight:800;color:var(--blue2)}.av{width:36px;height:36px;border-radius:50%;background:var(--sky2);object-fit:cover;flex:none}.grow{flex:1;min-width:0}.grow b{display:block;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.num{font-weight:800}
.badge{display:inline-block;background:var(--blue);color:#fff;border-radius:20px;padding:2px 10px;font-size:12px;font-weight:700}.st{display:inline-block;border-radius:20px;padding:2px 10px;font-size:12px;font-weight:700;background:#fff;color:var(--ok);border:1px solid var(--ok)}.st.p{color:#b7791f;border-color:#b7791f}.st.r{color:var(--bad);border-color:var(--bad)}
.nhead{display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:8px;font-size:16px}
.nums{display:grid;grid-template-columns:repeat(auto-fit,minmax(0,1fr));gap:6px}.nb{background:#fff;border-radius:12px;padding:8px 6px;text-align:center;min-width:0}.nb .n{font-weight:800;font-size:13px;word-break:break-all}.nb .rt{color:var(--ok);font-size:12px;font-weight:700}.nb button{border:0;background:var(--sky);border-radius:8px;padding:3px 8px;margin-top:4px;cursor:pointer;color:var(--blue2)}
.cnt{text-align:center;font-weight:700;margin:10px 0 8px}
.mscroll{max-height:55vh;overflow-y:auto;padding-right:2px;overscroll-behavior:contain}
.msg{background:var(--sky);border-radius:14px;padding:10px;margin:8px 0}.msg .t{font-weight:700}.msg .nn{color:var(--mut);font-size:13px;margin-bottom:6px}.msg blockquote{margin:0 0 6px;background:#fff;border-left:4px solid var(--blue);border-radius:10px;padding:8px 10px;word-break:break-word;white-space:pre-wrap}.msg .d{display:flex;justify-content:space-between;align-items:center;gap:8px;font-size:12px;color:var(--mut)}
.grid3{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px}.stat{background:var(--sky);border-radius:var(--r);padding:12px;box-shadow:var(--sh)}.stat .v{font-size:22px;font-weight:800}.stat .k{font-size:12px;color:var(--mut)}
.err{color:var(--bad);font-size:13px;min-height:18px}.modal{position:fixed;inset:0;background:rgba(11,36,71,.45);display:flex;align-items:flex-end;justify-content:center;z-index:50}.modal>div{background:#fff;width:100%;max-width:520px;border-radius:20px 20px 0 0;padding:16px;max-height:85vh;overflow:auto}
table{width:100%;border-collapse:collapse;font-size:13px}th,td{padding:7px 6px;border-bottom:1px solid var(--line);text-align:left}th{background:var(--sky);color:var(--navy)}.tw{overflow-x:auto}.bars{display:flex;align-items:flex-end;gap:3px;height:110px}.bars div{flex:1;background:var(--blue);border-radius:4px 4px 0 0;min-height:2px}
.pm{display:flex;align-items:center;gap:10px;padding:10px;border:2px solid var(--line);border-radius:12px;margin:6px 0;cursor:pointer;background:#fff}.pm.on{border-color:var(--blue);background:var(--sky)}.pm img{height:28px;max-width:60px;object-fit:contain}
@media(min-width:700px){.modal{align-items:center}.modal>div{border-radius:20px}}
`;

/* ───────────── USER PANEL (runs in the browser; serialized into the page) ───────────── */
function userClient() {
  const S = { me: null, csrf: "", bot: "", admin: false, unread: 0, ws: null, retry: 0, sound: localStorage.getItem("ns_sound") !== "0", period: "today", sel: {} };
  const $ = (s, r = document) => r.querySelector(s);
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const flag = (cc) => (cc && cc.length === 2 ? String.fromCodePoint(...[...cc.toUpperCase()].map((c) => 127397 + c.charCodeAt(0))) : "🏳️");
  const money = (n) => "৳" + Number(n || 0).toFixed(2);
  const when = (ms) => new Date(ms).toLocaleString("en-GB", { timeZone: "Asia/Dhaka", day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
  const ERR = { invalid_id: "Invalid Telegram ID", too_many: "Too many attempts. Try later.", invalid_code: "Invalid or expired code", unauthorized: "Please log in", blocked: "Your account is blocked", active_exists: "You already have an active assignment", no_numbers: "No numbers available right now", unavailable: "Not available", withdraw_off: "Withdrawals are currently off", below_min: "Amount is below the minimum", bad_account: "Invalid account/number", bad_method: "Select a payment method", insufficient: "Insufficient available balance", csrf: "Session error — reload the page" };
  const msgOf = (e) => ERR[e.message] || e.message || "Error";
  async function api(path, body) {
    const o = { method: body === undefined ? "GET" : "POST", headers: {} };
    if (body !== undefined) { o.headers["content-type"] = "application/json"; o.body = JSON.stringify(body); }
    if (S.csrf) o.headers["x-csrf"] = S.csrf;
    const r = await fetch(path, o); let j = {}; try { j = await r.json(); } catch {}
    if (!r.ok) throw Object.assign(new Error(j.error || "error"), { status: r.status });
    return j;
  }
  function copy(t) { if (navigator.clipboard && window.isSecureContext) return navigator.clipboard.writeText(t).catch(() => 0); const a = document.createElement("textarea"); a.value = t; document.body.appendChild(a); a.select(); try { document.execCommand("copy"); } catch {} a.remove(); }
  function toast(t) { const d = document.createElement("div"); d.textContent = t; d.style.cssText = "position:fixed;left:50%;bottom:30px;transform:translateX(-50%);background:#0b2447;color:#fff;padding:9px 16px;border-radius:20px;z-index:99;font-size:14px"; document.body.appendChild(d); setTimeout(() => d.remove(), 1400); }
  function beep() { if (!S.sound) return; try { const c = new (window.AudioContext || window.webkitAudioContext)(), o = c.createOscillator(), g = c.createGain(); o.connect(g); g.connect(c.destination); o.frequency.value = 880; g.gain.setValueAtTime(0.2, c.currentTime); g.gain.exponentialRampToValueAtTime(0.001, c.currentTime + 0.35); o.start(); o.stop(c.currentTime + 0.36); } catch {} }

  /* realtime */
  function connect() {
    if (S.ws && S.ws.readyState <= 1) return;
    const ws = new WebSocket((location.protocol === "https:" ? "wss://" : "ws://") + location.host + "/ws"); S.ws = ws; S.wsAuth = !!S.me;
    ws.onopen = () => { S.retry = 0; };
    ws.onmessage = (e) => {
      if (e.data === "pong") return; let m; try { m = JSON.parse(e.data); } catch { return; }
      const r = route();
      if (m.type === "leaderboard" && r === "home") { clearTimeout(S.lt); S.lt = setTimeout(loadBoard, 800); }
      if (m.type === "assignment" && r === "assigned") render();
      if (m.type === "message") { beep(); if (r === "assigned") addMsg(m); else { S.unread++; bell(); } }
    };
    ws.onclose = () => { clearInterval(S.pi); setTimeout(connect, Math.min(15000, 1000 * 2 ** S.retry++)); };
    clearInterval(S.pi); S.pi = setInterval(() => { try { ws.readyState === 1 && ws.send("ping"); } catch {} }, 25000);
  }
  document.addEventListener("visibilitychange", () => { if (!document.hidden) connect(); });

  /* layout */
  const route = () => (location.hash.replace(/^#\/?/, "").split("/")[0] || "home");
  const arg = () => location.hash.replace(/^#\/?/, "").split("/")[1];
  const go = (r) => { location.hash = "#/" + r; };
  function bell() { const b = $("#bell .dot"); if (b) { b.textContent = S.unread; b.style.display = S.unread ? "" : "none"; } }
  function shell(inner) {
    const m = S.me;
    $("#app").innerHTML = '<header class="top"><a href="#/home"><img class="logo" data-logo src="/logo.png" alt="NS TEAM"></a><div class="sp"></div>' +
      (m ? '<button class="ib" id="bell" data-a="bell" aria-label="Notifications">🔔<span class="dot" style="display:none"></span></button>' : "") +
      '<div style="position:relative"><button class="ib" data-a="menu" aria-label="Menu">☰</button><div class="menu" id="menu">' +
      '<a href="#/home">🏆 Live Dashboard</a>' + (m ? '<a href="#/get">📱 Get Number</a><a href="#/assigned">📩 Assigned Number</a><a href="#/balance">💰 Balance</a><a href="#/withdraw">🏦 Withdraw</a><a href="#/refer">🤝 Refer</a>' + (S.admin ? '<a href="/admin">⚙️ Admin</a>' : "") + '<button data-a="logout">Logout</button>' : '<a href="#/login">🔐 Login</a>') +
      '</div></div></header><div class="slogan" style="margin-top:6px">Together We Work</div>' + inner;
    bell();
  }
  document.addEventListener("error", (e) => { const t = e.target; if (t.tagName === "IMG" && t.hasAttribute("data-logo")) { const s = document.createElement("span"); s.className = "logotxt"; s.textContent = "NS TEAM"; t.replaceWith(s); } }, true);

  /* views */
  async function loadBoard() {
    const box = $("#board"); if (!box) return;
    try {
      const { rows } = await api("/api/public/leaderboard?period=" + S.period);
      box.innerHTML = rows.length ? rows.map((r, i) => '<div class="row" data-a="profile" data-id="' + r.id + '"><div class="rank">' + (i + 1) + '</div><img class="av" loading="lazy" src="/api/avatar/' + r.id + '" alt=""><div class="grow"><b>' + esc(r.name) + '</b><span class="mut">' + (r.username ? "@" + esc(r.username) : "") + '</span></div><div class="num">' + r.traffic + '</div></div>').join("") : '<div class="mut" style="padding:14px">No traffic yet.</div>';
    } catch { box.innerHTML = '<div class="err">Could not load.</div>'; }
  }
  function home() {
    const t = (k, l) => '<button class="tab ' + (S.period === k ? "on" : "") + '" data-a="period" data-k="' + k + '">' + l + "</button>";
    shell('<h2>Live Dashboard</h2><div class="tabs">' + t("today", "Today") + t("yesterday", "Yesterday") + t("week", "Last 7 Days") + '</div><div id="board"></div>');
    loadBoard();
  }
  async function profile(id) {
    const p = await api("/api/public/user/" + id), d = document.createElement("div"); d.className = "modal";
    d.innerHTML = '<div><div style="display:flex;gap:12px;align-items:center"><img class="av" style="width:56px;height:56px" src="/api/avatar/' + p.id + '" alt=""><div><h3 style="margin:0">' + esc(p.name) + '</h3><span class="mut">' + (p.username ? "@" + esc(p.username) : "") + '</span></div></div><div class="grid3" style="margin-top:12px"><div class="stat"><div class="v">' + p.today + '</div><div class="k">Today</div></div><div class="stat"><div class="v">' + p.yesterday + '</div><div class="k">Yesterday</div></div><div class="stat"><div class="v">' + p.week + '</div><div class="k">Last 7 Days</div></div></div><p>Highest day (last 7 days): <b>' + (p.best_day ? esc(p.best_day.day) + " — " + p.best_day.count : "—") + '</b></p><button class="btn full" data-a="close">Close</button></div>';
    document.body.appendChild(d);
  }
  function login(step, id) {
    shell('<h2>Login</h2><div class="card w">' + (step === 2 ? '<p>We sent a 6-digit code to your Telegram. Enter it below.</p><label>Login code</label><input id="code" inputmode="numeric" maxlength="6" autocomplete="one-time-code"><div class="err" id="err"></div><button class="btn full" data-a="verify" data-id="' + esc(id) + '">Verify</button>' :
      '<p>1) Start our bot: <a href="https://t.me/' + esc(S.bot) + '" target="_blank" rel="noopener">@' + esc(S.bot) + '</a><br>2) Enter your Telegram User ID.</p><label>Telegram User ID</label><input id="tid" inputmode="numeric" maxlength="15"><div class="err" id="err"></div><button class="btn full" data-a="reqcode">Send code</button>') + "</div>");
  }
  async function getNumber() {
    const a = await api("/api/assignment"); if (a.assignment) return go("assigned");
    const sid = S.sel.service;
    if (!sid) { const { rows } = await api("/api/services"); return shell('<h2>Select Service</h2>' + (rows.length ? rows.map((s) => '<div class="row" data-a="svc" data-id="' + s.id + '"><div class="grow"><b>' + esc(s.name) + '</b></div>›</div>').join("") : '<div class="mut">No active services.</div>')); }
    const { rows } = await api("/api/combos?service_id=" + sid);
    shell('<h2>Select Country &amp; Range</h2><button class="btn alt sm" data-a="back">← Services</button><div style="margin-top:8px">' + (rows.length ? rows.map((r) => '<div class="row" data-a="pick" data-r="' + r.range_id + '" data-c="' + esc(r.country_code) + '"><div style="font-size:22px">' + flag(r.country_code) + '</div><div class="grow"><b>' + esc(r.country_name) + " - " + esc(r.range) + '</b><span class="mut">' + r.available + ' available</span></div><div class="num" style="color:var(--ok)">' + money(r.rate) + "</div></div>").join("") : '<div class="mut">No numbers available.</div>') + "</div>");
  }
  function msgHtml(m) { return '<div class="msg" data-n="' + esc(m.number) + '"><div class="t">' + flag(m.country_code) + " " + esc(m.country_name) + '</div><div class="nn">' + esc(m.number) + '</div><blockquote>' + esc(m.message) + '</blockquote><div class="d"><span>' + when(m.created_at) + '</span><button class="btn sm" data-a="copy" data-v="' + esc(m.message) + '">Copy Message</button></div></div>'; }
  function addMsg(m) { const box = $("#msgs"); if (!box) return; const e = $("#nomsg"); if (e) e.remove(); box.insertAdjacentHTML("afterbegin", msgHtml(m)); }
  async function assigned() {
    const v = await api("/api/assignment");
    if (!v.assignment) { shell('<h2>Assigned Number</h2><div class="card w"><p>No active number.</p><a class="btn full" href="#/get">Get Number</a></div>'); return; }
    const a = v.assignment; S.exp = a.expires_at; S.unread = 0;
    shell('<h2 style="display:flex;justify-content:space-between;align-items:center">Assigned Number <button class="btn alt sm" data-a="sound">' + (S.sound ? "🔊 Sound On" : "🔇 Sound Off") + '</button></h2><div class="mut">Status: <span class="st">Active</span> · <span id="left"></span></div>' +
      '<div class="card"><div class="nhead"><b>' + flag(a.country_code) + " " + esc(a.country_name) + " - " + esc(a.range) + '</b><span class="badge">' + esc(a.service) + '</span></div><div class="nums">' +
      v.numbers.map((n) => '<div class="nb"><div class="n">' + esc(n.number) + '</div><div class="rt">' + money(n.rate) + '</div><button data-a="copy" data-v="' + esc(n.number) + '" aria-label="Copy number">⧉</button></div>').join("") +
      '</div><div class="cnt">' + v.numbers.length + ' Number</div><button class="btn full" data-a="change">Change Number</button><div style="text-align:center;margin-top:8px"><a href="#" data-a="release" class="mut">Release &amp; choose another service</a></div></div>' +
      '<h3>Messages</h3><div class="mscroll" id="msgs">' + (v.messages.length ? v.messages.map(msgHtml).join("") : '<div class="mut" id="nomsg" style="padding:10px">Waiting for messages…</div>') + "</div>");
    tick();
  }
  function tick() { clearInterval(S.ti); S.ti = setInterval(() => { const e = $("#left"); if (!e) return clearInterval(S.ti); const s = Math.max(0, Math.floor((S.exp - Date.now()) / 1000)); e.textContent = s ? "expires in " + Math.floor(s / 60) + "m " + (s % 60) + "s" : "expired"; }, 1000); }
  async function balance() {
    const b = await api("/api/balance"), L = { notification: "Notification", referral_commission: "Referral commission", withdraw_hold: "Withdrawal hold", withdraw_release: "Hold released", withdraw_paid: "Withdrawal paid" };
    shell('<h2>Balance</h2><div class="card"><div class="mut">Total Balance</div><div class="num" style="font-size:30px">' + money(b.total) + '</div><div class="grid3" style="margin-top:8px"><div class="stat"><div class="k">Notification Balance</div><div class="v">' + money(b.notification) + '</div></div><div class="stat"><div class="k">Referral Commission</div><div class="v">' + money(b.referral) + '</div></div></div><p class="mut">Available: ' + money(b.available) + (b.held ? " · On hold: " + money(b.held) : "") + '</p><div style="display:flex;gap:8px"><a class="btn" style="flex:1" href="#/withdraw">Withdraw</a><a class="btn alt" style="flex:1" href="#/refer">Refer</a></div></div><h3>Transactions</h3>' +
      (b.tx.length ? b.tx.map((t) => '<div class="row" style="cursor:default"><div class="grow"><b>' + (L[t.type] || t.type) + '</b><span class="mut">' + when(t.created_at) + '</span></div><div class="num" style="color:' + (t.amount < 0 ? "var(--bad)" : "var(--ok)") + '">' + (t.amount > 0 ? "+" : "") + money(t.amount) + "</div></div>").join("") : '<div class="mut">No transactions yet.</div>'));
  }
  async function withdraw() {
    const [i, h] = await Promise.all([api("/api/withdraw/info"), api("/api/withdrawals")]);
    const sts = { pending: "p", approved: "", rejected: "r" };
    shell('<h2>Withdraw</h2>' + (i.enabled ? '<div class="card w"><label>Payment method</label>' + (i.methods.length ? i.methods.map((m) => '<div class="pm' + (S.pm === m.id ? " on" : "") + '" data-a="pm" data-id="' + m.id + '">' + (m.has_logo ? '<img src="/api/pm-logo/' + m.id + '" alt="">' : "") + "<b>" + esc(m.name) + "</b></div>").join("") : '<div class="mut">No methods available.</div>') +
      '<label>Your receiving account / number</label><input id="acct" maxlength="64"><label>Amount (min ' + money(i.min) + ')</label><input id="amt" inputmode="decimal"><div class="err" id="err"></div><button class="btn full" data-a="wd">Submit request</button></div>' : '<div class="card w">Withdrawals are currently off.</div>') +
      '<h3>History</h3>' + (h.rows.length ? h.rows.map((w) => '<div class="row" style="cursor:default"><div class="grow"><b>' + esc(w.method_name) + " · " + money(w.amount) + '</b><span class="mut">' + esc(w.account) + " · " + when(w.created_at) + '</span></div><span class="st ' + sts[w.status] + '">' + w.status + "</span></div>").join("") : '<div class="mut">No withdrawals yet.</div>'));
  }
  async function refer() {
    const r = await api("/api/referrals");
    shell('<h2>Refer</h2><div class="card"><label>Your referral link</label><input readonly value="' + esc(r.link) + '"><button class="btn full" data-a="copy" data-v="' + esc(r.link) + '">Copy link</button><p class="mut">Referred users: <b>' + r.count + "</b> · Total commission: <b>" + money(r.total) + '</b></p></div><h3>Commission history</h3>' + (r.rows.length ? r.rows.map((x) => '<div class="row" style="cursor:default"><div class="grow"><b>' + esc(x.name) + '</b><span class="mut">' + when(x.created_at) + " · " + x.pct + '%</span></div><div class="num" style="color:var(--ok)">+' + money(x.amount) + "</div></div>").join("") : '<div class="mut">No commissions yet.</div>'));
  }
  async function render() {
    clearInterval(S.ti); const r = route();
    try {
      if (r === "login") return login(1);
      if (["get", "assigned", "balance", "withdraw", "refer"].includes(r) && !S.me) return go("login");
      if (r === "get") return await getNumber();
      if (r === "assigned") return await assigned();
      if (r === "balance") return await balance();
      if (r === "withdraw") return await withdraw();
      if (r === "refer") return await refer();
      if (r === "user") { home(); return profile(arg()); }
      home();
    } catch (e) { if (e.status === 401) { S.me = null; return go("login"); } shell('<div class="card w err">' + esc(msgOf(e)) + "</div>"); }
  }

  /* actions (event delegation — no inline handlers, CSP safe) */
  const A = {
    menu: () => $("#menu").classList.toggle("open"),
    bell: () => go("assigned"),
    close: (_, e) => e.target.closest(".modal").remove(),
    period: (el) => { S.period = el.dataset.k; home(); },
    profile: (el) => profile(el.dataset.id),
    copy: (el) => { copy(el.dataset.v); toast("Copied"); },
    sound: () => { S.sound = !S.sound; localStorage.setItem("ns_sound", S.sound ? "1" : "0"); render(); },
    svc: (el) => { S.sel = { service: +el.dataset.id }; render(); },
    back: () => { S.sel = {}; render(); },
    pick: async (el) => { try { await api("/api/assign", { service_id: S.sel.service, range_id: +el.dataset.r, country: el.dataset.c }); S.sel = {}; go("assigned"); } catch (e) { toast(msgOf(e)); if (e.message === "active_exists") go("assigned"); } },
    change: async (el) => { el.disabled = true; try { await api("/api/assign/change", {}); render(); } catch (e) { toast(msgOf(e)); el.disabled = false; } },
    release: async () => { if (confirm("Release your current numbers?")) { await api("/api/assign/release", {}); S.sel = {}; go("get"); } },
    logout: async () => { try { await api("/api/auth/logout", {}); } catch {} S.me = null; S.csrf = ""; go("home"); init(); },
    reqcode: async () => { const id = $("#tid").value.trim(); try { await api("/api/auth/request", { tg_id: id }); login(2, id); } catch (e) { $("#err").textContent = msgOf(e); } },
    verify: async (el) => { try { await api("/api/auth/verify", { tg_id: el.dataset.id, code: $("#code").value.trim() }); await init(); go("home"); } catch (e) { $("#err").textContent = msgOf(e); } },
    pm: (el) => { S.pm = +el.dataset.id; document.querySelectorAll(".pm").forEach((x) => x.classList.toggle("on", x === el)); },
    wd: async () => { try { await api("/api/withdraw", { method_id: S.pm, account: $("#acct").value, amount: $("#amt").value }); toast("Request submitted"); render(); } catch (e) { $("#err").textContent = msgOf(e); } },
  };
  document.addEventListener("click", (e) => {
    const m = $("#menu"); if (m && !e.target.closest("#menu") && !e.target.closest('[data-a="menu"]')) m.classList.remove("open");
    const el = e.target.closest("[data-a]"); if (!el || !A[el.dataset.a]) return; e.preventDefault(); A[el.dataset.a](el, e);
  });
  window.addEventListener("hashchange", render);
  async function init() { const j = await api("/api/me"); S.me = j.user; S.csrf = j.csrf || ""; S.bot = j.bot || ""; S.admin = !!j.admin; if (S.ws && S.wsAuth !== !!S.me) { try { S.ws.close(); } catch {} } connect(); render(); }
  init();
}

/* ───────────── ADMIN PANEL (browser side) ───────────── */
function adminClient() {
  const S = { csrf: "", main: false, perms: [], tab: "dash" };
  const $ = (s, r = document) => r.querySelector(s);
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const when = (ms) => (ms ? new Date(ms).toLocaleString("en-GB", { timeZone: "Asia/Dhaka", day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit", hour12: false }) : "—");
  const kb = (n) => (n > 1048576 ? (n / 1048576).toFixed(2) + " MB" : (n / 1024).toFixed(1) + " KB");
  async function api(path, body) {
    const o = { method: body === undefined ? "GET" : "POST", headers: { "x-csrf": S.csrf } };
    if (body !== undefined) { o.headers["content-type"] = "application/json"; o.body = JSON.stringify(body); }
    const r = await fetch(path, o); let j = {}; try { j = await r.json(); } catch {}
    if (!r.ok) throw new Error(j.error || "error " + r.status); return j;
  }
  const toast = (t) => { const d = document.createElement("div"); d.textContent = t; d.style.cssText = "position:fixed;left:50%;bottom:30px;transform:translateX(-50%);background:#0b2447;color:#fff;padding:9px 16px;border-radius:20px;z-index:99;font-size:14px;max-width:90%"; document.body.appendChild(d); setTimeout(() => d.remove(), 2600); };
  const T = (head, rows) => '<div class="tw"><table><tr>' + head.map((h) => "<th>" + h + "</th>").join("") + "</tr>" + rows.map((r) => "<tr>" + r.map((c) => "<td>" + c + "</td>").join("") + "</tr>").join("") + "</table></div>";
  const bars = (rows, k) => { const mx = Math.max(1, ...rows.map((r) => r.c)); return '<div class="bars">' + rows.map((r) => '<div title="' + esc(r[k]) + ": " + r.c + '" style="height:' + Math.max(2, (r.c / mx) * 100) + '%"></div>').join("") + "</div><div class='mut'>" + (rows.length ? esc(rows[0][k]) + " → " + esc(rows[rows.length - 1][k]) : "no data") + "</div>"; };
  const TABS = [["dash", "Dashboard", null], ["users", "Users", "users"], ["services", "Services & Rates", "services"], ["numbers", "Numbers", "numbers"], ["apis", "API", "api"], ["wd", "Withdrawals", "withdrawals"], ["settings", "Settings", "settings"], ["reports", "Reports", "reports"], ["admins", "Sub-admins", "main"], ["backups", "Backup", "main"], ["logs", "Activity Logs", "main"]];
  const can = (p) => !p || (p === "main" ? S.main : S.perms.includes(p));
  const inp = (id, label, v = "", t = "text") => "<label>" + label + '</label><input id="' + id + '" type="' + t + '" value="' + esc(v) + '">';

  function shell(inner) {
    $("#app").innerHTML = '<header class="top"><img class="logo" data-logo src="/logo.png" alt="NS TEAM"><b style="color:var(--blue2)">Admin</b><div class="sp"></div><a class="btn alt sm" href="/">User site</a></header><div class="tabs">' + TABS.filter((t) => can(t[2])).map((t) => '<button class="tab ' + (S.tab === t[0] ? "on" : "") + '" data-a="tab" data-k="' + t[0] + '">' + t[1] + "</button>").join("") + '</div><div id="view">' + inner + "</div>";
  }
  document.addEventListener("error", (e) => { const t = e.target; if (t.tagName === "IMG" && t.hasAttribute("data-logo")) { const s = document.createElement("span"); s.className = "logotxt"; s.textContent = "NS TEAM"; t.replaceWith(s); } }, true);
  const V = {};
  V.dash = async () => {
    const d = await api("/admin/api/stats"), st = (k, v) => '<div class="stat"><div class="v">' + v + '</div><div class="k">' + k + "</div></div>";
    return '<div class="grid3">' + st("Total Users", d.total_users) + st("Active Users (24h)", d.active_users) + st("Today's Notifications", d.today_notifications) + st("Assigned Numbers", d.assigned_numbers) + st("Pending Withdrawals", d.pending_withdrawals) + "</div>" +
      '<div class="card"><b>Number status</b><br>' + d.number_status.map((x) => esc(x.status) + ": <b>" + x.c + "</b>").join(" · ") + "</div>" +
      '<div class="card"><b>Daily notifications (30 days)</b>' + bars(d.daily, "d") + "</div><div class=\"card\"><b>Monthly notifications</b>" + bars(d.monthly, "d") + "</div><div class=\"card\"><b>New registrations (7 days)</b>" + bars(d.registrations, "d") + "</div>" +
      "<h3>Top traffic users today</h3>" + T(["User", "Traffic"], d.top_users.map((x) => [esc(x.name), x.c])) + "<h3>Recent activity</h3>" + T(["User", "Type", "Time"], d.recent.map((x) => [esc(x.name), esc(x.type), when(x.created_at)])) +
      "<h3>API connection status</h3>" + T(["API", "Enabled", "Last status", "Last event"], d.apis.map((x) => [esc(x.name), x.enabled ? "yes" : "no", esc(x.last_status || "—"), when(x.last_at)])) + "<h3>Admin activity</h3>" + T(["Admin", "Action", "Target", "Time"], d.admin_activity.map((x) => [esc(x.name), esc(x.action), esc(x.target), when(x.created_at)]));
  };
  V.users = async () => {
    const q = S.q || "", d = await api("/admin/api/users?q=" + encodeURIComponent(q));
    return '<input id="q" placeholder="Search name, @username, Telegram ID" value="' + esc(q) + '"><button class="btn sm" data-a="usearch">Search</button>' + T(["ID", "Name", "TG ID", "Today", "Status", ""], d.rows.map((u) => [u.id, esc(u.name) + (u.premium ? " ⭐" : ""), u.tg_id, u.today, u.blocked ? '<span class="st r">blocked</span>' : '<span class="st">active</span>', '<button class="btn sm" data-a="udetail" data-id="' + u.id + '">Open</button>']));
  };
  V.services = async () => {
    const d = await api("/admin/api/services");
    return '<h3>Services</h3><div class="card w">' + inp("sname", "New service name") + '<button class="btn sm" data-a="saddsvc">Add service</button></div>' +
      T(["Name", "Active", ""], d.services.map((s) => [esc(s.name), s.active ? "yes" : "no", '<button class="btn sm alt" data-a="stoggle" data-id="' + s.id + '" data-n="' + esc(s.name) + '" data-v="' + s.active + '">' + (s.active ? "Deactivate" : "Activate") + '</button> <button class="btn sm alt" data-a="srename" data-id="' + s.id + '" data-n="' + esc(s.name) + '" data-v="' + s.active + '">Rename</button> <button class="btn sm bad" data-a="sdel" data-id="' + s.id + '">Delete</button>'])) +
      "<h3>Service + Range rates (BDT per eligible event)</h3>" + T(["Service", "Range", "Normal", "Premium", "On", ""], d.rates.map((r) => [esc(r.service), esc(r.range), '<input style="width:80px" id="n' + r.id + '" value="' + r.normal_rate + '">', '<input style="width:80px" id="p' + r.id + '" value="' + r.premium_rate + '">', '<input type="checkbox" style="width:auto" id="a' + r.id + '"' + (r.active ? " checked" : "") + ">", '<button class="btn sm" data-a="srate" data-id="' + r.id + '">Save</button>'])) + '<p class="mut">Rate changes apply to future events only; past transactions keep the rate used.</p>';
  };
  V.numbers = async () => {
    const [sv, ov] = await Promise.all([api("/admin/api/services"), api("/admin/api/numbers/overview")]);
    return '<h3>Upload numbers (TXT)</h3><div class="card w"><label>Service</label><select id="usvc">' + sv.services.map((s) => '<option value="' + s.id + '">' + esc(s.name) + "</option>").join("") + "</select>" + inp("urange", "Range (e.g. NS1)") + inp("unr", "Normal user rate (BDT)", "0.50", "number") + inp("upr", "Premium user rate (BDT)", "0.70", "number") + '<label>TXT file (one number per line, max 10,000 lines per upload; country is detected from the prefix)</label><input id="ufile" type="file" accept=".txt,text/plain"><div class="err" id="err"></div><button class="btn full" data-a="upload">Upload</button><div id="ures"></div></div>' +
      "<h3>Overview</h3>" + T(["Service", "Range", "Country", "Status", "Count"], ov.rows.map((r) => [esc(r.service), esc(r.range), esc(r.country_name), esc(r.status), r.c]));
  };
  V.apis = async () => {
    const d = await api("/admin/api/apis");
    return d.rows.map((a) => '<div class="card"><b>' + esc(a.name) + "</b> · " + esc(a.config.mode) + ' · <span class="st ' + (a.enabled ? "" : "r") + '">' + (a.enabled ? "enabled" : "disabled") + '</span><div class="mut" style="word-break:break-all">' + (a.config.mode === "webhook" ? "Ingest URL: " + esc(a.ingest_url) : esc(a.config.url)) + '</div><div style="margin-top:8px;display:flex;gap:6px;flex-wrap:wrap"><button class="btn sm" data-a="atest" data-id="' + a.id + '">Test</button><button class="btn sm alt" data-a="atoggle" data-id="' + a.id + '" data-v="' + a.enabled + '">' + (a.enabled ? "Disable" : "Enable") + '</button><button class="btn sm alt" data-a="alogs" data-id="' + a.id + '">Logs</button><button class="btn sm alt" data-a="aedit" data-j="' + esc(JSON.stringify({ id: a.id, name: a.name, ...a.config })) + '">Edit</button><button class="btn sm bad" data-a="adel" data-id="' + a.id + '">Delete</button></div></div>').join("") +
      '<h3>Add / edit API</h3><div class="card w" id="aform"><input type="hidden" id="aid" value="">' + inp("an", "Name") + '<label>Mode</label><select id="am"><option value="webhook">webhook (provider posts to us, HMAC-signed)</option><option value="poll">poll (we fetch an https URL every minute)</option></select>' + inp("au", "Poll URL (https, poll mode)") + inp("as", "Webhook signing secret (leave empty to keep current)", "", "password") + inp("ah", 'Poll request headers JSON, e.g. {"Authorization":"Bearer …"} (leave empty to keep current)', "", "password") + inp("asig", "Signature header name", "x-signature") + inp("ai", "Items path in JSON (empty = whole body)") + '<div class="grid3">' + inp("f1", "event_id field", "id") + inp("f2", "number field", "number") + inp("f3", "message field", "message") + inp("f4", "timestamp field", "timestamp") + '</div><div class="err" id="err"></div><button class="btn full" data-a="asave">Save API</button><p class="mut">Credentials are encrypted and stay on the server. Field names must match the provider\'s documented response.</p></div>';
  };
  V.wd = async () => {
    const st = S.wst || "pending", [w, m] = await Promise.all([api("/admin/api/withdrawals?status=" + st), api("/admin/api/methods")]);
    return '<div class="tabs">' + ["pending", "approved", "rejected"].map((k) => '<button class="tab ' + (st === k ? "on" : "") + '" data-a="wst" data-k="' + k + '">' + k + "</button>").join("") + "</div>" +
      T(["User", "Method", "Account", "Amount", "Time", ""], w.rows.map((r) => [esc(r.name), esc(r.method_name), esc(r.account), r.amount.toFixed(2), when(r.created_at), r.status === "pending" ? '<button class="btn sm ok" data-a="wdec" data-id="' + r.id + '" data-v="1">Approve</button> <button class="btn sm bad" data-a="wdec" data-id="' + r.id + '" data-v="0">Reject</button>' : esc(r.status)])) +
      "<h3>Payment methods</h3>" + T(["", "Name", "Active", ""], m.rows.map((x) => [x.has_logo ? '<img src="/api/pm-logo/' + x.id + '" style="height:24px">' : "", esc(x.name), x.active ? "yes" : "no", '<button class="btn sm alt" data-a="mtoggle" data-id="' + x.id + '" data-n="' + esc(x.name) + '" data-v="' + x.active + '">' + (x.active ? "Disable" : "Enable") + '</button> <button class="btn sm alt" data-a="medit" data-id="' + x.id + '" data-n="' + esc(x.name) + '" data-v="' + x.active + '">Edit</button> <button class="btn sm bad" data-a="mdel" data-id="' + x.id + '">Delete</button>'])) +
      '<div class="card w"><b id="mt">Add method</b><input type="hidden" id="mid" value="">' + inp("mname", "Name (e.g. bKash)") + '<label>Logo (PNG/JPG/WEBP, max 150 KB)</label><input id="mlogo" type="file" accept="image/png,image/jpeg,image/webp"><div class="err" id="err"></div><button class="btn full" data-a="msave">Save method</button></div>';
  };
  V.settings = async () => {
    const s = await api("/admin/api/settings"), ck = (id, l, v) => '<label><input type="checkbox" style="width:auto" id="' + id + '"' + (v === "1" ? " checked" : "") + "> " + l + "</label><br>";
    return '<div class="card w">' + ck("withdraw_enabled", "Withdrawal ON", s.withdraw_enabled) + inp("min_withdraw", "Minimum withdrawal (BDT)", s.min_withdraw, "number") + inp("max_numbers", "Maximum numbers per assignment click", s.max_numbers, "number") + inp("assign_minutes", "Assignment duration (minutes)", s.assign_minutes, "number") + inp("ref_normal_pct", "Referral commission % — Normal users", s.ref_normal_pct, "number") + inp("ref_premium_pct", "Referral commission % — Premium users", s.ref_premium_pct, "number") +
      (can("premium") ? ck("premium_enabled", "Premium system ON", s.premium_enabled) : "") + '<button class="btn full" data-a="ssave">Save settings</button></div>' +
      (can("premium") ? '<h3>Premium users</h3><div class="card w">' + inp("ptg", "Telegram User ID") + '<div style="display:flex;gap:8px"><button class="btn" style="flex:1" data-a="prem" data-v="1">Assign Premium</button><button class="btn alt" style="flex:1" data-a="prem" data-v="0">Remove Premium</button></div></div>' : "");
  };
  V.reports = async () => {
    const t = new Date(Date.now() + 6 * 3600000).toISOString().slice(0, 10), f = new Date(Date.now() + 6 * 3600000 - 6 * 864e5).toISOString().slice(0, 10);
    return '<div class="card w"><label>Report</label><select id="rt"><option value="daily">Daily traffic</option><option value="users">Users</option><option value="transactions">Transactions</option><option value="withdrawals">Withdrawals</option><option value="referrals">Referrals</option></select>' + inp("rf", "From", f, "date") + inp("rto", "To", t, "date") + '<div class="err" id="err"></div><button class="btn full" data-a="rrun">Run report</button></div><div id="rout"></div>';
  };
  V.admins = async () => {
    const d = await api("/admin/api/admins");
    return T(["Name", "TG ID", "Active", "Permissions", ""], d.rows.map((a) => [esc(a.name), a.tg_id, a.active ? "yes" : "no", esc(a.perms.join(", ")), '<button class="btn sm alt" data-a="adedit" data-t="' + a.tg_id + '" data-p="' + esc(a.perms.join(",")) + '">Edit</button> <button class="btn sm bad" data-a="addel" data-id="' + a.id + '">Remove</button>'])) +
      '<h3>Add / edit sub-admin</h3><div class="card w">' + inp("stg", "Telegram User ID (must have started the bot)") + d.all_perms.map((p) => '<label><input type="checkbox" style="width:auto" class="sp" value="' + p + '"> ' + p + "</label><br>").join("") + '<div class="err" id="err"></div><button class="btn full" data-a="adsave">Save sub-admin</button></div><p class="mut">Sub-admins can never edit their own permissions, manage admins, access backups or view activity logs.</p>';
  };
  V.backups = async () => {
    const d = await api("/admin/api/backups");
    return '<div class="card w"><b>Backups (private R2 storage)</b><p class="mut">Secrets (API credentials, bot token), sessions and login codes are never included.</p><button class="btn full" data-a="bcreate">Create Backup</button><a class="btn alt full" style="margin-top:8px" href="/admin/api/backup/export" download>⬇ Create &amp; download to this device</a><label style="margin-top:10px"><input type="checkbox" style="width:auto" id="bauto"' + (d.auto ? " checked" : "") + '> Automatic daily backup (02:00 Asia/Dhaka)</label></div>' +
      T(["File", "Type", "Size", "Date", ""], d.rows.map((b) => [esc(b.key.split("/").pop()), esc(b.kind), kb(b.size), when(Date.parse(b.uploaded)), '<a class="btn sm" href="/admin/api/backup/download?key=' + encodeURIComponent(b.key) + '" download>Download</a> <button class="btn sm alt" data-a="brestore" data-k="' + esc(b.key) + '">Restore</button> <button class="btn sm bad" data-a="bdel" data-k="' + esc(b.key) + '">Delete</button>'])) +
      '<h3>Restore from a file on this device</h3><div class="card w"><input id="bfile" type="file" accept=".json,application/json"><div class="err" id="err"></div><button class="btn full bad" data-a="brestorefile">Validate &amp; restore</button><p class="mut">Before restoring, a safety backup of the current database is made automatically; the file is validated; you must type RESTORE to confirm; integrity is verified afterwards.</p></div>';
  };
  V.logs = async () => { const d = await api("/admin/api/logs"); return T(["Time", "Admin", "Action", "Target", "Details", "IP"], d.rows.map((r) => [when(r.created_at), esc(r.name), esc(r.action), esc(r.target), esc(r.details), esc(r.ip)])); };

  async function show() { shell('<div class="mut">Loading…</div>'); try { const h = await V[S.tab](); $("#view").innerHTML = h; } catch (e) { $("#view").innerHTML = '<div class="card w err">' + esc(e.message) + "</div>"; } }
  const val = (id) => $("#" + id).value;
  const fileText = (el) => new Promise((ok, no) => { const f = el.files[0]; if (!f) return no(new Error("Choose a file")); const r = new FileReader(); r.onload = () => ok(r.result); r.onerror = () => no(new Error("Cannot read file")); r.readAsText(f); });
  const fileUrl = (el) => new Promise((ok) => { const f = el.files[0]; if (!f) return ok(null); const r = new FileReader(); r.onload = () => ok(r.result); r.readAsDataURL(f); });
  const fail = (e) => { const x = $("#err"); if (x) x.textContent = e.message; else toast(e.message); };

  /* minimal PDF writer: NS TEAM header, title, date range, totals, page numbers (Latin-1 text only) */
  function makePdf(rep) {
    const clean = (s) => String(s ?? "").replace(/[^\x20-\x7E]/g, "?").replace(/([\\()])/g, "\\$1");
    const W = 595, H = 842, L = 40, pages = []; let y, c;
    const colW = (W - 2 * L) / rep.cols.length;
    const newPage = () => { c = []; pages.push(c); y = H - 150; if (pages.length === 1) { c.push("0.53 0.81 0.98 rg 0 " + (H - 100) + " " + W + " 100 re f", "0.04 0.14 0.28 rg BT /F2 26 Tf " + L + " " + (H - 45) + " Td (NS TEAM) Tj ET", "BT /F1 10 Tf " + L + " " + (H - 62) + " Td (Together We Work) Tj ET", "BT /F2 15 Tf " + L + " " + (H - 90) + " Td (" + clean(rep.title) + ") Tj ET"); y = H - 125; c.push("0.04 0.14 0.28 rg BT /F1 10 Tf " + L + " " + y + " Td (Date range: " + rep.from + " to " + rep.to + "   |   Timezone: Asia/Dhaka   |   Rows: " + rep.rows.length + ") Tj ET"); y -= 22; } else { c.push("0.04 0.14 0.28 rg BT /F2 11 Tf " + L + " " + (H - 40) + " Td (NS TEAM - " + clean(rep.title) + ") Tj ET"); y = H - 70; }
      c.push("0.9 0.96 1 rg " + L + " " + (y - 4) + " " + (W - 2 * L) + " 16 re f", "0.04 0.14 0.28 rg"); rep.cols.forEach((h, i) => c.push("BT /F2 9 Tf " + (L + 3 + i * colW) + " " + y + " Td (" + clean(h) + ") Tj ET")); y -= 18; };
    const row = (r, bold) => { if (y < 60) newPage(); r.forEach((v, i) => c.push("0.04 0.14 0.28 rg BT /" + (bold ? "F2" : "F1") + " 8.5 Tf " + (L + 3 + i * colW) + " " + y + " Td (" + clean(String(v).slice(0, Math.floor(colW / 4.4))) + ") Tj ET")); y -= 14; };
    newPage(); rep.rows.forEach((r) => row(r));
    const tot = rep.cols.map((h, i) => (i === 0 || /^(id|time|date|name|user|type|method|status|referrer)$/i.test(h) ? null : rep.rows.reduce((a, r) => a + (typeof r[i] === "number" ? r[i] : 0), 0)));
    if (tot.some((x) => x !== null)) { y -= 6; row(tot.map((x, i) => (i === 0 ? "TOTAL" : x === null ? "" : Math.round(x * 10000) / 10000)), true); }
    const objs = ["<</Type/Catalog/Pages 2 0 R>>", "", "<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>", "<</Type/Font/Subtype/Type1/BaseFont/Helvetica-Bold>>"], kids = [];
    pages.forEach((p, i) => { p.push("0.35 0.44 0.53 rg BT /F1 9 Tf " + (W / 2 - 25) + " 24 Td (Page " + (i + 1) + " of " + pages.length + ") Tj ET"); const s = p.join("\n"); objs.push("<</Length " + s.length + ">>stream\n" + s + "\nendstream"); objs.push("<</Type/Page/Parent 2 0 R/MediaBox[0 0 " + W + " " + H + "]/Resources<</Font<</F1 3 0 R/F2 4 0 R>>>>/Contents " + (objs.length) + " 0 R>>"); kids.push(objs.length + " 0 R"); });
    objs[1] = "<</Type/Pages/Count " + pages.length + "/Kids[" + kids.join(" ") + "]>>";
    let out = "%PDF-1.4\n", off = []; objs.forEach((o, i) => { off.push(out.length); out += i + 1 + " 0 obj\n" + o + "\nendobj\n"; });
    const x = out.length; out += "xref\n0 " + (objs.length + 1) + "\n0000000000 65535 f \n" + off.map((o) => String(o).padStart(10, "0") + " 00000 n \n").join("") + "trailer\n<</Size " + (objs.length + 1) + "/Root 1 0 R>>\nstartxref\n" + x + "\n%%EOF";
    return new Blob([out], { type: "application/pdf" });
  }
  let REP = null;
  const A = {
    tab: (el) => { S.tab = el.dataset.k; show(); },
    usearch: () => { S.q = val("q"); show(); },
    udetail: async (el) => { try { const d = await api("/admin/api/user?id=" + el.dataset.id), u = d.user, m = document.createElement("div"); m.className = "modal"; m.innerHTML = '<div><h3>' + esc(u.name) + (u.premium ? " ⭐" : "") + '</h3><div class="mut">TG ' + u.tg_id + (u.username ? " · @" + esc(u.username) : "") + " · joined " + when(u.created_at) + '</div><div class="grid3" style="margin:10px 0"><div class="stat"><div class="v">' + d.profile.today + '</div><div class="k">Today</div></div><div class="stat"><div class="v">' + d.profile.yesterday + '</div><div class="k">Yesterday</div></div><div class="stat"><div class="v">' + d.profile.week + '</div><div class="k">7 days</div></div></div><p>Total ' + d.balance.total.toFixed(2) + " = Notification " + d.balance.notification.toFixed(2) + " + Referral " + d.balance.referral.toFixed(2) + " (held " + d.balance.held.toFixed(2) + ")<br>Referred by: " + (d.referrer ? esc(d.referrer.name) : "—") + " · Referred users: " + d.referred_count + "</p>" + (u.blocked ? '<p class="err">Blocked ' + when(u.blocked_at) + ": " + esc(u.block_reason || "") + "</p>" : "") + T(["Method", "Account", "Amount", "Status"], d.withdrawals.map((w) => [esc(w.method_name), esc(w.account), w.amount.toFixed(2), esc(w.status)])) + '<div style="margin-top:10px">' + (u.blocked ? '<button class="btn ok full" data-a="ublock" data-id="' + u.id + '" data-v="0">Unblock</button>' : inp("breason", "Block reason") + '<button class="btn bad full" data-a="ublock" data-id="' + u.id + '" data-v="1">Block user</button>') + '</div><button class="btn alt full" style="margin-top:8px" data-a="close">Close</button></div>'; document.body.appendChild(m); } catch (e) { toast(e.message); } },
    close: (_, e) => e.target.closest(".modal").remove(),
    ublock: async (el) => { try { await api("/admin/api/user/block", { id: +el.dataset.id, block: el.dataset.v === "1", reason: $("#breason") ? val("breason") : "" }); el.closest(".modal").remove(); show(); } catch (e) { toast(e.message); } },
    saddsvc: async () => { try { await api("/admin/api/service", { name: val("sname") }); show(); } catch (e) { toast(e.message); } },
    stoggle: async (el) => { try { await api("/admin/api/service", { id: +el.dataset.id, name: el.dataset.n, active: el.dataset.v !== "1" }); show(); } catch (e) { toast(e.message); } },
    srename: async (el) => { const n = prompt("Service name", el.dataset.n); if (!n) return; try { await api("/admin/api/service", { id: +el.dataset.id, name: n, active: el.dataset.v === "1" }); show(); } catch (e) { toast(e.message); } },
    sdel: async (el) => { if (!confirm("Delete this service?")) return; try { await api("/admin/api/service/delete", { id: +el.dataset.id }); show(); } catch (e) { toast(e.message); } },
    srate: async (el) => { const i = el.dataset.id; try { await api("/admin/api/rate", { id: +i, normal_rate: val("n" + i), premium_rate: val("p" + i), active: $("#a" + i).checked }); toast("Saved"); } catch (e) { toast(e.message); } },
    upload: async (el) => { el.disabled = true; try { const text = await fileText($("#ufile")); const r = await api("/admin/api/numbers/upload", { service_id: +val("usvc"), range: val("urange"), normal_rate: val("unr"), premium_rate: val("upr"), text }); $("#ures").innerHTML = '<div class="card"><b>Total lines:</b> ' + r.total + "<br><b>Successfully uploaded:</b> " + r.uploaded + "<br><b>Duplicate skipped:</b> " + r.duplicate + "<br><b>Failed:</b> " + r.failed + "</div>"; $("#err").textContent = ""; } catch (e) { fail(e); } el.disabled = false; },
    wst: (el) => { S.wst = el.dataset.k; show(); },
    wdec: async (el) => { if (!confirm(el.dataset.v === "1" ? "Approve this withdrawal?" : "Reject and release the held amount?")) return; try { await api("/admin/api/withdrawal/decide", { id: +el.dataset.id, approve: el.dataset.v === "1" }); show(); } catch (e) { toast(e.message); } },
    msave: async () => { try { const logo = await fileUrl($("#mlogo")); await api("/admin/api/method", { id: +val("mid") || undefined, name: val("mname"), active: S.mact !== false, logo }); S.mact = true; show(); } catch (e) { fail(e); } },
    medit: (el) => { $("#mid").value = el.dataset.id; $("#mname").value = el.dataset.n; S.mact = el.dataset.v === "1"; $("#mt").textContent = "Edit method"; $("#mname").scrollIntoView(); },
    mtoggle: async (el) => { try { await api("/admin/api/method", { id: +el.dataset.id, name: el.dataset.n, active: el.dataset.v !== "1" }); show(); } catch (e) { toast(e.message); } },
    mdel: async (el) => { if (!confirm("Delete this method?")) return; try { await api("/admin/api/method/delete", { id: +el.dataset.id }); show(); } catch (e) { toast(e.message); } },
    ssave: async () => { try { const b = { withdraw_enabled: $("#withdraw_enabled").checked, min_withdraw: val("min_withdraw"), max_numbers: val("max_numbers"), assign_minutes: val("assign_minutes"), ref_normal_pct: val("ref_normal_pct"), ref_premium_pct: val("ref_premium_pct") }; if ($("#premium_enabled")) b.premium_enabled = $("#premium_enabled").checked; await api("/admin/api/settings", b); toast("Saved"); } catch (e) { toast(e.message); } },
    prem: async (el) => { try { await api("/admin/api/premium", { tg_id: val("ptg"), on: el.dataset.v === "1" }); toast("Done"); } catch (e) { toast(e.message); } },
    asave: async () => { try { await api("/admin/api/api", { id: +val("aid") || undefined, name: val("an"), mode: val("am"), url: val("au"), webhook_secret: val("as"), headers: val("ah"), signature_header: val("asig"), items_path: val("ai"), fields: { event_id: val("f1"), number: val("f2"), message: val("f3"), timestamp: val("f4") } }); show(); } catch (e) { fail(e); } },
    aedit: (el) => { const j = JSON.parse(el.dataset.j); $("#aid").value = j.id; $("#an").value = j.name; $("#am").value = j.mode; $("#au").value = j.url || ""; $("#asig").value = j.signature_header || "x-signature"; $("#ai").value = j.items_path || ""; const f = j.fields || {}; $("#f1").value = f.event_id || ""; $("#f2").value = f.number || ""; $("#f3").value = f.message || ""; $("#f4").value = f.timestamp || ""; $("#aform").scrollIntoView(); },
    atoggle: async (el) => { try { await api("/admin/api/api/toggle", { id: +el.dataset.id, enabled: el.dataset.v !== "1" }); show(); } catch (e) { toast(e.message); } },
    adel: async (el) => { if (!confirm("Delete this API?")) return; try { await api("/admin/api/api/delete", { id: +el.dataset.id }); show(); } catch (e) { toast(e.message); } },
    atest: async (el) => { try { const r = await api("/admin/api/api/test", { id: +el.dataset.id }); toast(r.note || (r.ok ? "OK " : "Failed ") + (r.http_status || "") + (r.items != null ? " · items " + r.items : "") + (r.error ? " · " + r.error : "")); } catch (e) { toast(e.message); } },
    alogs: async (el) => { try { const d = await api("/admin/api/api/logs?id=" + el.dataset.id), m = document.createElement("div"); m.className = "modal"; m.innerHTML = "<div><h3>API logs</h3>" + T(["Time", "Status", "Detail"], d.rows.map((r) => [when(r.created_at), esc(r.status), esc(r.detail)])) + '<button class="btn full" data-a="close">Close</button></div>'; document.body.appendChild(m); } catch (e) { toast(e.message); } },
    rrun: async () => { try { REP = await api("/admin/api/report?type=" + val("rt") + "&from=" + val("rf") + "&to=" + val("rto")); const nums = REP.cols.map((_, i) => REP.rows.reduce((a, r) => a + (typeof r[i] === "number" ? r[i] : 0), 0)); $("#rout").innerHTML = '<h3>' + esc(REP.title) + " (" + REP.from + " → " + REP.to + ')</h3><button class="btn sm" data-a="rpdf">Export PDF</button>' + T(REP.cols.map(esc), REP.rows.map((r) => r.map(esc))); } catch (e) { fail(e); } },
    rpdf: () => { const b = makePdf(REP), a = document.createElement("a"); a.href = URL.createObjectURL(b); a.download = "nsteam-" + REP.title.toLowerCase().replace(/\W+/g, "-") + "-" + REP.from + "_" + REP.to + ".pdf"; document.body.appendChild(a); a.click(); a.remove(); },
    adsave: async () => { try { await api("/admin/api/admins", { tg_id: val("stg"), perms: [...document.querySelectorAll(".sp:checked")].map((x) => x.value) }); show(); } catch (e) { fail(e); } },
    adedit: (el) => { $("#stg").value = el.dataset.t; const ps = el.dataset.p.split(","); document.querySelectorAll(".sp").forEach((x) => (x.checked = ps.includes(x.value))); $("#stg").scrollIntoView(); },
    addel: async (el) => { if (!confirm("Remove this sub-admin?")) return; try { await api("/admin/api/admins/delete", { id: +el.dataset.id }); show(); } catch (e) { toast(e.message); } },
    bcreate: async (el) => { el.disabled = true; try { const r = await api("/admin/api/backup/create", {}); toast("Backup created (" + kb(r.size) + ")"); show(); } catch (e) { toast(e.message); el.disabled = false; } },
    bdel: async (el) => { if (!confirm("Delete this backup file?")) return; try { await api("/admin/api/backup/delete", { key: el.dataset.k }); show(); } catch (e) { toast(e.message); } },
    brestore: async (el) => { try { const k = el.dataset.k; await api("/admin/api/backup/restore", { key: k, validate_only: true }); if (prompt("This REPLACES the current database (a safety backup is made first). Type RESTORE to confirm.") !== "RESTORE") return; toast("Restoring… please wait"); const r = await api("/admin/api/backup/restore", { key: k, confirm: "RESTORE" }); toast("Restored. Safety backup: " + r.pre_restore.split("/").pop()); setTimeout(() => location.reload(), 2500); } catch (e) { toast(e.message); } },
    brestorefile: async () => { try { const data = JSON.parse(await fileText($("#bfile"))); await api("/admin/api/backup/restore", { data, validate_only: true }); if (prompt("File is valid. This REPLACES the current database (a safety backup is made first). Type RESTORE to confirm.") !== "RESTORE") return; toast("Restoring… please wait"); const r = await api("/admin/api/backup/restore", { data, confirm: "RESTORE" }); toast("Restored. Safety backup: " + r.pre_restore.split("/").pop()); setTimeout(() => location.reload(), 2500); } catch (e) { fail(e); } },
  };
  document.addEventListener("click", (e) => { const el = e.target.closest("[data-a]"); if (!el || !A[el.dataset.a]) return; e.preventDefault(); A[el.dataset.a](el, e); });
  document.addEventListener("change", async (e) => { if (e.target.id === "bauto") { try { await api("/admin/api/backup/auto", { on: e.target.checked }); toast("Saved"); } catch (x) { toast(x.message); } } });
  (async function () { try { const w = await api("/admin/api/whoami"); S.csrf = w.csrf; S.main = w.main; S.perms = w.perms; show(); } catch { location.replace("/"); } })();
}
