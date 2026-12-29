// نظام إدارة العمل — يعمل بـ Node.js 18+ بدون أي مكتبات
const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto');
const PORT = process.env.PORT || 3000;
const DATA = process.env.DATA_DIR || path.join(__dirname, 'data');
const TZ = 'Africa/Cairo';
fs.mkdirSync(path.join(DATA, 'photos'), { recursive: true });
fs.mkdirSync(path.join(DATA, 'media'), { recursive: true });
const DB = path.join(DATA, 'db.json');
let db = fs.existsSync(DB) ? JSON.parse(fs.readFileSync(DB, 'utf8'))
  : { users: [], records: [], messages: [], sessions: {}, office: null, seq: 1 };
const save = () => { fs.writeFileSync(DB + '.tmp', JSON.stringify(db)); fs.renameSync(DB + '.tmp', DB); };

const hash = (p, salt = crypto.randomBytes(16).toString('hex')) => salt + ':' + crypto.scryptSync(p, salt, 32).toString('hex');
const check = (p, h) => crypto.timingSafeEqual(Buffer.from(hash(p, h.split(':')[0])), Buffer.from(h));
if (!db.users.length) {
  const pass = process.env.ADMIN_PASSWORD || crypto.randomBytes(5).toString('hex');
  db.users.push({ id: db.seq++, name: 'المدير', username: 'admin', role: 'manager', active: true, pass: hash(pass) });
  save();
  console.log(`حساب المدير الأول: admin / ${pass}`);
}

const day = t => new Intl.DateTimeFormat('en-CA', { timeZone: TZ }).format(t); // YYYY-MM-DD
const pub = u => ({ id: u.id, name: u.name, username: u.username, role: u.role, active: u.active });
const clients = new Map(); // res -> user id
const isBoss = id => db.users.some(u => u.id === id && u.role === 'manager');
const broadcast = (event, data, only) => { for (const [r, id] of clients) if (!only || only(id)) r.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`); };
const online = () => broadcast('online', [...new Set(clients.values())].map(id => db.users.find(u => u.id === id)?.name));
const live = new Map(); // آخر موقع لكل موظف (في الذاكرة فقط)
let talker = null; // مين ماسك اللاسلكي دلوقتي
const busy = () => talker && talker.until > Date.now() ? talker : null;
const free = () => { talker = null; broadcast('ptt', null); };
const openRecord = id => db.records.find(r => r.user === id && !r.out && Date.now() - r.in.time < 20 * 3600000);
const MEDIA = { 'image/jpeg': 'jpg', 'audio/webm': 'weba', 'audio/mp4': 'm4a', 'audio/ogg': 'ogg' };
const fails = new Map();

function distance(a, b) {
  const R = 6371000, r = x => x * Math.PI / 180;
  const h = Math.sin(r(b.lat - a.lat) / 2) ** 2 + Math.cos(r(a.lat)) * Math.cos(r(b.lat)) * Math.sin(r(b.lng - a.lng) / 2) ** 2;
  return Math.round(2 * R * Math.asin(Math.sqrt(h)));
}
const send = (res, code, obj) => { res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' }); res.end(JSON.stringify(obj)); };
const body = req => new Promise((ok, no) => {
  let s = '';
  req.on('data', c => { s += c; if (s.length > 3e6) { no(new Error('الملف كبير جدا')); req.destroy(); } });
  req.on('end', () => { try { ok(s ? JSON.parse(s) : {}); } catch { no(new Error('بيانات غير صحيحة')); } });
});

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://x'), p = url.pathname;
    if (req.method === 'GET' && p === '/') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end(fs.readFileSync(path.join(__dirname, 'index.html')));
    }
    const files = { '/leaflet.js': ['leaflet.js', 'text/javascript'], '/leaflet.css': ['leaflet.css', 'text/css'], '/manifest.json': ['manifest.json', 'application/manifest+json'], '/icon-192.png': ['icon-192.png', 'image/png'], '/icon-512.png': ['icon-512.png', 'image/png'], '/.well-known/assetlinks.json': ['assetlinks.json', 'application/json'] };
    if (req.method === 'GET' && Object.hasOwn(files, p) && fs.existsSync(path.join(__dirname, files[p][0]))) {
      res.writeHead(200, { 'Content-Type': files[p][1] });
      return res.end(fs.readFileSync(path.join(__dirname, files[p][0])));
    }
    if (req.method === 'POST' && !String(req.headers['content-type']).startsWith('application/json')) return send(res, 415, { error: 'طلب غير مسموح' });

    if (p === '/api/login' && req.method === 'POST') {
      const b = await body(req), name = String(b.username || '').trim().toLowerCase();
      const f = fails.get(name);
      if (f && f.n >= 5 && Date.now() - f.t < 600000) return send(res, 429, { error: 'محاولات كثيرة، استنى 10 دقايق' });
      const u = db.users.find(u => u.username === name && u.active);
      if (!u || !check(String(b.password || ''), u.pass)) {
        fails.set(name, { n: (f && Date.now() - f.t < 600000 ? f.n : 0) + 1, t: Date.now() });
        return send(res, 401, { error: 'اسم المستخدم أو كلمة السر غلط' });
      }
      fails.delete(name);
      const token = crypto.randomBytes(32).toString('hex');
      db.sessions[token] = u.id; save();
      const secure = req.headers['x-forwarded-proto'] === 'https' ? '; Secure' : '';
      res.setHeader('Set-Cookie', `sid=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=2592000${secure}`);
      return send(res, 200, pub(u));
    }

    const token = /(?:^|; )sid=([a-f0-9]{64})/.exec(req.headers.cookie || '')?.[1];
    const me = db.users.find(u => u.id === db.sessions[token] && u.active);
    if (!me) return send(res, 401, { error: 'سجل دخول الأول' });
    const boss = me.role === 'manager';
    const b = req.method === 'POST' ? await body(req) : {};

    if (p === '/api/me') return send(res, 200, pub(me));
    if (p === '/api/logout') { delete db.sessions[token]; save(); return send(res, 200, {}); }
    if (p === '/api/password' && req.method === 'POST') {
      if (!check(String(b.old || ''), me.pass)) return send(res, 400, { error: 'كلمة السر القديمة غلط' });
      if (String(b.password || '').length < 6) return send(res, 400, { error: 'كلمة السر 6 حروف على الأقل' });
      me.pass = hash(String(b.password)); save(); return send(res, 200, {});
    }

    if (p === '/api/attend' && req.method === 'POST') {
      const lat = Number(b.lat), lng = Number(b.lng);
      if (!Number.isFinite(lat) || !Number.isFinite(lng)) return send(res, 400, { error: 'الموقع مطلوب' });
      const m = /^data:image\/jpeg;base64,([A-Za-z0-9+/=]+)$/.exec(b.photo || '');
      if (!m) return send(res, 400, { error: 'الصورة مطلوبة' });
      const now = Date.now();
      // انصراف الوردية المفتوحة (حتى لو عدت نص الليل)
      const open = db.records.find(r => r.user === me.id && !r.out && now - r.in.time < 20 * 3600000);
      if (b.type === 'in' && (open || db.records.some(r => r.user === me.id && r.day === day(now)))) return send(res, 400, { error: 'سجلت حضور قبل كده' });
      if (b.type === 'out' && !open) return send(res, 400, { error: 'مفيش حضور مفتوح' });
      if (b.type !== 'in' && b.type !== 'out') return send(res, 400, { error: 'نوع غير معروف' });
      const photo = crypto.randomBytes(12).toString('hex') + '.jpg';
      fs.writeFileSync(path.join(DATA, 'photos', photo), Buffer.from(m[1], 'base64'));
      const dist = db.office ? distance(db.office, { lat, lng }) : null;
      const entry = { time: now, lat, lng, accuracy: Math.round(Number(b.accuracy) || 0), photo, dist, outside: dist !== null && dist > db.office.radius };
      if (b.type === 'in') db.records.push({ id: db.seq++, user: me.id, day: day(now), in: entry, out: null });
      else open.out = entry;
      live.delete(me.id); broadcast('map', {}, isBoss);
      save(); return send(res, 200, { outside: entry.outside });
    }

    if (p === '/api/records') {
      const month = url.searchParams.get('month') || day(Date.now()).slice(0, 7);
      const users = db.users.filter(u => boss || u.id === me.id);
      const records = db.records.filter(r => r.day.startsWith(month) && (boss || r.user === me.id));
      const summary = users.map(u => {
        const mine = records.filter(r => r.user === u.id);
        const ms = mine.reduce((s, r) => s + (r.out ? r.out.time - r.in.time : 0), 0);
        return { ...pub(u), days: new Set(mine.map(r => r.day)).size, hours: +(ms / 3600000).toFixed(1), missing: mine.filter(r => !r.out).length };
      });
      const open = db.records.some(r => r.user === me.id && !r.out && Date.now() - r.in.time < 20 * 3600000);
      const done = !open && db.records.some(r => r.user === me.id && r.day === day(Date.now()));
      return send(res, 200, { summary, records: records.slice().reverse(), open, done, office: db.office });
    }

    if (p.startsWith('/api/photo/')) {
      const f = path.basename(p);
      const r = db.records.find(r => r.in.photo === f || r.out?.photo === f);
      if (!r || (!boss && r.user !== me.id)) return send(res, 404, { error: 'غير موجود' });
      res.writeHead(200, { 'Content-Type': 'image/jpeg' });
      return fs.createReadStream(path.join(DATA, 'photos', f)).pipe(res);
    }

    if (p === '/api/users' && req.method === 'POST') {
      if (!boss) return send(res, 403, { error: 'للمديرين فقط' });
      const password = String(b.password || '');
      if (b.id) {
        const u = db.users.find(u => u.id === b.id);
        if (!u) return send(res, 404, { error: 'غير موجود' });
        if (u.id === me.id && b.active === false) return send(res, 400, { error: 'مينفعش توقف حسابك' });
        if (password) { if (password.length < 6) return send(res, 400, { error: 'كلمة السر 6 حروف على الأقل' }); u.pass = hash(password); }
        if (typeof b.active === 'boolean') u.active = b.active;
        if (password || b.active === false) for (const t in db.sessions) if (db.sessions[t] === u.id) delete db.sessions[t];
        if (b.active === false) for (const [r, id] of clients) if (id === u.id) r.end();
      } else {
        const name = String(b.name || '').trim(), username = String(b.username || '').trim().toLowerCase();
        if (!name || !username || password.length < 6) return send(res, 400, { error: 'اكتب الاسم واسم المستخدم وكلمة سر 6 حروف' });
        if (db.users.some(u => u.username === username)) return send(res, 400, { error: 'اسم المستخدم متكرر' });
        db.users.push({ id: db.seq++, name, username, role: b.role === 'manager' ? 'manager' : 'employee', active: true, pass: hash(password) });
      }
      save(); return send(res, 200, {});
    }

    if (p === '/api/office' && req.method === 'POST') {
      if (!boss) return send(res, 403, { error: 'للمديرين فقط' });
      const o = { lat: Number(b.lat), lng: Number(b.lng), radius: Number(b.radius) || 150 };
      if (!Number.isFinite(o.lat) || !Number.isFinite(o.lng)) return send(res, 400, { error: 'موقع غير صحيح' });
      db.office = o; save(); return send(res, 200, {});
    }

    // الموقع المباشر: يتسجل بس طول ما الموظف مسجل حضور
    if (p === '/api/location' && req.method === 'POST') {
      const lat = Number(b.lat), lng = Number(b.lng);
      if (!openRecord(me.id) || !Number.isFinite(lat) || !Number.isFinite(lng)) return send(res, 200, {});
      live.set(me.id, { lat, lng, time: Date.now() });
      broadcast('map', {}, isBoss); return send(res, 200, {});
    }
    if (p === '/api/map') {
      if (!boss) return send(res, 403, { error: 'للمديرين فقط' });
      const people = db.users.filter(u => u.active).map(u => {
        const r = openRecord(u.id);
        if (!r) return { name: u.name, present: false };
        const l = live.get(u.id), pos = l && l.time > r.in.time ? l : r.in;
        return { name: u.name, present: true, lat: pos.lat, lng: pos.lng, time: pos.time, outside: !!db.office && distance(db.office, pos) > db.office.radius };
      });
      return send(res, 200, { people, office: db.office });
    }

    if (p === '/api/chat') {
      if (req.method === 'GET') return send(res, 200, db.messages.slice(-200));
      const msg = { user: me.id, name: me.name, time: Date.now() };
      if (b.file) {
        const m = /^data:(image\/jpeg|audio\/(?:webm|mp4|ogg))(?:;codecs=[\w.,+-]+)?;base64,([A-Za-z0-9+/=]+)$/.exec(b.file);
        if (!m) return send(res, 400, { error: 'ملف غير مدعوم' });
        msg.type = m[1].startsWith('image') ? 'image' : 'audio';
        msg.file = crypto.randomBytes(12).toString('hex') + '.' + MEDIA[m[1]];
        fs.writeFileSync(path.join(DATA, 'media', msg.file), Buffer.from(m[2], 'base64'));
      } else {
        msg.text = String(b.text || '').trim().slice(0, 1000);
        if (!msg.text) return send(res, 400, { error: 'رسالة فاضية' });
      }
      db.messages.push(msg);
      for (const old of db.messages.splice(0, Math.max(0, db.messages.length - 2000))) if (old.file) fs.rmSync(path.join(DATA, 'media', old.file), { force: true });
      save(); broadcast('chat', msg); return send(res, 200, {});
    }

    if (p.startsWith('/api/media/')) {
      const f = path.basename(p), full = path.join(DATA, 'media', f);
      if (!db.messages.some(m => m.file === f) || !fs.existsSync(full)) return send(res, 404, { error: 'غير موجود' });
      const type = Object.keys(MEDIA).find(t => f.endsWith('.' + MEDIA[t])), size = fs.statSync(full).size;
      const range = /^bytes=(\d+)-(\d*)$/.exec(req.headers.range || '');
      const from = range ? +range[1] : 0, to = range && range[2] ? Math.min(+range[2], size - 1) : size - 1;
      if (from > to) { res.writeHead(416, { 'Content-Range': `bytes */${size}` }); return res.end(); }
      res.writeHead(range ? 206 : 200, { 'Content-Type': type, 'Content-Length': to - from + 1, 'Accept-Ranges': 'bytes', ...(range && { 'Content-Range': `bytes ${from}-${to}/${size}` }) });
      return fs.createReadStream(full, { start: from, end: to }).pipe(res);
    }

    if (p === '/api/ptt' && req.method === 'POST') { // حجز القناة: واحد بس يتكلم
      if (b.on) {
        const t = busy();
        if (t && t.id !== me.id) return send(res, 409, { error: t.name + ' بيتكلم دلوقتي' });
        talker = { id: me.id, name: me.name, until: Date.now() + 35000 };
        broadcast('ptt', { user: me.id, name: me.name });
      } else if (talker?.id === me.id) free();
      return send(res, 200, {});
    }

    if (p === '/api/voice' && req.method === 'POST') { // اللاسلكي: لا يتم حفظ الصوت
      if (!/^data:audio\/[\w.+-]+(;codecs=[\w.,+-]+)?;base64,[A-Za-z0-9+/=]+$/.test(b.audio || '')) return send(res, 400, { error: 'صوت غير صحيح' });
      broadcast('voice', { user: me.id, name: me.name, audio: b.audio });
      if (talker?.id === me.id) free();
      return send(res, 200, {});
    }

    if (p === '/api/events') {
      res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache', 'X-Accel-Buffering': 'no' });
      res.write(': ok\n\n'); clients.set(res, me.id); online();
      const ping = setInterval(() => res.write(': ping\n\n'), 25000);
      req.on('close', () => { clearInterval(ping); clients.delete(res); online(); });
      return;
    }
    send(res, 404, { error: 'غير موجود' });
  } catch (e) { console.error(e); if (!res.headersSent) send(res, 400, { error: e.message }); }
});
server.listen(PORT, () => console.log(`شغال على http://localhost:${PORT}`));
