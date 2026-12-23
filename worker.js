import { Hub } from './hub.js';
import ASSETS from './assets.js';
import { now, rnd, sha, hmac, eq, HttpError, bad, str, int, json, QUESTIONS } from './util.js';

export { Hub };

const MAX_GROUP = 25;
const SESSION_MS = 30 * 864e5;
const B43 = /^[A-Za-z0-9_-]{43}$/;
const EMAIL = /^[^@ ]+@[^@ ]+[.][^@ ]+$/;
const PHONE = /^[+]?[0-9]{7,15}$/;
const MSG = 'id,cid,seq,uid,kind,body,media,reply,ts,edited,del';
const one = (env, sql, ...b) => env.DB.prepare(sql).bind(...b).first();
const all = async (env, sql, ...b) => (await env.DB.prepare(sql).bind(...b).all()).results;
const run = (env, sql, ...b) => env.DB.prepare(sql).bind(...b).run();
const st = (env, sql, ...b) => env.DB.prepare(sql).bind(...b);
const fan = (env, uids, evt) => Promise.allSettled([...new Set(uids)].map((u) => env.HUB.getByName(u).push(evt)));
const dkey = (a, b) => (a < b ? a + ':' + b : b + ':' + a);
const pub = (u) => ({ id: u.id, username: u.username, name: u.name, about: u.about, online: u.hide_seen ? 0 : u.online, seen: u.hide_seen ? 0 : u.seen });
const relView = (r) => ({ ...pub(r), iadd: !!r.iadd, addme: !!r.addme, blocked: !!r.blocked });
const selfView = (u) => ({ id: u.id, username: u.username, name: u.name, about: u.about, email: u.email || '', phone: u.phone || '', hide_seen: u.hide_seen });
const verifier = (salt, k) => sha(salt + ':' + k);
const adminOf = (m) => m.role === 'o' || m.role === 'a';

const SEC = {
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer',
  'permissions-policy': 'camera=(self), microphone=(self), geolocation=()',
  'content-security-policy': "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; media-src 'self' data: blob:; connect-src 'self' wss:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
};

function serve(path) {
  let a = ASSETS[path];
  if (!a) {
    if (path.includes('.')) return new Response('Not found', { status: 404 });
    a = ASSETS['/index.html'];
  }
  const long = path === '/app.js' || path === '/app.css' || path === '/icon.svg';
  return new Response(a.b, { headers: { 'content-type': a.t, 'cache-control': long ? 'public, max-age=300' : 'no-cache', ...SEC } });
}

async function limit(env, key, max, sec) {
  const t = now();
  const r = await one(env, 'INSERT INTO rl(k,n,t) VALUES(?1,1,?2) ON CONFLICT(k) DO UPDATE SET n=CASE WHEN rl.t<?3 THEN 1 ELSE rl.n+1 END, t=CASE WHEN rl.t<?3 THEN ?2 ELSE rl.t END RETURNING n', key, t + sec * 1000, t);
  if (r && r.n > max) bad(429, 'Too many attempts. Please wait a while and try again.');
  if (Math.random() < 0.01) await run(env, 'DELETE FROM rl WHERE t<?1', t);
}

async function authUser(req, env) {
  const m = (req.headers.get('cookie') || '').match(/(?:^|; *)__Host-s=([A-Za-z0-9_-]+)/);
  if (!m) return null;
  const h = await sha(m[1]), t = now();
  const row = await one(env, 'SELECT u.*, s.seen_at AS sat FROM sessions s JOIN users u ON u.id=s.uid WHERE s.h=?1 AND s.seen_at>?2', h, t - SESSION_MS);
  if (!row) return null;
  if (t - row.sat > 36e5) await run(env, 'UPDATE sessions SET seen_at=?1 WHERE h=?2', t, h);
  row.sh = h;
  return row;
}

async function startSession(c, uid) {
  const tok = rnd(32), t = now();
  await run(c.env, 'INSERT INTO sessions(h,uid,created,seen_at,ua) VALUES(?1,?2,?3,?3,?4)', await sha(tok), uid, t, str(c.req.headers.get('user-agent'), 120));
  const u = await one(c.env, 'SELECT * FROM users WHERE id=?1', uid);
  return json({ me: selfView(u) }, 200, { 'set-cookie': '__Host-s=' + tok + '; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=' + (SESSION_MS / 1000) });
}

const memberRow = (env, cid, uid) => one(env, 'SELECT m.role,m.state,c.kind,c.owner FROM members m JOIN convs c ON c.id=m.cid WHERE m.cid=?1 AND m.uid=?2', cid, uid);
async function mustMember(env, cid, uid) {
  const m = await memberRow(env, cid, uid);
  if (!m || (m.state !== 'ok' && m.state !== 'req')) bad(403, 'You are not in this chat');
  return m;
}
const memberIds = async (env, cid) => (await all(env, "SELECT uid FROM members WHERE cid=?1 AND state IN ('ok','req')", cid)).map((r) => r.uid);
async function mustNotBlocked(env, a, b) {
  if (await one(env, 'SELECT 1 AS x FROM blocks WHERE (a=?1 AND b=?2) OR (a=?2 AND b=?1)', a, b)) bad(403, 'This person is not available');
}
const isContact = async (env, a, b) => !!(await one(env, 'SELECT 1 AS x FROM adds x JOIN adds y ON y.a=x.b AND y.b=x.a WHERE x.a=?1 AND x.b=?2', a, b));
async function requireContacts(env, me, ids) {
  const ph = ids.map((_, i) => '?' + (i + 2)).join(',');
  const r = await one(env, 'SELECT count(*) AS n FROM adds x JOIN adds y ON y.a=x.b AND y.b=x.a WHERE x.a=?1 AND x.b IN (' + ph + ')', me, ...ids);
  if (!r || r.n !== ids.length) bad(403, 'You can only add contacts (people who added you back)');
}

async function chatList(env, meId, onlyCid) {
  const rows = await all(env, "SELECT c.id,c.kind,c.title,c.owner,c.seq,c.updated,m.state,m.role,m.muted,m.rseq,m.dseq,(SELECT count(*) FROM msgs x WHERE x.cid=c.id AND x.seq>m.rseq AND x.uid!=?1 AND x.del=0) AS unread,(SELECT json_object('id',l.id,'uid',l.uid,'kind',l.kind,'body',substr(l.body,1,100),'ts',l.ts,'del',l.del) FROM msgs l WHERE l.cid=c.id ORDER BY l.seq DESC LIMIT 1) AS last FROM members m JOIN convs c ON c.id=m.cid WHERE m.uid=?1 AND m.state IN ('ok','req') AND ((?2 IS NOT NULL AND c.id=?2) OR (?2 IS NULL AND (c.kind='g' OR EXISTS(SELECT 1 FROM msgs y WHERE y.cid=c.id)))) ORDER BY c.updated DESC LIMIT 200", meId, onlyCid || null);
  if (!rows.length) return [];
  const mem = await all(env, "SELECT m.cid,m.uid,m.role,m.dseq,m.rseq,u.username,u.name,u.online,u.seen,u.hide_seen FROM members m JOIN users u ON u.id=m.uid WHERE m.state IN ('ok','req') AND ((?2 IS NOT NULL AND m.cid=?2) OR (?2 IS NULL AND m.cid IN (SELECT cid FROM members WHERE uid=?1 AND state IN ('ok','req'))))", meId, onlyCid || null);
  const by = {};
  for (const r of mem) (by[r.cid] = by[r.cid] || []).push({ uid: r.uid, role: r.role, dseq: r.dseq, rseq: r.rseq, username: r.username, name: r.name, online: r.hide_seen ? 0 : r.online, seen: r.hide_seen ? 0 : r.seen });
  return rows.map((r) => {
    let last = null;
    try { last = r.last ? JSON.parse(r.last) : null; } catch (e) {}
    return { ...r, last, members: by[r.id] || [] };
  });
}

const routes = [];
const R = (method, path, fn, auth = true) => routes.push({ method, re: new RegExp('^' + path.replace(/:[a-z]+/g, '([^/]+)') + '$'), fn, auth });

R('GET', '/api/config', () => ({ questions: QUESTIONS }), false);
R('GET', '/api/health', async (c) => { await one(c.env, 'SELECT 1 AS ok'); return { ok: true, t: now() }; }, false);

R('POST', '/api/signup', async (c) => {
  const b = c.body;
  await limit(c.env, 'su:' + c.ip, 8, 3600);
  const username = str(b.username, 24).toLowerCase();
  if (!/^[a-z0-9_.]{3,24}$/.test(username)) bad(400, 'Username: 3-24 letters, numbers, _ or .');
  const name = str(b.name, 40) || username;
  const pk = str(b.pk, 64), ak = str(b.ak, 64);
  if (!B43.test(pk) || !B43.test(ak)) bad(400, 'Bad request');
  const qs = Array.isArray(b.qs) ? [...new Set(b.qs.map((x) => str(x, 4)))].filter((x) => QUESTIONS[x]) : [];
  if (qs.length < 2 || qs.length > 3) bad(400, 'Choose 2 or 3 different security questions');
  let email = str(b.email, 120).toLowerCase(), phone = str(b.phone, 24).split(' ').join('').split('-').join('');
  if (email && !EMAIL.test(email)) bad(400, 'Invalid email');
  if (phone && !PHONE.test(phone)) bad(400, 'Invalid phone number');
  const id = rnd(12), salt = rnd(12), sqsalt = rnd(12), t = now();
  try {
    await run(c.env, 'INSERT INTO users(id,username,name,salt,pw,sq,sqsalt,sqa,email,phone,created,seen) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?11)', id, username, name, salt, await verifier(salt, pk), JSON.stringify(qs), sqsalt, await verifier(sqsalt, ak), email || null, phone || null, t);
  } catch (e) {
    if (/UNIQUE/i.test(String(e && e.message))) bad(409, 'That username is already taken');
    throw e;
  }
  return startSession(c, id);
}, false);

R('POST', '/api/login', async (c) => {
  const username = str(c.body.username, 24).toLowerCase(), pk = str(c.body.pk, 64);
  if (!username || !B43.test(pk)) bad(400, 'Bad request');
  await limit(c.env, 'li:ip:' + c.ip, 40, 600);
  await limit(c.env, 'li:u:' + username, 8, 600);
  const u = await one(c.env, 'SELECT * FROM users WHERE username=?1', username);
  const ok = u ? eq(await verifier(u.salt, pk), u.pw) : (await verifier('x', pk), false);
  if (!ok) bad(401, 'Wrong username or password');
  return startSession(c, u.id);
}, false);

R('GET', '/api/reset/q', async (c) => {
  const u = str(c.url.searchParams.get('u'), 24).toLowerCase();
  await limit(c.env, 'rq:' + c.ip, 30, 3600);
  const row = u ? await one(c.env, 'SELECT sq FROM users WHERE username=?1', u) : null;
  let qs;
  if (row) qs = JSON.parse(row.sq);
  else {
    const ids = Object.keys(QUESTIONS), h = await hmac(c.env.APP_SECRET, 'fq:' + u), i = h.charCodeAt(0) % ids.length;
    qs = [ids[i], ids[(i + 1 + (h.charCodeAt(1) % (ids.length - 1))) % ids.length]];
  }
  return { qs };
}, false);

R('POST', '/api/reset', async (c) => {
  const username = str(c.body.username, 24).toLowerCase(), ak = str(c.body.ak, 64), npk = str(c.body.npk, 64);
  if (!username || !B43.test(ak) || !B43.test(npk)) bad(400, 'Bad request');
  await limit(c.env, 'rs:u:' + username, 5, 3600);
  await limit(c.env, 'rs:ip:' + c.ip, 20, 3600);
  const u = await one(c.env, 'SELECT * FROM users WHERE username=?1', username);
  const ok = u ? eq(await verifier(u.sqsalt, ak), u.sqa) : (await verifier('x', ak), false);
  if (!ok) bad(401, 'Those answers do not match. Check the spelling and try again.');
  const salt = rnd(12);
  await c.env.DB.batch([
    st(c.env, 'UPDATE users SET salt=?1, pw=?2 WHERE id=?3', salt, await verifier(salt, npk), u.id),
    st(c.env, 'DELETE FROM sessions WHERE uid=?1', u.id)
  ]);
  return startSession(c, u.id);
}, false);

R('POST', '/api/logout', async (c) => {
  await run(c.env, 'DELETE FROM sessions WHERE h=?1', c.me.sh);
  return json({ ok: true }, 200, { 'set-cookie': '__Host-s=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0' });
});

R('GET', '/api/me', (c) => ({ me: selfView(c.me) }));

R('PATCH', '/api/me', async (c) => {
  const b = c.body, u = c.me;
  const name = 'name' in b ? str(b.name, 40) : u.name;
  if (!name) bad(400, 'Name is required');
  const about = 'about' in b ? str(b.about, 100) : u.about;
  const hide = 'hide_seen' in b ? (b.hide_seen ? 1 : 0) : u.hide_seen;
  let email = u.email, phone = u.phone;
  if ('email' in b) { email = str(b.email, 120).toLowerCase(); if (email && !EMAIL.test(email)) bad(400, 'Invalid email'); email = email || null; }
  if ('phone' in b) { phone = str(b.phone, 24).split(' ').join('').split('-').join(''); if (phone && !PHONE.test(phone)) bad(400, 'Invalid phone number'); phone = phone || null; }
  await run(c.env, 'UPDATE users SET name=?1, about=?2, hide_seen=?3, email=?4, phone=?5 WHERE id=?6', name, about, hide, email, phone, u.id);
  return { me: selfView({ ...u, name, about, hide_seen: hide, email, phone }) };
});

R('POST', '/api/pw', async (c) => {
  const pk = str(c.body.pk, 64), npk = str(c.body.npk, 64);
  if (!B43.test(pk) || !B43.test(npk)) bad(400, 'Bad request');
  await limit(c.env, 'pw:' + c.me.id, 10, 3600);
  if (!eq(await verifier(c.me.salt, pk), c.me.pw)) bad(401, 'Current password is wrong');
  const salt = rnd(12);
  await c.env.DB.batch([
    st(c.env, 'UPDATE users SET salt=?1, pw=?2 WHERE id=?3', salt, await verifier(salt, npk), c.me.id),
    st(c.env, 'DELETE FROM sessions WHERE uid=?1 AND h!=?2', c.me.id, c.me.sh)
  ]);
  return { ok: true };
});

R('GET', '/api/users/search', async (c) => {
  const s = str(c.url.searchParams.get('q'), 30).toLowerCase().split('%').join('');
  if (s.length < 2) return { users: [] };
  const rows = await all(c.env, "SELECT u.id,u.username,u.name,u.about,u.online,u.seen,u.hide_seen,EXISTS(SELECT 1 FROM adds WHERE a=?1 AND b=u.id) AS iadd,EXISTS(SELECT 1 FROM adds WHERE a=u.id AND b=?1) AS addme FROM users u WHERE u.id!=?1 AND (u.username LIKE ?2 OR lower(u.name) LIKE ?3) AND NOT EXISTS(SELECT 1 FROM blocks WHERE a=u.id AND b=?1) LIMIT 20", c.me.id, s + '%', '%' + s + '%');
  return { users: rows.map(relView) };
});

R('GET', '/api/people', async (c) => {
  const rows = await all(c.env, "SELECT u.id,u.username,u.name,u.about,u.online,u.seen,u.hide_seen,EXISTS(SELECT 1 FROM adds WHERE a=?1 AND b=u.id) AS iadd,EXISTS(SELECT 1 FROM adds WHERE a=u.id AND b=?1) AS addme,EXISTS(SELECT 1 FROM blocks WHERE a=?1 AND b=u.id) AS blocked FROM users u WHERE u.id IN (SELECT b FROM adds WHERE a=?1 UNION SELECT a FROM adds WHERE b=?1 UNION SELECT b FROM blocks WHERE a=?1) AND NOT EXISTS(SELECT 1 FROM blocks WHERE a=u.id AND b=?1) ORDER BY u.name LIMIT 300", c.me.id);
  return { people: rows.map(relView) };
});

R('POST', '/api/add', async (c) => {
  const id = str(c.body.id, 40);
  const u = id ? await one(c.env, 'SELECT id FROM users WHERE id=?1', id) : null;
  if (!u) bad(404, 'User not found');
  if (u.id === c.me.id) bad(400, 'You cannot add yourself');
  await mustNotBlocked(c.env, c.me.id, u.id);
  await limit(c.env, 'add:' + c.me.id, 60, 3600);
  await run(c.env, 'INSERT OR IGNORE INTO adds(a,b,t) VALUES(?1,?2,?3)', c.me.id, u.id, now());
  const contact = await isContact(c.env, c.me.id, u.id);
  if (contact) await run(c.env, "UPDATE members SET state='ok' WHERE state='req' AND cid IN (SELECT id FROM convs WHERE dkey=?1)", dkey(c.me.id, u.id));
  c.ctx.waitUntil(fan(c.env, [u.id], { t: 'upd' }));
  return { ok: true, contact };
});

R('DELETE', '/api/add/:id', async (c) => {
  await run(c.env, 'DELETE FROM adds WHERE a=?1 AND b=?2', c.me.id, c.p[0]);
  return { ok: true };
});

R('POST', '/api/block/:id', async (c) => {
  if (c.p[0] === c.me.id) bad(400, 'You cannot block yourself');
  await c.env.DB.batch([
    st(c.env, 'INSERT OR IGNORE INTO blocks(a,b) VALUES(?1,?2)', c.me.id, c.p[0]),
    st(c.env, 'DELETE FROM adds WHERE (a=?1 AND b=?2) OR (a=?2 AND b=?1)', c.me.id, c.p[0])
  ]);
  return { ok: true };
});

R('DELETE', '/api/block/:id', async (c) => {
  await run(c.env, 'DELETE FROM blocks WHERE a=?1 AND b=?2', c.me.id, c.p[0]);
  return { ok: true };
});

R('GET', '/api/chats', async (c) => {
  const l = await chatList(c.env, c.me.id, null);
  return { chats: l.filter((x) => x.state === 'ok'), reqs: l.filter((x) => x.state === 'req') };
});

R('GET', '/api/chats/:id', async (c) => {
  const l = await chatList(c.env, c.me.id, c.p[0]);
  if (!l.length) bad(404, 'Chat not found');
  return { chat: l[0] };
});

R('POST', '/api/chats/direct', async (c) => {
  const other = await one(c.env, 'SELECT id FROM users WHERE id=?1', str(c.body.id, 40));
  if (!other) bad(404, 'User not found');
  if (other.id === c.me.id) bad(400, 'You cannot chat with yourself');
  await mustNotBlocked(c.env, c.me.id, other.id);
  const k = dkey(c.me.id, other.id);
  let conv = await one(c.env, 'SELECT id FROM convs WHERE dkey=?1', k);
  if (!conv) {
    const t = now(), id = rnd(12), contact = await isContact(c.env, c.me.id, other.id);
    await c.env.DB.batch([
      st(c.env, "INSERT OR IGNORE INTO convs(id,kind,title,owner,dkey,seq,created,updated) VALUES(?1,'d','',?2,?3,0,?4,?4)", id, c.me.id, k, t),
      st(c.env, "INSERT OR IGNORE INTO members(cid,uid,role,state,joined) SELECT id,?2,'m','ok',?3 FROM convs WHERE dkey=?1", k, c.me.id, t),
      st(c.env, "INSERT OR IGNORE INTO members(cid,uid,role,state,joined) SELECT id,?2,'m',?4,?3 FROM convs WHERE dkey=?1", k, other.id, t, contact ? 'ok' : 'req')
    ]);
    conv = await one(c.env, 'SELECT id FROM convs WHERE dkey=?1', k);
  }
  return { id: conv.id };
});

R('POST', '/api/chats/group', async (c) => {
  const title = str(c.body.title, 50);
  if (!title) bad(400, 'Group name is required');
  const ids = [...new Set((Array.isArray(c.body.members) ? c.body.members : []).map((x) => str(x, 40)).filter((x) => x && x !== c.me.id))];
  if (ids.length < 1 || ids.length > MAX_GROUP - 1) bad(400, 'Pick 1 to ' + (MAX_GROUP - 1) + ' people');
  await limit(c.env, 'grp:' + c.me.id, 10, 3600);
  await requireContacts(c.env, c.me.id, ids);
  const id = rnd(12), t = now();
  await c.env.DB.batch([
    st(c.env, "INSERT INTO convs(id,kind,title,owner,seq,created,updated) VALUES(?1,'g',?2,?3,0,?4,?4)", id, title, c.me.id, t),
    st(c.env, "INSERT INTO members(cid,uid,role,state,joined) VALUES(?1,?2,'o','ok',?3)", id, c.me.id, t),
    ...ids.map((u) => st(c.env, "INSERT INTO members(cid,uid,role,state,joined) VALUES(?1,?2,'m','ok',?3)", id, u, t))
  ]);
  c.ctx.waitUntil(fan(c.env, ids, { t: 'upd' }));
  return { id };
});

R('PATCH', '/api/chats/:id', async (c) => {
  const cid = c.p[0], m = await mustMember(c.env, cid, c.me.id), b = c.body;
  if ('muted' in b) await run(c.env, 'UPDATE members SET muted=?3 WHERE cid=?1 AND uid=?2', cid, c.me.id, b.muted ? 1 : 0);
  if ('title' in b) {
    if (m.kind !== 'g' || !adminOf(m)) bad(403, 'Only group admins can rename the group');
    const title = str(b.title, 50);
    if (!title) bad(400, 'Group name is required');
    await run(c.env, 'UPDATE convs SET title=?2 WHERE id=?1', cid, title);
  }
  c.ctx.waitUntil(fan(c.env, await memberIds(c.env, cid), { t: 'upd' }));
  return { ok: true };
});

R('POST', '/api/chats/:id/members', async (c) => {
  const cid = c.p[0], m = await mustMember(c.env, cid, c.me.id);
  if (m.kind !== 'g' || !adminOf(m)) bad(403, 'Only group admins can add people');
  const ids = [...new Set((Array.isArray(c.body.ids) ? c.body.ids : []).map((x) => str(x, 40)).filter((x) => x && x !== c.me.id))];
  if (!ids.length) bad(400, 'Pick someone to add');
  const cnt = await one(c.env, "SELECT count(*) AS n FROM members WHERE cid=?1 AND state='ok'", cid);
  if (cnt.n + ids.length > MAX_GROUP) bad(400, 'A group can have up to ' + MAX_GROUP + ' people');
  await requireContacts(c.env, c.me.id, ids);
  const t = now();
  await c.env.DB.batch(ids.map((u) => st(c.env, "INSERT INTO members(cid,uid,role,state,joined) VALUES(?1,?2,'m','ok',?3) ON CONFLICT(cid,uid) DO UPDATE SET state='ok', role='m', joined=?3", cid, u, t)));
  c.ctx.waitUntil(fan(c.env, await memberIds(c.env, cid), { t: 'upd' }));
  return { ok: true };
});

R('DELETE', '/api/chats/:id/members/:uid', async (c) => {
  const cid = c.p[0], target = c.p[1] === 'me' ? c.me.id : c.p[1], m = await mustMember(c.env, cid, c.me.id);
  if (m.kind !== 'g') bad(400, 'This is not a group');
  const before = await memberIds(c.env, cid);
  if (target !== c.me.id) {
    if (!adminOf(m)) bad(403, 'Only group admins can remove people');
    const tm = await one(c.env, 'SELECT role FROM members WHERE cid=?1 AND uid=?2', cid, target);
    if (!tm || tm.role === 'o') bad(403, 'You cannot remove this person');
  }
  await run(c.env, "UPDATE members SET state='left' WHERE cid=?1 AND uid=?2", cid, target);
  if (target === c.me.id && m.role === 'o') {
    await run(c.env, "UPDATE members SET role='o' WHERE cid=?1 AND uid=(SELECT uid FROM members WHERE cid=?1 AND state='ok' ORDER BY (role='a') DESC, joined LIMIT 1)", cid);
    await run(c.env, "UPDATE convs SET owner=(SELECT uid FROM members WHERE cid=?1 AND role='o' AND state='ok' LIMIT 1) WHERE id=?1", cid);
  }
  c.ctx.waitUntil(fan(c.env, before, { t: 'upd' }));
  return { ok: true };
});

R('POST', '/api/chats/:id/accept', async (c) => {
  await mustMember(c.env, c.p[0], c.me.id);
  await run(c.env, "UPDATE members SET state='ok' WHERE cid=?1 AND uid=?2 AND state='req'", c.p[0], c.me.id);
  c.ctx.waitUntil(fan(c.env, await memberIds(c.env, c.p[0]), { t: 'upd' }));
  return { ok: true };
});

R('POST', '/api/chats/:id/decline', async (c) => {
  const m = await mustMember(c.env, c.p[0], c.me.id);
  await run(c.env, "UPDATE members SET state='dec' WHERE cid=?1 AND uid=?2 AND state='req'", c.p[0], c.me.id);
  if (c.body.block && m.kind === 'd') {
    const o = await one(c.env, 'SELECT uid FROM members WHERE cid=?1 AND uid!=?2', c.p[0], c.me.id);
    if (o) await run(c.env, 'INSERT OR IGNORE INTO blocks(a,b) VALUES(?1,?2)', c.me.id, o.uid);
  }
  return { ok: true };
});

R('GET', '/api/chats/:id/messages', async (c) => {
  const cid = c.p[0];
  await mustMember(c.env, cid, c.me.id);
  const before = int(c.url.searchParams.get('before'), 0);
  const rows = await all(c.env, 'SELECT ' + MSG + ' FROM msgs WHERE cid=?1 AND (?2=0 OR seq<?2) ORDER BY seq DESC LIMIT 40', cid, before);
  const ids = rows.map((r) => r.id);
  const reacts = ids.length ? await all(c.env, 'SELECT mid,uid,e FROM reacts WHERE mid IN (' + ids.map((_, i) => '?' + (i + 1)).join(',') + ')', ...ids) : [];
  return { msgs: rows.reverse(), reacts, more: rows.length === 40 };
});

R('POST', '/api/chats/:id/messages', async (c) => {
  const cid = c.p[0], me = c.me.id, b = c.body;
  await limit(c.env, 'msg:' + me, 120, 60);
  const mem = await mustMember(c.env, cid, me);
  const others = await all(c.env, "SELECT uid,state FROM members WHERE cid=?1 AND uid!=?2 AND state IN ('ok','req','dec')", cid, me);
  const kind = ['t', 'img', 'aud', 'call'].includes(b.kind) ? b.kind : 't';
  let body = typeof b.body === 'string' ? b.body.slice(0, 4000) : '', media = null;
  if (kind === 't') { body = body.trim(); if (!body) bad(400, 'Message is empty'); }
  else if (kind === 'img' || kind === 'aud') {
    media = str(b.media, 40);
    if (!(await one(c.env, 'SELECT 1 AS x FROM media WHERE id=?1 AND uid=?2 AND cid=?3', media, me, cid))) bad(400, 'Media not found');
    body = str(body, 200);
  } else body = body.slice(0, 120);
  if (mem.kind === 'd') {
    const o = others[0];
    if (!o) bad(403, 'Chat unavailable');
    if (o.state === 'dec') bad(403, 'This person declined your request');
    await mustNotBlocked(c.env, me, o.uid);
    if (o.state === 'req') {
      if (kind !== 't') bad(403, 'You can only send text until they accept');
      const n = await one(c.env, 'SELECT count(*) AS n FROM msgs WHERE cid=?1 AND uid=?2', cid, me);
      if (n.n >= 3) bad(403, 'Wait for them to accept your request before sending more');
    }
  }
  const id = /^[A-Za-z0-9_-]{16,40}$/.test(b.id || '') ? b.id : rnd(12);
  const dup = await one(c.env, 'SELECT ' + MSG + ' FROM msgs WHERE id=?1', id);
  if (dup) { if (dup.uid !== me || dup.cid !== cid) bad(409, 'Conflict'); return { msg: dup }; }
  const t = now(), reply = str(b.reply, 40) || null;
  await c.env.DB.batch([
    st(c.env, 'UPDATE convs SET seq=seq+1, updated=?2 WHERE id=?1', cid, t),
    st(c.env, 'INSERT INTO msgs(id,cid,seq,uid,kind,body,media,reply,ts) SELECT ?1,id,seq,?3,?4,?5,?6,?7,?8 FROM convs WHERE id=?2', id, cid, me, kind, body, media, reply, t),
    st(c.env, "UPDATE members SET rseq=(SELECT seq FROM convs WHERE id=?1), dseq=(SELECT seq FROM convs WHERE id=?1), state=CASE WHEN state='req' THEN 'ok' ELSE state END WHERE cid=?1 AND uid=?2", cid, me)
  ]);
  const msg = await one(c.env, 'SELECT ' + MSG + ' FROM msgs WHERE id=?1', id);
  c.ctx.waitUntil(fan(c.env, [me, ...others.filter((o) => o.state !== 'dec').map((o) => o.uid)], { t: 'msg', msg }));
  return { msg };
});

async function ownMsg(c) {
  const m = await one(c.env, 'SELECT ' + MSG + ' FROM msgs WHERE id=?1', c.p[0]);
  if (!m || m.uid !== c.me.id || m.del) bad(404, 'Message not found');
  return m;
}

R('PATCH', '/api/messages/:id', async (c) => {
  const m = await ownMsg(c), body = str(c.body.body, 4000);
  if (m.kind !== 't') bad(400, 'Only text can be edited');
  if (!body) bad(400, 'Message is empty');
  await run(c.env, 'UPDATE msgs SET body=?2, edited=1 WHERE id=?1', m.id, body);
  const msg = { ...m, body, edited: 1 };
  c.ctx.waitUntil(fan(c.env, await memberIds(c.env, m.cid), { t: 'ed', msg }));
  return { msg };
});

R('DELETE', '/api/messages/:id', async (c) => {
  const m = await ownMsg(c);
  await c.env.DB.batch([
    st(c.env, "UPDATE msgs SET del=1, body='', media=NULL WHERE id=?1", m.id),
    st(c.env, 'DELETE FROM media WHERE id=?1', m.media || ''),
    st(c.env, 'DELETE FROM reacts WHERE mid=?1', m.id)
  ]);
  const msg = { ...m, del: 1, body: '', media: null };
  c.ctx.waitUntil(fan(c.env, await memberIds(c.env, m.cid), { t: 'ed', msg }));
  return { msg };
});

R('POST', '/api/messages/:id/react', async (c) => {
  const m = await one(c.env, 'SELECT id,cid,del FROM msgs WHERE id=?1', c.p[0]);
  if (!m || m.del) bad(404, 'Message not found');
  await mustMember(c.env, m.cid, c.me.id);
  const e = str(c.body.e, 8);
  if (!e) bad(400, 'Bad request');
  const cur = await one(c.env, 'SELECT e FROM reacts WHERE mid=?1 AND uid=?2', m.id, c.me.id);
  let now_e = e;
  if (cur && cur.e === e) { await run(c.env, 'DELETE FROM reacts WHERE mid=?1 AND uid=?2', m.id, c.me.id); now_e = null; }
  else await run(c.env, 'INSERT OR REPLACE INTO reacts(mid,uid,e) VALUES(?1,?2,?3)', m.id, c.me.id, e);
  c.ctx.waitUntil(fan(c.env, await memberIds(c.env, m.cid), { t: 'rx', cid: m.cid, mid: m.id, uid: c.me.id, e: now_e }));
  return { ok: true };
});

R('POST', '/api/media', async (c) => {
  const cid = str(c.body.cid, 40), mime = str(c.body.mime, 40), b64 = typeof c.body.b64 === 'string' ? c.body.b64 : '';
  if (!/^(image[/](jpeg|png|webp)|audio[/](webm|ogg|mp4|mpeg|aac|x-m4a))(;.*)?$/.test(mime)) bad(415, 'Unsupported file type');
  if (!b64 || b64.length > 1400000) bad(413, 'File is too large (max about 1 MB)');
  await mustMember(c.env, cid, c.me.id);
  await limit(c.env, 'media:' + c.me.id, 60, 3600);
  const id = rnd(12);
  await run(c.env, 'INSERT INTO media(id,cid,uid,mime,data,ts) VALUES(?1,?2,?3,?4,?5,?6)', id, cid, c.me.id, mime, b64, now());
  return { id };
});

R('GET', '/api/media/:id', async (c) => {
  const r = await one(c.env, 'SELECT mime,data,cid FROM media WHERE id=?1', c.p[0]);
  if (!r) bad(404, 'Not found');
  await mustMember(c.env, r.cid, c.me.id);
  return json({ mime: r.mime, b64: r.data }, 200, { 'cache-control': 'private, max-age=86400' });
});

R('GET', '/api/ice', async (c) => {
  const list = [{ urls: ['stun:stun.cloudflare.com:3478', 'stun:stun.l.google.com:19302'] }];
  if (c.env.TURN_KEY_ID && c.env.TURN_KEY_API_TOKEN) {
    try {
      const r = await fetch('https://rtc.live.cloudflare.com/v1/turn/keys/' + c.env.TURN_KEY_ID + '/credentials/generate-ice-servers', { method: 'POST', headers: { authorization: 'Bearer ' + c.env.TURN_KEY_API_TOKEN, 'content-type': 'application/json' }, body: JSON.stringify({ ttl: 10800 }) });
      if (r.ok) { const d = await r.json(); for (const s of d.iceServers || []) if (s.username) list.push(s); }
    } catch (e) {}
  }
  return { iceServers: list };
});

R('GET', '/api/calls', async (c) => ({
  calls: await all(c.env, "SELECT m.id,m.cid,m.uid,m.body,m.ts FROM msgs m JOIN members x ON x.cid=m.cid AND x.uid=?1 AND x.state='ok' WHERE m.kind='call' ORDER BY m.ts DESC LIMIT 50", c.me.id)
}));

async function api(req, env, ctx, url) {
  const method = req.method;
  if (method !== 'GET' && method !== 'HEAD') {
    if (req.headers.get('x-hello') !== '1') bad(403, 'Bad request');
    if (int(req.headers.get('content-length'), 0) > 2200000) bad(413, 'Too large');
  }
  for (const r of routes) {
    if (r.method !== method) continue;
    const m = r.re.exec(url.pathname);
    if (!m) continue;
    const c = { req, env, ctx, url, p: m.slice(1).map(decodeURIComponent), ip: req.headers.get('cf-connecting-ip') || '0', body: {}, me: null };
    if (r.auth) { c.me = await authUser(req, env); if (!c.me) bad(401, 'Please log in'); }
    if (method === 'POST' || method === 'PATCH' || method === 'PUT') {
      try { c.body = await req.json(); } catch (e) { c.body = {}; }
      if (!c.body || typeof c.body !== 'object') c.body = {};
    }
    const out = await r.fn(c);
    return out instanceof Response ? out : json(out);
  }
  bad(404, 'Not found');
}

async function socket(req, env, url) {
  if (req.headers.get('upgrade') !== 'websocket') return new Response('Expected WebSocket', { status: 426 });
  const origin = req.headers.get('origin');
  if (origin && new URL(origin).host !== url.host) return new Response('Forbidden', { status: 403 });
  const me = await authUser(req, env);
  if (!me) return new Response('Unauthorized', { status: 401 });
  const h = new Headers(req.headers);
  h.set('x-uid', me.id);
  return env.HUB.getByName(me.id).fetch(new Request(req, { headers: h }));
}

export default {
  async fetch(req, env, ctx) {
    const url = new URL(req.url);
    try {
      if (url.pathname === '/ws') return await socket(req, env, url);
      if (url.pathname.startsWith('/api/')) return await api(req, env, ctx, url);
      return serve(url.pathname);
    } catch (e) {
      if (e instanceof HttpError) return json({ error: e.message }, e.status);
      console.log('ERR', req.method, url.pathname, (e && e.stack) || String(e));
      return json({ error: 'Server error. Please try again.' }, 500);
    }
  }
};
