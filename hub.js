import { DurableObject } from 'cloudflare:workers';
import { int, str } from './util.js';

export class Hub extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair('ping', 'pong'));
  }

  async fetch(req) {
    if (req.headers.get('upgrade') !== 'websocket') return new Response('Expected WebSocket', { status: 426 });
    const uid = req.headers.get('x-uid');
    if (!uid) return new Response('Forbidden', { status: 403 });
    const first = this.ctx.getWebSockets().length === 0;
    const pair = new WebSocketPair();
    this.ctx.acceptWebSocket(pair[1]);
    pair[1].serializeAttachment({ uid });
    if (first) this.ctx.waitUntil(this.presence(uid, 1));
    return new Response(null, { status: 101, webSocket: pair[0] });
  }

  push(evt) {
    const s = JSON.stringify(evt);
    let n = 0;
    for (const w of this.ctx.getWebSockets()) { try { w.send(s); n++; } catch (e) {} }
    return n;
  }

  async fan(uids, evt) {
    await Promise.allSettled([...new Set(uids)].map((u) => this.env.HUB.getByName(u).push(evt)));
  }

  async presence(uid, online) {
    const t = Date.now();
    const me = await this.env.DB.prepare('UPDATE users SET online=?1, seen=?2 WHERE id=?3 RETURNING hide_seen').bind(online, t, uid).first();
    if (!me || me.hide_seen) return;
    const peers = (await this.env.DB.prepare("SELECT DISTINCT m2.uid AS uid FROM members m1 JOIN convs c ON c.id=m1.cid AND c.kind='d' JOIN members m2 ON m2.cid=c.id AND m2.uid!=m1.uid JOIN users u ON u.id=m2.uid AND u.online=1 WHERE m1.uid=?1 AND m1.state='ok' AND m2.state='ok' LIMIT 30").bind(uid).all()).results;
    await this.fan(peers.map((p) => p.uid), { t: 'pr', uid, online, seen: t });
  }

  async webSocketMessage(ws, raw) {
    if (typeof raw !== 'string' || raw.length > 40000) return;
    let m;
    try { m = JSON.parse(raw); } catch (e) { return; }
    const a = ws.deserializeAttachment();
    const uid = a && a.uid;
    if (!uid || !m || typeof m !== 'object') return;
    const db = this.env.DB;
    const cid = str(m.cid, 40);
    if (m.t === 'ack' || m.t === 'read') {
      const seq = int(m.seq, -1);
      if (!cid || seq < 0) return;
      await db.prepare('UPDATE members SET dseq=MAX(dseq,?3), rseq=MAX(rseq,?4) WHERE cid=?1 AND uid=?2').bind(cid, uid, seq, m.t === 'read' ? seq : 0).run();
      const rows = (await db.prepare("SELECT uid,dseq,rseq FROM members WHERE cid=?1 AND state IN ('ok','req')").bind(cid).all()).results;
      const mine = rows.find((r) => r.uid === uid);
      if (!mine) return;
      await this.fan(rows.filter((r) => r.uid !== uid).map((r) => r.uid), { t: 'rc', cid, uid, dseq: mine.dseq, rseq: mine.rseq });
    } else if (m.t === 'typing') {
      if (!cid) return;
      const rows = (await db.prepare("SELECT uid FROM members WHERE cid=?1 AND state='ok'").bind(cid).all()).results;
      if (!rows.some((r) => r.uid === uid)) return;
      await this.fan(rows.filter((r) => r.uid !== uid).map((r) => r.uid), { t: 'ty', cid, uid });
    } else if (m.t === 'sig') {
      await this.signal(uid, m);
    }
  }

  async signal(uid, m) {
    const cid = str(m.cid, 40), to = str(m.to, 40), k = str(m.k, 12);
    if (!cid || !to || to === uid || !['offer', 'answer', 'ice', 'end'].includes(k)) return;
    const ok = await this.env.DB.prepare("SELECT 1 AS x FROM members x JOIN members y ON x.cid=y.cid WHERE x.cid=?1 AND x.uid=?2 AND y.uid=?3 AND x.state='ok' AND y.state='ok' AND NOT EXISTS(SELECT 1 FROM blocks WHERE (a=?2 AND b=?3) OR (a=?3 AND b=?2))").bind(cid, uid, to).first();
    if (!ok) { this.push({ t: 'sig', k: 'end', from: to, cid, why: 'unavailable' }); return; }
    const out = { t: 'sig', k, from: uid, cid };
    if (k === 'offer') { out.video = m.video ? 1 : 0; out.sdp = str(m.sdp, 20000); }
    else if (k === 'answer') out.sdp = str(m.sdp, 20000);
    else if (k === 'ice') out.c = m.c && typeof m.c === 'object' ? { candidate: str(m.c.candidate, 600), sdpMid: str(m.c.sdpMid, 20), sdpMLineIndex: int(m.c.sdpMLineIndex, 0) } : null;
    else out.why = str(m.why, 20);
    await this.fan([to], out);
  }

  async webSocketClose(ws) { await this.gone(ws); }
  async webSocketError(ws) { await this.gone(ws); }
  async gone(ws) {
    const a = ws.deserializeAttachment();
    const left = this.ctx.getWebSockets().filter((w) => w !== ws).length;
    if (!left && a && a.uid) await this.presence(a.uid, 0);
  }
}
