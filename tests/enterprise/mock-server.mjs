// A tiny app for testing enterprise-tests.mjs. MODE=good behaves; MODE=bad has the classic holes.
import http from 'node:http';
const BAD = process.env.MODE === 'bad';
const users = { tA: { id: 'uA', tenant: 'A', role: 'owner' }, tS: { id: 'uS', tenant: 'A', role: 'staff' }, tB: { id: 'uB', tenant: 'B', role: 'owner' } };
const orders = { ord_a1: { tenant: 'A', stage: 1 }, ord_b1: { tenant: 'B', stage: 1 } };
const perms = { owner: ['orders.read', 'orders.update', 'prices.edit'], staff: ['orders.read', 'orders.update'] };
const audit = []; let n = 0;
http.createServer(async (req, res) => {
  const me = users[(req.headers.authorization || '').replace('Bearer ', '')];
  let body = ''; for await (const c of req) body += c; body = body ? JSON.parse(body) : {};
  const send = (s, j) => { res.writeHead(s, { 'content-type': 'application/json' }); res.end(JSON.stringify(j ?? {})); };
  const can = (p) => me && perms[me.role]?.includes(p);
  const url = new URL(req.url, 'http://x'); const m = url.pathname.match(/^\/api\/orders\/(\w+)$/);
  if (m) {
    const o = orders[m[1]]; if (!o) return send(404);
    if (!me) return send(401);
    if (!BAD && o.tenant !== me.tenant) return send(404);
    if (req.method === 'GET') return can('orders.read') ? send(200, o) : send(403);
    if (req.method === 'PATCH') { if (!can('orders.update')) return send(403); o.stage = body.stage; audit.unshift({ id: ++n, actor: me.id, action: 'orders.update' }); return send(200, o); }
  }
  if (url.pathname === '/api/settings/prices' && req.method === 'PUT') {
    if (!(BAD ? me : can('prices.edit'))) return send(me ? 403 : 401);
    if (!BAD) audit.unshift({ id: ++n, actor: me.id, action: 'settings.prices' }); return send(200);
  }
  if (url.pathname === '/api/me') { if (!me) return send(401); if (req.method === 'PATCH') { if (BAD) Object.assign(me, body); return send(200, me); } return send(200, me); }
  if (url.pathname === '/api/audit' && req.method === 'GET') return me ? send(200, audit.filter(() => true)) : send(401);
  if (url.pathname.startsWith('/api/audit/')) { if (BAD && me) { audit.shift(); return send(200); } return send(me ? 405 : 401); }
  send(404);
}).listen(+process.env.PORT || 8799, '127.0.0.1');
