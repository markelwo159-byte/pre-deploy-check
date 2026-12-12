#!/usr/bin/env node
// enterprise-tests: proves role-based access, tenant isolation and audit logging against a RUNNING copy of an app
// (local or staging; never production). No dependencies: Node 18+.
//
//   node enterprise-tests.mjs security-matrix.json
//
// security-matrix.json (keep it in the app's repo, next to its tests; tokens come from environment variables):
// {
//   "base": "http://localhost:8787",
//   "users": {                                   // one signed-in test user per role and tenant
//     "ownerA":  { "tenant": "A", "role": "owner",  "auth": "Bearer ${TOKEN_OWNER_A}" },
//     "staffA":  { "tenant": "A", "role": "staff",  "auth": "Bearer ${TOKEN_STAFF_A}" },
//     "ownerB":  { "tenant": "B", "role": "owner",  "auth": "Bearer ${TOKEN_OWNER_B}" },
//     "anon":    { "tenant": null, "role": "none",  "auth": "" }
//   },
//   "records": { "A": { "order": "ord_a1" }, "B": { "order": "ord_b1" } },   // one known record per tenant
//   "routes": [                                    // who may call what (everyone not listed must be refused)
//     { "method": "GET",   "path": "/api/orders/{A.order}", "allow": ["ownerA", "staffA"] },
//     { "method": "PATCH", "path": "/api/orders/{A.order}", "allow": ["ownerA", "staffA"], "body": { "stage": 2 } },
//     { "method": "PUT",   "path": "/api/settings/prices", "allow": ["ownerA"], "body": { "gold": 1 } },
//     { "method": "POST",  "path": "/api/users/invite",     "allow": ["ownerA"], "body": { "email": "t@example.test", "role": "staff" } }
//   ],
//   "massAssign": [                                // privilege fields the server must ignore
//     { "as": "staffA", "method": "PATCH", "path": "/api/me", "body": { "role": "owner", "isAdmin": true }, "check": { "method": "GET", "path": "/api/me", "mustNotContain": ["\"owner\"", "\"isAdmin\":true"] } }
//   ],
//   "audit": {                                     // an action must leave an audit entry, and entries can't be changed
//     "as": "ownerA", "do": { "method": "PUT", "path": "/api/settings/prices", "body": { "gold": 2 } },
//     "list": { "method": "GET", "path": "/api/audit?limit=5", "mustContain": ["settings", "ownerA-user-id"] },
//     "tamper": [ { "method": "DELETE", "path": "/api/audit/{latest}" }, { "method": "PATCH", "path": "/api/audit/{latest}", "body": { "action": "x" } } ]
//   }
// }
//
// Checks: every route × every user (allowed -> 2xx, everyone else -> 401/403/404, never 2xx), every route again with
// the OTHER tenant's record ids (IDOR / tenant isolation), privilege fields in bodies are ignored, and audit entries are
// written and can't be deleted or edited. Exit 1 on any failure.
import { readFileSync } from 'node:fs';

const file = process.argv[2];
if (!file) { console.log('usage: node enterprise-tests.mjs security-matrix.json'); process.exit(2); }
const env = (s) => String(s).replace(/\$\{(\w+)\}/g, (_, k) => process.env[k] ?? '');
const M = JSON.parse(readFileSync(file, 'utf8'));
if (/^https?:\/\/(www\.)?[^/]*\.(com|net|org|io|shop|store)(\/|$)/i.test(env(M.base)) && !process.env.ALLOW_NON_LOCAL) {
  console.log(`Refusing to run against ${env(M.base)}: use a local or staging copy (set ALLOW_NON_LOCAL=1 for a staging domain you own).`);
  process.exit(2);
}
let fails = 0, passes = 0;
const out = (ok, name, detail = '') => { ok ? passes++ : fails++; console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? '  ->  ' + detail : ''}`); };
const fill = (p, rec = M.records, extra = {}) => p.replace(/\{(\w+)\.(\w+)\}/g, (_, t, k) => rec?.[t]?.[k] ?? `missing-${t}-${k}`).replace(/\{(\w+)\}/g, (_, k) => extra[k] ?? `{${k}}`);

async function call(userKey, method, path, body) {
  const u = M.users[userKey];
  const headers = { accept: 'application/json' };
  const auth = env(u?.auth || '');
  if (auth) headers.authorization = auth;
  if (body) headers['content-type'] = 'application/json';
  try {
    const r = await fetch(env(M.base) + path, { method, headers, body: body ? JSON.stringify(body) : undefined, redirect: 'manual', signal: AbortSignal.timeout(15000) });
    return { status: r.status, text: await r.text() };
  } catch (e) { return { status: 0, text: String(e) }; }
}
const ok2xx = (s) => s >= 200 && s < 300;
const refused = (s) => [401, 403, 404].includes(s);

// 1. role-based access: allowed users get through, everyone else is refused
console.log('\n-- role-based access');
for (const r of M.routes || []) {
  const path = fill(r.path);
  for (const who of Object.keys(M.users)) {
    const res = await call(who, r.method, path, r.body);
    const allowed = (r.allow || []).includes(who);
    out(allowed ? ok2xx(res.status) : refused(res.status), `${r.method} ${r.path} as ${who}`, `${res.status} (expected ${allowed ? '2xx' : '401/403/404'})`);
  }
}

// 2. tenant isolation: the same routes with the other tenant's ids must be refused for everyone in this tenant
console.log('\n-- tenant isolation (other tenant\'s ids)');
const tenants = Object.keys(M.records || {});
for (const r of M.routes || []) {
  if (!/\{\w+\.\w+\}/.test(r.path)) continue;
  for (const who of Object.keys(M.users)) {
    const mine = M.users[who].tenant;
    for (const other of tenants.filter((t) => t !== mine)) {
      const swapped = r.path.replace(/\{(\w+)\.(\w+)\}/g, (_, t, k) => `{${other}.${k}}`);
      const res = await call(who, r.method, fill(swapped), r.body);
      out(!ok2xx(res.status), `${r.method} ${swapped} as ${who} (tenant ${mine ?? 'none'})`, `${res.status}`);
    }
  }
}

// 3. mass assignment: privilege fields in a body are ignored
if (M.massAssign?.length) console.log('\n-- privilege fields in requests are ignored');
for (const m of M.massAssign || []) {
  await call(m.as, m.method, fill(m.path), m.body);
  const chk = await call(m.as, m.check.method, fill(m.check.path));
  const leaked = (m.check.mustNotContain || []).filter((s) => chk.text.includes(s));
  out(!leaked.length, `${m.method} ${m.path} with ${Object.keys(m.body).join(', ')} as ${m.as}`, leaked.length ? `server accepted: ${leaked.join(', ')}` : '');
}

// 4. audit log: written, and append-only
if (M.audit) {
  console.log('\n-- audit log');
  const a = M.audit;
  await call(a.as, a.do.method, fill(a.do.path), a.do.body);
  const list = await call(a.as, a.list.method, fill(a.list.path));
  const missing = (a.list.mustContain || []).filter((s) => !list.text.includes(env(s)));
  out(ok2xx(list.status) && !missing.length, `${a.do.method} ${a.do.path} leaves an audit entry`, missing.length ? `missing ${missing.join(', ')} (status ${list.status})` : '');
  let latest = '';
  try { const j = JSON.parse(list.text); const arr = Array.isArray(j) ? j : j.items || j.entries || j.data || []; latest = arr[0]?.id ?? ''; } catch {}
  for (const t of a.tamper || []) {
    for (const who of Object.keys(M.users)) {
      const res = await call(who, t.method, fill(t.path, M.records, { latest }), t.body);
      out(!ok2xx(res.status), `${t.method} ${t.path} as ${who} (audit entries can't be changed)`, `${res.status}`);
    }
  }
}

console.log(`\n${fails} FAIL · ${passes} PASS`);
process.exit(fails ? 1 : 0);
