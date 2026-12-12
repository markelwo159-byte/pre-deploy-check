const PERMISSIONS = { owner: ['orders.read', 'orders.update', 'users.manage'], staff: ['orders.read', 'orders.update'] };
const requirePermission = (p) => (req, res, next) => (PERMISSIONS[req.user.role] || []).includes(p) ? next() : res.status(403).end();
app.patch('/api/orders/:id', requirePermission('orders.update'), async (req, res) => {
  const tenantId = req.user.tenantId;                       // from the session
  await db.orders.update({ id: req.params.id, tenant_id: tenantId }, { stage: req.body.stage });
  await auditLog.write({ actor: req.user.id, action: 'orders.update', target: req.params.id });
  res.json({ ok: true });
});
app.post('/api/login', async (req, res) => { const s = await signIn(req.body); await auditLog.write({ action: 'login', actor: s.userId }); res.json(s); });
app.post('/api/users/:id/role', requirePermission('users.manage'), async (req, res) => { await setRole(req.params.id, req.body.newRole); await auditLog.write({ action: 'role change' }); res.end(); });
app.get('/api/export', requirePermission('orders.read'), async (req, res) => { await auditLog.write({ action: 'export' }); res.end(); });
app.delete('/api/orders/:id', requirePermission('orders.update'), async (req, res) => { await auditLog.write({ action: 'delete order' }); res.end(); });
const key = `${req.user.tenantId}/uploads/${name}`; await r2.put(key, file);
