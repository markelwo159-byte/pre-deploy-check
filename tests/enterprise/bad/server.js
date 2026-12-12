const express = require('express'); const app = express();
app.post('/api/signup', async (req, res) => { const user = { ...req.body }; await db.users.insert(user); res.json(user); });
app.patch('/api/orders/:id', async (req, res) => { const tenantId = req.query.tenantId; await db.orders.update({ id: req.params.id, tenantId }, req.body); res.json({ ok: true }); });
app.get('/api/orders', async (req, res) => res.json(await db.orders.find({ tenant_id: req.query.tenant_id })));
