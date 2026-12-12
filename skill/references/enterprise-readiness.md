# Enterprise readiness: the three things security review checks first

Source: Mark's notes from Steve (12/12/2026). Use before pitching any product to a business customer (the casting portal for casting houses, any SaaS, any AI tool that stores customer data).

> These aren't features you can "prompt in" after the fact. Security reviewers will flag them immediately, and retrofitting them usually means a full rebuild. If they're missing, you'll lose the deal in security review even if the demo works perfectly.

So they are designed in from the first real version (not the demo), and checked at every deploy after that.

## 1. Role-based access control (RBAC), granular

Not just "admin" and "user". The customer's security team must be able to decide who can do what.

Check:
- Permissions are named actions (`orders.read`, `orders.update_stage`, `prices.edit`, `users.invite`), and roles are bundles of them. Customers can make their own roles or at least pick from enough (owner, manager, bench staff, viewer, billing).
- Every API route and server action checks the permission on the **server**, from the signed-in session. Hiding a button is not access control.
- Least privilege by default: a new user gets the smallest role; only owners can grant roles; nobody can raise their own role (ties to the "admin at signup" attack).
- Role changes take effect immediately (no stale tokens that keep old rights for hours).
- Tests: for every route, a user without the permission gets 403. Keep a permissions table (route × role) in the repo and test against it.
- Nice to have that enterprise asks for next: SSO (SAML/OIDC) and SCIM so their IT adds and removes users.

## 2. Immutable audit logs, SOC 2 grade

A separate, tamper-proof record of who did what. Not the app's debug log, and not a table the app can update.

Check:
- Every security-relevant event is logged: sign-in (success and failure), role/permission change, data export, record create/update/delete, price or setting change, API key create/revoke, admin impersonation.
- Each entry: who (user id, role, tenant), what (action, record id, before/after for changes), when (UTC), where (IP, user agent), result.
- Append-only: written to a separate store the app cannot edit or delete (write-only credentials; object storage with object lock / WORM, or a log service with retention lock). Optional hash chain (each entry includes the hash of the one before) so gaps or edits show.
- Admins of the product can read logs, never edit or delete them. Customers can view and export their own tenant's logs.
- Retention set and written down (often 1 year online, longer archived). Clock synced.
- No secrets or full card/ID numbers in logs (personal data rules still apply).
- Maps to SOC 2 CC6/CC7 (logical access, monitoring). Reviewers ask to see a sample export.

## 3. Tenant-level data isolation, in the infrastructure

Each customer's data separated by the architecture, not only by a `WHERE tenant_id = ?` the app might forget.

Check:
- The tenant comes from the signed-in session, never from the URL, body or a header the browser sets.
- Enforced below the app: Postgres row-level security keyed on the session's tenant, or a schema or database per tenant. A query that forgets the filter returns nothing, not someone else's rows.
- Files: per-tenant storage prefix or bucket, signed URLs scoped to the tenant, no guessable paths.
- Caches, search indexes, queues and background jobs carry the tenant and are keyed by it.
- AI features: prompts, embeddings, vector stores and fine-tunes never mix tenants; retrieval is filtered by tenant at the store level; the model can't be talked into reading another tenant's data (ties to the prompt-injection attack).
- Per-tenant encryption keys where customers ask for it; backups and deletion work per tenant (a customer can leave and take or erase their data).
- Tests: create tenant A and B; as A, try every route with B's ids (the "change the ID in the URL" attack). All must fail.

## What to report

For each of the three: PASS / PARTIAL / MISSING, with where it's enforced (file:line or service). A demo or static prototype (like the casting portal today, which keeps data in the browser) is "MISSING by design": say so, and list what the real version must have before a security review, so it's built in from day one.
