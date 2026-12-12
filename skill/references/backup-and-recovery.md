# Backup, recovery and incident response

Security work is pointless if one bad deploy, a deleted Shopify product set, a lost laptop or a leaked key takes the business down for a week. Before a site goes live, write down the answers below (a short `RECOVERY.md` in the project, or a section in its README) and test one restore.

## 1. Know the two numbers

- **How much can you lose?** (recovery point) The newest backup decides it. Nightly backups mean up to a day of orders or edits gone.
- **How long can you be down?** (recovery time) How many minutes from "it's broken" to "it's back".

A small store usually aims for: lose at most a day of catalog edits and zero orders (Shopify keeps orders), back up within an hour.

## 2. What to back up, for each kind of thing we run

| Thing | Where it lives | Backup | Restore |
|---|---|---|---|
| Code | the Mac and GitHub | every change committed and pushed; private repo; the scan warns on unpushed or uncommitted work | clone from GitHub |
| Static site (Cloudflare Pages) | Cloudflare keeps every deployment | nothing extra: each deploy is kept | Pages > Deployments > roll back to the last good one (seconds) |
| Pages Functions secrets / API keys | Cloudflare and the Mac | a password manager entry per key, plus `.env.example` in the repo listing every variable name (never the values) | re-enter from the password manager |
| Databases (D1, Postgres, Supabase) | the provider | automatic daily backups switched on and **one restore tested**; D1 Time Travel covers 30 days | restore to a new database, check it, then switch |
| Uploaded files (R2, S3) | the provider | versioning or a second bucket; lifecycle rule so deleted files linger | copy back from the version or second bucket |
| Shopify store | Shopify | Shopify does **not** undo your own mistakes (a bulk edit, a bad app, a deleted collection). Weekly export of products, customers and pages (Admin > Products > Export, or the Admin API), or a backup app such as Rewind | re-import the CSV or restore from the app |
| Shopify theme | Shopify | duplicate the live theme before every change (keeps the last version one click away); keep theme code in git | publish the duplicate |
| DNS records | the registrar (Shopify / Google Cloud DNS / Cloudflare) | export or screenshot every record after each change; keep in the repo | re-create from the export |
| Email (SPF, DKIM, DMARC) | DNS | part of the DNS export | same |
| The Mac | local disk | Time Machine to the external drive, plus the code on GitHub | restore from Time Machine; code from GitHub |

Rule of thumb: three copies, on two different kinds of storage, one away from the building (GitHub or a cloud backup counts).

## 3. Test the restore

A backup nobody has restored is a hope. Once per quarter, and after any big change: restore one thing (a database to a scratch copy, a Pages rollback on a preview, a Shopify product CSV into a development store) and write the date and how long it took in `RECOVERY.md`.

## 4. When something goes wrong (incident steps)

1. **Stop the bleeding.** Roll back the deploy, take the page offline, pause the app or integration. Don't delete evidence.
2. **Rotate anything that may have leaked.** API keys, tokens, passwords; in that order, the ones that can spend money first (payment, ads, cloud).
3. **Find out what happened.** Audit log, provider logs (Cloudflare, Shopify, GitHub), git history. Write a timeline as you go.
4. **Decide who must be told.** If customers' personal data was exposed, data-breach notice laws may apply (California and most US states require notifying affected people; GDPR has a 72-hour clock for EU customers). Get advice before sending any notice, and have the owner approve every customer message.
5. **Fix the cause, add a check** to this pre-deploy-check so it can't happen again, then write a short note: what happened, impact, fix.

The `engineering:incident-response` skill walks a live incident in more detail.

## What the scan checks automatically

- Code is committed and pushed to a remote (nothing only on this Mac).
- The project lists its environment variables in `.env.example` when the code reads secrets from the environment.
- A database or file store in the code means a WARN to confirm backups and a tested restore.
- `RECOVERY.md` (or a "Recovery" section in the README) exists for anything with a server or stored data.
