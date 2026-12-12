---
name: pre-deploy-check
description: Mark's one all-inclusive website security and test check, run on finished code before it goes live. Covers the automated scan (secrets, risky code, visitor privacy such as Google Fonts IP leaks, dependencies, tests, speed), the 12 common attacks on vibe-coded apps, ADA, enterprise readiness (RBAC, immutable audit logs, tenant isolation), live hardening (headers, cookies, exposed files, CORS, email SPF/DMARC, subdomain takeover), CI/supply chain, OWASP cheat sheets and ASVS 5.0, and an optional deep Cloudflare security-audit. Use when the user says a project, feature or script is done, asks to "pre-deploy check", "enterprise ready", "security review", "ship-check", "security scan", "run security checks", "check before deploy", or wants a security and robustness review of finished code.
---

# Pre-deploy security & test check

A finished change is not done until it passes this check. The order matters: security scan, code checks, visitor privacy, dependencies, unit and integration tests, end-to-end tests, speed test, the 12-attack pass, then (only with Mark's OK) the deep audit, then deploy.

Mark's rule (12/12): this is the ONE security check for every site. New security lessons and new security skills Mark finds go into this file or `references/`, not a separate skill. Run the full check once, when the work is finished, not after every small change (the deep audit costs a lot of tokens).

## 1. Run the automated check

```bash
~/Documents/pre-deploy-check/pre-deploy-check.sh <project-dir> --report <project-dir>/pre-deploy-check-report.md
# add --url https://... for anything with a live page or endpoint (performance check, 2s default limit)
```

Any FAIL blocks the deploy. Fix it, then run the check again. WARN items need a decision you state out loud: fix it, or explain why it is acceptable.

## 2. Claude review protocol (read the code, not just the tests)

Go through every changed file and check each item. Report findings with file and line.

**Security**
- No secrets in code, logs or committed files. Keys come from environment variables or a secrets file that is git-ignored.
- Every outside input is validated: form fields, query strings, uploaded files, webhook bodies, CSV/Excel/PDF rows, LLM output.
- No string-built SQL or shell commands. Use parameters and argument lists.
- Auth and permission checks on every route or action that changes data. Nothing trusts a client-side check alone.
- Rendered user or model content is escaped (no raw innerHTML with outside data).
- Third-party calls use HTTPS with certificate checks on, timeouts, and the least-privilege token.
- Personal data (customer names, emails, addresses, payment info) never lands in logs, URLs or analytics.

**Visitor privacy (legal, not just good manners)**
- A visitor's IP address is personal data under GDPR. Any request the browser makes to another company's server (Google Fonts, font CDNs, script CDNs, analytics, map or video embeds, avatars, outside APIs called from the page) gives that company the visitor's IP. A German court fined a site for Google Fonts doing this (LG München, 3 O 17493/20, Jan 2022).
- Fonts: always self-host the woff2 files with the site (licence file beside them). Never `fonts.googleapis.com` / `fonts.gstatic.com`, Typekit or Font Awesome kits. The scan FAILs on these.
- Scripts and styles: bundle or self-host instead of CDNs. Analytics, pixels and embeds load only after the visitor agrees (and the consent banner defaults to "no").
- Outside APIs the page calls directly (prices, weather, maps): route them through the site's own server or a Cloudflare Worker/Pages Function, so the visitor talks only to our domain.

**The 12 attacks on vibe-coded apps (try each one; on local or a test copy only, never someone else's site)**
1. **Type /admin**: every admin page and API checks the signed-in user's role on the server. Hidden links are not protection.
2. **Change the ID in the URL** (`/account?id=1043` → 1044): every record lookup checks it belongs to the signed-in user (no IDOR).
3. **API key in the browser**: open DevTools → Sources/Network; no secret key, service key or private token in client code. Only publishable keys.
4. **Edit the price**: the server recalculates every price and total from its own data; never trusts a price, total or discount sent by the browser.
5. **Order -1 items**: quantities, amounts and sizes are checked on the server: whole numbers, at least 1, sane maximum. Same for 0, 1.5, 999999.
6. **Fake a payment**: an order is marked paid only from a verified payment-provider webhook (signature checked), never from a "success" redirect or a browser call.
7. **Redeem it 100 times**: coupons, credits, gift cards and sign-up bonuses are one-time on the server, safe against 100 requests at once (database constraint or lock, idempotency key).
8. **Admin at signup**: sign-up and profile updates ignore role, isAdmin, credit, plan or price fields sent by the browser (no mass assignment).
9. **Guess the login code**: login, one-time codes and password reset have rate limits and lockouts; codes expire fast and are long enough.
10. **Prompt-inject your AI**: model output is treated as untrusted; the model cannot reach secrets, other users' data or actions the user couldn't do; system instructions aren't the only guard.
11. **Script in your username**: every user-typed value shown on a page is escaped (try `<img src=x onerror=alert(1)>` as a name); no raw innerHTML with outside data.
12. **Upload a non-photo**: uploads are checked by content, not file name; size-capped; stored off the main domain or served with safe headers; never run or rendered as HTML/SVG.

**Reference guides bundled with this check** (third-party, MIT, copied unchanged 12/12; read the part that fits the code):
- `references/paranoid/` (kulchankas/paranoid): the live attack pass. `commands/hack-me.md` is the procedure: attack the app on localhost or a test copy Mark names, say the scope back and wait for his go, harmless proofs only, fix, then re-run the same attack. `skills/paranoid/GUIDE.md` + `references/vibe-top-10.md` + `checklists/pre-commit.md` for the code review side.
- `references/vibe-security/` (raroque/vibe-security-skill): Supabase/Firebase rules, payments and webhooks, rate limits, secrets, AI integration, mobile. Start at `GUIDE.md`.
- `references/owasp-security/` (agamm/claude-code-owasp): full OWASP Top 10 + LLM Top 10 review checklist (`reference/review-checklist.md`) and per-language notes.
- None of these cover items 5 (negative/odd quantities) and 6 (faked success page) well: always test those two by hand.

A static site with no server still gets this pass: mark each item "not applicable (no server)" or check it, and list which ones a real backend will need before going live.

**Robustness**
- Every network call has a timeout, a retry with backoff where it is safe, and a clear failure path.
- Jobs that run on a schedule are idempotent: running twice does not double-charge, double-post or double-write.
- State survives a restart: a crash mid-run resumes or rolls back cleanly.
- Errors are logged with enough context to trace them, and alert someone when they matter.
- Bulk changes have guard rails: a cap on how much can change in one run, and a dry-run mode.
- Money, prices and quantities use exact math (integers or decimals, not floats) and are range-checked.
- A watcher exists for anything that runs unattended: is it alive, is its data fresh, are its results sane.

**Tests (the pipeline)**
- Unit: every piece has tests for normal input, edge cases and bad input.
- Integration: the pieces work together against realistic data.
- End-to-end: an agent clicks every real user path (sign in, add to cart, pay, submit) in a real browser.
- Performance: the main page or job finishes inside its budget. Five seconds at checkout is a failure.

## 2b. Accessibility (ADA): every website, every time

Run the anti-lawsuit ADA scan on any site with a page people use (store, portfolio, portal, demo). Make a profile with the site's URL and its main pages (copy `~/Documents/anti-lawsuit-storefront/profiles/example.json`), then:

```bash
python3 ~/Documents/anti-lawsuit-storefront/audit/a11y_scan.py <profile.json>          # full: desktop, tablet, phone
python3 ~/Documents/anti-lawsuit-storefront/audit/a11y_scan.py <profile.json> --quick  # while building
```
WCAG 2.2 AA via axe-core, reflow, text spacing, full keyboard walk, pop-ups, blind users (spoken names, landmarks, a saved transcript of what a screen reader says) and read aloud (language, sale prices, reading order). Every FAIL blocks the deploy. Read one screen-reader transcript out loud before saying a site is done. Read-only: it never orders or submits.

Every site with customers needs an accessibility statement in the footer: check it with `references/accessibility-statement.md` (fetch the cited W3C, ABA and ada.gov sources, compare, run the legal check: no "fully compliant" claim, a real phone/email, honest limits). No stock template: the statement is written from what's true for that business, and the owner confirms every promise before publishing.

## 2c. Enterprise readiness: before pitching to any business customer

Security review kills deals over three things that can't be added later: **granular role-based access control**, **immutable SOC 2 grade audit logs**, and **tenant data isolation in the infrastructure** (not just app logic). Read `references/enterprise-readiness.md`, then run both tools and grade each one PASS / PARTIAL / MISSING with where it's enforced:

```bash
~/Documents/pre-deploy-check/enterprise-scan.sh <project-dir>        # reads the code: unprotected write routes, role/tenant taken from the request, no audit log, audit rows that can be changed, no row-level security
node ~/Documents/pre-deploy-check/enterprise-tests.mjs <matrix.json>  # proves it on a RUNNING local/staging copy: every route x every role, other tenant's ids, privilege fields ignored, audit entries written and undeletable
```
The matrix file lives in the app's repo (template at the top of enterprise-tests.mjs; worked example in `tests/enterprise/matrix.json`). The test tool refuses production domains. For a demo or prototype, list what the real version must have so it's built in from day one (the casting portal is one: its real version serves many casting houses).

## 2d. Deeper references: read the one that fits what the code does

All vetted 12/12 and listed with licenses in `references/SOURCES.md`. Read only the part you need.

| The code has... | Read |
|---|---|
| Logins, sessions, cookies, MFA, password reset | `owasp-cheatsheets/Session_Management…`, `Multifactor_Authentication…`, `Credential_Stuffing_Prevention…`, `Cookie_Theft_Mitigation…` |
| Pages / headers / CSP / framing | `owasp-cheatsheets/HTTP_Headers…`, `Content_Security_Policy…`, `Clickjacking_Defense…` |
| Cloudflare Pages Functions or Workers | `cloudflare-workers-best-practices/` (timing-safe compares, crypto.randomUUID, secrets), `owasp-cheatsheets/Serverless_FaaS_Security…` |
| Webhooks or payments (Shopify, Stripe) | `owasp-cheatsheets/Webhook_Security…` (HMAC + replay), `Third_Party_Payment_Gateway_Integration…` |
| Many customers in one app | `enterprise-readiness.md`, `owasp-cheatsheets/Multi_Tenant_Security…` |
| AI features, agents, MCP, RAG | `owasp-cheatsheets/AI_Agent_Security…`, `MCP_Security…`, `RAG_Security…`, `Secure_Coding_with_AI…` |
| GitHub Actions / CI | `sentry-gha-security-review/GUIDE.md`, `owasp-cheatsheets/GitHub_Actions_Security…` |
| npm packages, supply chain | `owasp-cheatsheets/NPM_Security…`, `Software_Supply_Chain_Security…`, `Dependency_Graph_SBOM…`, `Third_Party_Javascript_Management…` |
| Fallback values, feature flags, "if missing then allow" | `trailofbits-insecure-defaults/` (fail-open defaults) |
| Fetching URLs the user gives, redirects, caching, CORS, WebSockets, prototype pollution | `owasp-cheatsheets/Server_Side_Request_Forgery…`, `Unvalidated_Redirects…`, `Web_Cache_Security…`, `CORS_Security…`, `WebSocket_Security…`, `Prototype_Pollution_Prevention…`, `DOM_Clobbering_Prevention…`; broad pass: `sentry-security-review/GUIDE.md` |
| Domains and DNS | `subdomain-takeover/can-i-take-over-xyz.md` (own domains only) |
| Bots, coupon or sign-up abuse | `owasp-cheatsheets/Bot_Management_and_Anti-Automation…` |
| Enterprise security questionnaire | `asvs5/` (OWASP ASVS 5.0: grade L1 for any site, L2 for anything with customer accounts or money, L3 for high-value targets; the CSV lists every requirement) |

**Vetting a third-party skill before installing it** (Mark's vet rule): `python3 -I ~/.claude/skills/pre-deploy-check/references/sentry-skill-scanner/scripts/scan_skill.py <skill-dir>` plus the hidden-Unicode check, then read it.

**What the scan script now also checks automatically** (step 1): GitHub Actions pinning and injection, packages with install scripts, fail-open defaults, Math.random tokens, secrets in git history (if gitleaks is installed), Pages `_headers`; and with `--url`: security headers, CSP strength, cookie flags, http→https, mixed content, exposed .git/.env/config/source maps, CORS, security.txt, email SPF/DMARC, and dangling subdomains. Shopify sites: header gaps are WARN (Shopify controls them).

## 2e. Outside-in scan (OWASP ZAP) and backup/recovery

- **ZAP** (installed on Mark's external drive; `brew install --cask zap` elsewhere): `~/Documents/pre-deploy-check/zap-scan.sh <url>` is a passive scan (crawls and inspects, no attacks) that is fine on a live site; add `--active` only for a local or staging copy (the script refuses other hosts). Or pass `--zap` to the main scan. High findings block.
- **Semgrep** (`brew install semgrep`) runs inside the main scan automatically (OWASP Top 10, security-audit, JS/TS/Python, secrets packs, `--metrics=off`). ERROR findings block.
- **Backup and recovery**: read `references/backup-and-recovery.md`. The scan warns on unpushed or uncommitted work, missing `.env.example`, and a data-storing project with no `RECOVERY.md`. Before a site with stored data goes live, write the recovery plan and test one restore.

## 3. Deep audit (Cloudflare security-audit skill): last, and only with Mark's OK

The `security-audit` skill (Cloudflare, MIT; installed at `~/.claude/skills/security-audit`, source clone at `~/src/security-audit-skill`) does a full multi-agent audit. It costs real tokens and time, so:
- Run it once, when everything is finished, never mid-build.
- First run `node ~/.claude/skills/security-audit/advise.cjs --repo <project-dir>` (reads only, runs nothing) and show Mark the agent count and time. Start agents only after he says go.
- Default: effort medium, one run, no dependency advisory lookups unless Mark agrees (they send package names out).
- Its findings go into the report below, each confirmed before fixing.
- Update it first: `cd ~/src/security-audit-skill && git pull && rm -rf ~/.claude/skills/security-audit && cp -rL skills/security-audit ~/.claude/skills/security-audit`. Read the diff of what changed before copying (vet rule).

## 4. Report

Give a short verdict first: DEPLOY or DO NOT DEPLOY. Then the FAIL and WARN items with file:line and the fix, the 12-attack table (pass / fixed / not applicable / needs a backend), and the deep-audit findings if it ran. Save the report next to the project.
