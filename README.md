# Pre-Deploy Check

**The gate every site and app I build has to pass before it goes live: security, visitor privacy, accessibility, and enterprise readiness, in one run.**

AI coding agents write code faster than anyone can review it by hand, and most of what goes wrong in AI-built apps is the same short list: a price the browser can change, an admin page anyone can open, a key shipped to the browser, a font request that hands every visitor's IP address to Google. This repo checks for that list and for the deeper problems a security reviewer at a business customer will ask about, and it says **OK TO DEPLOY** or **DO NOT DEPLOY**.

It has two halves. The scripts check what a script can check: files, the live site's headers and DNS, and a running copy of the app. The Claude Code skill in [`skill/`](skill/) walks the review a script can't do, with 40-odd vetted references beside it so the agent reads the right OWASP sheet for the code in front of it instead of guessing.

```
secrets → code checks → visitor privacy → dependencies → tests → code & CI hardening → speed
        → live site hardening → the 12 vibe-coding attacks → accessibility → enterprise readiness → (optional) deep audit
```

## What the script checks on its own

`./pre-deploy-check.sh path/to/project [--url https://the-live-site]`

| Area | Checks |
| --- | --- |
| Secrets | API keys, tokens and private keys in any file (AWS, Anthropic, OpenAI, GitHub, Slack, Google, Shopify, generic); committed `.env` files; secrets anywhere in git history if `gitleaks` is installed |
| Code | Python compiles, JavaScript parses; [Semgrep](https://semgrep.dev) with the OWASP Top 10, security-audit, JavaScript/TypeScript/Python and secrets rule packs (serious findings block); risky calls (`eval`, `innerHTML =`, `shell=True`, `verify=False`); fallback secrets and checks that default to off; security tokens made with `Math.random` |
| Visitor privacy | **Fails** on Google Fonts, Typekit or Font Awesome requests (a German court fined a site over Google Fonts in 2022: LG München, 3 O 17493/20); warns on CDNs, analytics and embeds that see visitor IPs |
| Dependencies & CI | `npm audit` / `pip-audit`, unpinned versions, packages that run install scripts; GitHub Actions not pinned to a commit, `pull_request_target`, untrusted text inside `run:` steps (`zizmor` too, if installed) |
| Tests | Runs the unit, integration and browser tests it finds, and says so when a project has none |
| Speed | Loads the live page five times; fails over the limit (2 s by default) |
| Backup & recovery | Work committed and pushed (nothing only on one laptop); `.env.example` lists the secrets the app needs; a `RECOVERY.md` for anything that stores data |
| Live site (`--url`) | Security headers and CSP strength, cookie flags, http → https, mixed content, publicly downloadable `.git` / `.env` / config / source maps, CORS that lets any site read logged-in responses, `security.txt`, email SPF and DMARC, subdomains pointing at hosting that no longer exists; with `--zap`, an [OWASP ZAP](https://www.zaproxy.org) passive scan |

Shopify stores set most headers themselves, so header gaps there are reported as warnings, not failures.

## Recommended tools (free, open source)

The script runs without them and says SKIP, but install these two to get the full gate:

**[Semgrep](https://semgrep.dev)** reads the code for injection, XSS, unsafe crypto, hard-coded secrets and a few thousand other patterns.
```bash
brew install semgrep          # or: pipx install semgrep
```
The script runs it with `--metrics=off`; the rule packs download from the Semgrep registry, and no code leaves your machine. Serious (ERROR) findings block the deploy.

**[OWASP ZAP](https://www.zaproxy.org)** tests the running site from the outside the way an attacker's tools would.
```bash
brew install --cask zap       # macOS; Linux/Windows installers at zaproxy.org/download
./zap-scan.sh https://your-live-site.example                    # passive: crawls and inspects, sends no attacks; fine on a live site
./zap-scan.sh http://localhost:3000 --active                    # active: real attack payloads; local or staging only
./pre-deploy-check.sh path/to/project --url https://your-site.example --zap
```
`zap-scan.sh` uses ZAP's Automation Framework (no Docker), writes an HTML and a JSON report, fails on any High finding, and refuses an active scan of anything that isn't localhost or a `.test` host unless you set `ZAP_ALLOW_ACTIVE=<host>` for a staging site you own. Only scan sites you own or have written permission to test. If ZAP isn't in `/Applications`, point `ZAP_HOME` at its `Contents/Java` folder.

Optional extras the script picks up when installed: [gitleaks](https://github.com/gitleaks/gitleaks) (secrets anywhere in git history) and [zizmor](https://github.com/zizmorcore/zizmor) (GitHub Actions security).

## Enterprise readiness

Security review at a business customer kills deals over three things that are very hard to add later: role-based access control finer than admin/user, audit logs nobody can edit, and customer data kept apart by the database rather than by app code that might forget a filter.

- `enterprise-scan.sh <project>` reads the code for data-changing routes with no permission check, roles or tenant ids taken from the request, a missing or editable audit log, and no row-level security.
- `enterprise-tests.mjs <matrix.json>` proves it on a running local or staging copy: every route as every role, every route with another customer's ids, privilege fields in requests ignored, audit entries written and impossible to delete. It refuses to run against production domains.

`tests/enterprise/` holds a deliberately insecure sample app and a correct one. The tests catch 14 holes in the first and pass the second clean.

## What the skill adds

[`skill/SKILL.md`](skill/SKILL.md) runs the script, then works through:

- **The 12 attacks on vibe-coded apps**: typing `/admin`, changing the id in the URL, an API key in the browser, editing the price, ordering -1 items, faking a payment, redeeming a coupon 100 times, making yourself admin at sign-up, guessing the login code, prompt-injecting the AI, a script in your username, and uploading something that isn't a photo.
- **Accessibility (ADA)**: WCAG 2.2 AA with axe-core at desktop, tablet and phone size, reflow at 320 px, text spacing, a full keyboard walk, and a screen-reader pass that saves a transcript of what a blind visitor hears. The scanner lives in my private anti-lawsuit toolkit; the skill says how to run it. It also checks a site's accessibility statement against the W3C guide, the ABA's Title III overview and ada.gov, with a legal checklist of claims to avoid ([`skill/references/accessibility-statement.md`](skill/references/accessibility-statement.md)). There's no stock template on purpose: each statement has to say what's true for that business.
- **A reading table**: which bundled reference to open for the code at hand (logins, webhooks, Cloudflare Workers, multi-tenant data, AI agents and MCP, GitHub Actions, npm, redirects and caching, DNS), plus OWASP ASVS 5.0 for grading against an enterprise questionnaire.
- **Vetting third-party skills** before installing them, with Sentry's skill scanner and a hidden-character check.
- **Backup and recovery**: what to back up for each kind of service (code, Pages, databases, uploads, Shopify, DNS, secrets), testing a restore, and the first steps when something goes wrong.
- **A deep audit** with Cloudflare's `security-audit` skill, last and only on request, since it runs several agents for 20 minutes or more.

## Bundled references

In [`skill/references/`](skill/references/), copied unchanged with their licenses (list in [`SOURCES.md`](skill/references/SOURCES.md)):
34 OWASP cheat sheets, OWASP ASVS 5.0, Sentry's security-review, GitHub Actions review and skill scanner, Trail of Bits' insecure-defaults notes, can-i-take-over-xyz, Cloudflare's Workers best practices, and three smaller Claude skills (paranoid, vibe-security, owasp-security). The attack text inside some of them is there as examples of what to detect.

## Running it

```bash
./pre-deploy-check.sh path/to/project --url https://my-site.example --report report.md
./enterprise-scan.sh path/to/project
./zap-scan.sh https://my-site.example
node enterprise-tests.mjs path/to/security-matrix.json
bash tests/selftest.sh          # proves the gate blocks a broken project and passes a clean one
```

Exit code `0` means nothing failed, so it can run on every push ([`ci/pre-deploy-check.yml`](ci/pre-deploy-check.yml)). Nothing here installs anything, signs in anywhere, or sends code off the machine; the live checks only read public pages and DNS, and the ZAP passive scan only loads pages.

## Example

```
FAIL  secrets          1 possible secret(s): app.py:2:API_KEY = "sk-ant-api03-...";
FAIL  font-privacy     1 font request(s) to Google/Adobe/Font Awesome leak visitor IPs; self-host the font files
WARN  email-dmarc      DMARC is p=none (monitor only); move to quarantine or reject once reports look clean
FAIL  security-headers missing: HSTS Content-Security-Policy frame-ancestors/X-Frame-Options(clickjacking)
PASS  exposed-files    no .git, .env, config or source-map files exposed
------------------------------------------------------------
DO NOT DEPLOY: fix every FAIL first
```

## Limits

Static checks find signs, not proof; a PASS from `enterprise-scan.sh` means the pieces exist, and `enterprise-tests.mjs` is what shows they work. Automated accessibility checks catch roughly half of real barriers, so the skill ends with a manual VoiceOver and zoom pass. This is a gate for small teams shipping fast, not a replacement for a penetration test before handling large amounts of money or health data.

Designed by [Mark Elwood](https://markelwo159-byte.github.io/ai-portfolio/) and built through Claude Code.
