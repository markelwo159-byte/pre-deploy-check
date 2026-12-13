#!/usr/bin/env bash
# pre-deploy-check: the security, privacy, accessibility and enterprise-readiness gate run on finished code before it goes live.
# Pipeline: secrets -> static -> visitor privacy -> dependencies -> tests -> code/CI hardening -> speed -> live hardening (headers, cookies, exposed files, CORS, email SPF/DMARC, subdomain takeover) -> deploy.
#
# Usage:
#   ./pre-deploy-check.sh <project-dir> [--url https://site.example] [--perf-max 2.0] [--report report.md]
#
# Exit code: 0 when nothing FAILED (WARN and SKIP are allowed), 1 otherwise.

set -u

PROJECT=""
URL=""
PERF_MAX="2.0"
REPORT=""
ZAP=0

while [ $# -gt 0 ]; do
  case "$1" in
    --url) URL="${2:-}"; shift 2 ;;
    --perf-max) PERF_MAX="${2:-2.0}"; shift 2 ;;
    --report) REPORT="${2:-}"; shift 2 ;;
    --zap) ZAP=1; shift ;;
    -h|--help) sed -n '2,8p' "$0"; exit 0 ;;
    *) PROJECT="$1"; shift ;;
  esac
done

if [ -z "$PROJECT" ] || [ ! -d "$PROJECT" ]; then
  echo "usage: $0 <project-dir> [--url URL] [--zap] [--perf-max SECONDS] [--report FILE]" >&2
  exit 2
fi
PROJECT="$(cd "$PROJECT" && pwd)"

RESULTS=()      # "STATUS|stage|detail"
FAILED=0

record() {      # record STATUS stage detail
  RESULTS+=("$1|$2|$3")
  [ "$1" = "FAIL" ] && FAILED=1
  printf '%-5s %-14s %s\n' "$1" "$2" "$3"
}

have() { command -v "$1" >/dev/null 2>&1; }

# Files to scan: tracked files if this is a git repo, otherwise everything outside vendor/build folders.
list_files() {
  if git -C "$PROJECT" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    git -C "$PROJECT" ls-files -co --exclude-standard | sed "s|^|$PROJECT/|"
  else
    find "$PROJECT" -type f \
      -not -path '*/node_modules/*' -not -path '*/.git/*' -not -path '*/.venv/*' \
      -not -path '*/venv/*' -not -path '*/__pycache__/*' -not -path '*/dist/*' -not -path '*/build/*'
  fi
}

FILES="$(list_files)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
printf '%s\n' "$FILES" | while IFS= read -r f; do
  [ -f "$f" ] || continue
  # skip binaries and big files
  case "$f" in *.png|*.jpg|*.jpeg|*.gif|*.webp|*.ico|*.pdf|*.zip|*.gz|*.mp4|*.mov|*.glb|*.wasm|*.woff|*.woff2|*.ttf|*.db|*.sqlite) continue ;; esac
  sz=$(wc -c < "$f" 2>/dev/null || echo 0)
  [ "$sz" -gt 2000000 ] && continue
  printf '%s\n' "$f"
done > "$TMP/text_files"

echo "pre-deploy check: $PROJECT"
echo "------------------------------------------------------------"

# 1. Secrets ---------------------------------------------------------------
SECRET_RE='(AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----|sk-ant-[A-Za-z0-9_-]{20,}|sk-(proj-)?[A-Za-z0-9]{32,}|gh[pousr]_[A-Za-z0-9]{36,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35}|shpat_[a-f0-9]{32}|[sr]k_live_[A-Za-z0-9]{20,}|SK[0-9a-f]{32}|(api[_-]?key|secret|token|password)[[:space:]]*[:=][[:space:]]*["'"'"'][A-Za-z0-9/+_=-]{16,}["'"'"'])'
if [ -s "$TMP/text_files" ]; then
  tr '\n' '\0' < "$TMP/text_files" | xargs -0 grep -EnI "$SECRET_RE" 2>/dev/null \
    | grep -viE 'example|placeholder|your[_-]?key|xxxx|<redacted>|pre-deploy-check\.sh' > "$TMP/secrets" || true
fi
if [ -s "$TMP/secrets" ]; then
  record FAIL secrets "$(wc -l < "$TMP/secrets" | tr -d ' ') possible secret(s): $(head -3 "$TMP/secrets" | sed "s|$PROJECT/||" | cut -c1-100 | tr '\n' ';')"
else
  record PASS secrets "no keys, tokens or private keys found in $(wc -l < "$TMP/text_files" | tr -d ' ') files"
fi

# 1b. Built output: the files visitors' browsers download. The scan above skips dist/build, and a key
# baked into the bundle (VITE_*, NEXT_PUBLIC_*, REACT_APP_*) is public to anyone. (Reddit case 12/2026:
# OpenAI/Stripe keys in the bundle, bots hit /.env 212 times in 2 weeks.) Build first so this is current.
BUILT=""
for d in dist build out public assets .next/static .output/public _site; do [ -d "$PROJECT/$d" ] && BUILT="$BUILT $PROJECT/$d"; done
if [ -n "$BUILT" ]; then
  # shellcheck disable=SC2086
  grep -rEnoI "$SECRET_RE" $BUILT 2>/dev/null | grep -viE 'example|placeholder|your[_-]?key|xxxx' > "$TMP/built_secrets" || true
  grep -rEloI '(VITE|NEXT_PUBLIC|REACT_APP|PUBLIC)_[A-Z0-9_]*(SECRET|PRIVATE|PASSWORD|TOKEN|SK|OPENAI|STRIPE_SECRET|SERVICE_ROLE)' "$PROJECT" --include='*.js' --include='*.ts' --include='*.jsx' --include='*.tsx' --include='*.mjs' --include='.env*' 2>/dev/null | grep -v node_modules > "$TMP/public_env" || true
  if [ -s "$TMP/built_secrets" ]; then
    record FAIL built-secrets "key(s) inside the files browsers download: $(head -3 "$TMP/built_secrets" | sed "s|$PROJECT/||" | cut -c1-90 | tr '\n' ';') - rotate the key, move the call to a server function"
  elif [ -s "$TMP/public_env" ]; then
    record FAIL built-secrets "a secret is named as a public build variable (VITE_/NEXT_PUBLIC_/REACT_APP_) in: $(head -3 "$TMP/public_env" | sed "s|$PROJECT/||" | tr '\n' ' ') - those get baked into the page"
  else
    record PASS built-secrets "no keys in built output ($(echo $BUILT | sed "s|$PROJECT/||g"))"
  fi
fi

# 1c. Paid API keys need a hard spending cap at the provider (a leaked key with no cap = an open bill).
# This can't be read from code, so it is a reminder to confirm in each provider's dashboard.
PAID=""
grep -rqiE 'openai|OPENAI_API_KEY' "$PROJECT" --include='*.js' --include='*.ts' --include='*.py' --include='*.mjs' --exclude-dir=node_modules 2>/dev/null && PAID="$PAID OpenAI"
grep -rqiE 'anthropic|ANTHROPIC_API_KEY' "$PROJECT" --include='*.js' --include='*.ts' --include='*.py' --include='*.mjs' --exclude-dir=node_modules 2>/dev/null && PAID="$PAID Anthropic"
grep -rqiE 'stripe' "$PROJECT" --include='*.js' --include='*.ts' --include='*.py' --include='*.mjs' --exclude-dir=node_modules 2>/dev/null && PAID="$PAID Stripe"
grep -rqiE 'twilio' "$PROJECT" --include='*.js' --include='*.ts' --include='*.py' --include='*.mjs' --exclude-dir=node_modules 2>/dev/null && PAID="$PAID Twilio"
grep -rqiE 'generativelanguage|GEMINI_API_KEY|replicate|elevenlabs' "$PROJECT" --include='*.js' --include='*.ts' --include='*.py' --include='*.mjs' --exclude-dir=node_modules 2>/dev/null && PAID="$PAID Gemini/Replicate/ElevenLabs"
[ -n "$PAID" ] && record WARN spend-caps "uses paid APIs:$PAID - confirm each key has a hard spending cap or usage alert at the provider (OpenAI/Anthropic: monthly limit; Twilio: usage trigger; Stripe: restricted key), and that keys live only server-side"

ENV_TRACKED=""
if git -C "$PROJECT" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  ENV_TRACKED="$(git -C "$PROJECT" ls-files | grep -E '(^|/)\.env(\..*)?$' | grep -vE '\.example$|\.sample$' || true)"
fi
if [ -n "$ENV_TRACKED" ]; then
  record FAIL env-files ".env file committed to git: $(echo "$ENV_TRACKED" | tr '\n' ' ')"
else
  record PASS env-files "no .env files tracked by git"
fi

# 2. Static checks ----------------------------------------------------------
PY_FILES="$(grep -E '\.py$' "$TMP/text_files" || true)"
if [ -n "$PY_FILES" ] && have python3; then
  bad=0
  while IFS= read -r f; do
    python3 -m py_compile "$f" 2>>"$TMP/pyerr" || bad=$((bad+1))
  done <<< "$PY_FILES"
  if [ "$bad" -gt 0 ]; then record FAIL python-syntax "$bad file(s) fail to compile: $(head -2 "$TMP/pyerr" | tr '\n' ' ' | cut -c1-160)"
  else record PASS python-syntax "$(echo "$PY_FILES" | wc -l | tr -d ' ') Python files compile"; fi
else
  record SKIP python-syntax "no Python files"
fi

JS_FILES="$(grep -E '\.(js|cjs)$' "$TMP/text_files" | grep -v '\.min\.js$' || true)"
if [ -n "$JS_FILES" ] && have node; then
  bad=0
  while IFS= read -r f; do
    node --check "$f" 2>>"$TMP/jserr" || bad=$((bad+1))
  done <<< "$JS_FILES"
  if [ "$bad" -gt 0 ]; then record FAIL js-syntax "$bad file(s) fail to parse: $(head -2 "$TMP/jserr" | tr '\n' ' ' | cut -c1-160)"
  else record PASS js-syntax "$(echo "$JS_FILES" | wc -l | tr -d ' ') JavaScript files parse"; fi
else
  record SKIP js-syntax "no JavaScript files (or node not installed)"
fi

RISKY_RE='(eval\(|new Function\(|innerHTML[[:space:]]*=|subprocess\.[a-z_]+\([^)]*shell[[:space:]]*=[[:space:]]*True|os\.system\(|pickle\.loads?\(|yaml\.load\([^)]*\)$|verify[[:space:]]*=[[:space:]]*False)'
if [ -s "$TMP/text_files" ]; then
  grep -E '\.(py|js|ts|jsx|tsx|mjs|cjs)$' "$TMP/text_files" | tr '\n' '\0' \
    | xargs -0 grep -EnI "$RISKY_RE" 2>/dev/null > "$TMP/risky" || true
fi
if [ -s "$TMP/risky" ]; then
  record WARN risky-code "$(wc -l < "$TMP/risky" | tr -d ' ') risky pattern(s) to review (eval, innerHTML, shell=True, verify=False...): $(head -2 "$TMP/risky" | sed "s|$PROJECT/||" | cut -c1-100 | tr '\n' ';')"
else
  record PASS risky-code "no eval/innerHTML/shell=True/verify=False patterns"
fi

# 2a. Semgrep code rules (OWASP Top 10, security audit, JavaScript, secrets). Rules download from the Semgrep
# registry; --metrics=off means nothing about the code is sent. ERROR findings block the deploy.
if have semgrep; then
  ( cd "$PROJECT" && semgrep scan --metrics=off --quiet --json --timeout 60 \
      --config p/owasp-top-ten --config p/security-audit --config p/javascript --config p/typescript --config p/python --config p/secrets \
      --exclude vendor --exclude node_modules --exclude dist --exclude build --exclude tests --exclude test --exclude '*.min.js' --exclude '*.md' --exclude references . ) > "$TMP/semgrep.json" 2>"$TMP/semgrep.err"
  if [ -s "$TMP/semgrep.json" ] && have python3; then
    python3 -I -c '
import json,sys
d=json.load(open(sys.argv[1])); r=d.get("results",[])
err=[x for x in r if x["extra"].get("severity")=="ERROR"]; warn=[x for x in r if x["extra"].get("severity")!="ERROR"]
f=lambda l:"; ".join(sorted({x["path"]+":"+str(x["start"]["line"])+" "+x["check_id"].split(".")[-1] for x in l})[:3])
print(len(err), len(warn), len(d.get("paths",{}).get("scanned",[])), f(err), f(warn), sep="|")' "$TMP/semgrep.json" > "$TMP/sg" 2>/dev/null
    IFS='|' read -r sg_e sg_w sg_n sg_ed sg_wd < "$TMP/sg"
    if [ "${sg_e:-0}" -gt 0 ]; then record FAIL semgrep "$sg_e serious finding(s): $sg_ed"; fi
    if [ "${sg_w:-0}" -gt 0 ]; then record WARN semgrep "$sg_w finding(s) to review: $sg_wd"; fi
    [ "${sg_e:-0}" = 0 ] && [ "${sg_w:-0}" = 0 ] && record PASS semgrep "no findings in ${sg_n:-0} files (OWASP Top 10, security audit, JS/TS/Python, secrets rules)"
  else
    record SKIP semgrep "semgrep could not run (offline? rules download from semgrep.dev): $(tail -1 "$TMP/semgrep.err" | cut -c1-80)"
  fi
else
  record SKIP semgrep "semgrep not installed (brew install semgrep)"
fi

# 2b. Visitor privacy -----------------------------------------------------------
# Loading fonts, scripts or embeds from another company's server hands every visitor's IP address to that company.
# A German court (LG Muenchen, 3 O 17493/20, Jan 2022) fined a site for Google Fonts doing exactly this. Self-host instead.
FONT_HOSTS_RE='fonts\.googleapis\.com|fonts\.gstatic\.com|use\.typekit\.net|p\.typekit\.net|kit\.fontawesome\.com|use\.fontawesome\.com'
THIRD_PARTY_RE='cdn\.jsdelivr\.net|unpkg\.com|cdnjs\.cloudflare\.com|ajax\.googleapis\.com|cdn\.tailwindcss\.com|code\.jquery\.com|bootstrapcdn\.com|fonts\.bunny\.net|google-analytics\.com|googletagmanager\.com|connect\.facebook\.net|maps\.googleapis\.com|youtube\.com/embed|player\.vimeo\.com|gravatar\.com|recaptcha'
if [ -s "$TMP/text_files" ]; then
  grep -E '\.(html?|css|scss|js|mjs|cjs|jsx|ts|tsx|vue|svelte|astro|php|liquid)$' "$TMP/text_files" \
    | grep -vE '/(tests?|__tests__|spec|node_modules|vendor)/|\.(test|spec)\.' > "$TMP/web_files" || true
  if [ -s "$TMP/web_files" ]; then
    tr '\n' '\0' < "$TMP/web_files" | xargs -0 grep -HEnoI "$FONT_HOSTS_RE" 2>/dev/null > "$TMP/fonthosts" || true
    tr '\n' '\0' < "$TMP/web_files" | xargs -0 grep -HEnoI "$THIRD_PARTY_RE" 2>/dev/null > "$TMP/thirdparty" || true
  fi
fi
if [ -s "$TMP/fonthosts" ]; then
  record FAIL font-privacy "$(wc -l < "$TMP/fonthosts" | tr -d ' ') font request(s) to Google/Adobe/Font Awesome leak visitor IPs; self-host the font files: $(head -3 "$TMP/fonthosts" | sed "s|$PROJECT/||" | tr '\n' ';')"
else
  record PASS font-privacy "no hosted-font requests (Google Fonts, Typekit, Font Awesome)"
fi
if [ -s "$TMP/thirdparty" ]; then
  record WARN third-party-requests "$(wc -l < "$TMP/thirdparty" | tr -d ' ') request(s) to outside servers that see visitor IPs (CDNs, analytics, embeds); self-host or load only after consent: $(cut -d: -f3 "$TMP/thirdparty" | sort | uniq -c | sort -rn | head -5 | awk '{print $2"("$1")"}' | tr '\n' ' ')"
else
  record PASS third-party-requests "no CDN, analytics or embed requests found"
fi

# 3. Dependencies ------------------------------------------------------------
if [ -f "$PROJECT/package-lock.json" ] && have npm; then
  if (cd "$PROJECT" && npm audit --audit-level=high >"$TMP/npmaudit" 2>&1); then
    record PASS npm-audit "no high or critical advisories"
  else
    if grep -qiE 'high|critical' "$TMP/npmaudit"; then record FAIL npm-audit "$(grep -iE 'vulnerabilit' "$TMP/npmaudit" | tail -1)"
    else record WARN npm-audit "audit could not run (offline?)"; fi
  fi
elif [ -f "$PROJECT/package.json" ]; then
  record WARN npm-audit "package.json without package-lock.json: versions are not pinned"
else
  record SKIP npm-audit "no Node dependencies"
fi

if ls "$PROJECT"/requirements*.txt >/dev/null 2>&1 || [ -f "$PROJECT/pyproject.toml" ]; then
  if have pip-audit; then
    if (cd "$PROJECT" && pip-audit -r "$(ls "$PROJECT"/requirements*.txt 2>/dev/null | head -1)" >"$TMP/pipaudit" 2>&1); then
      record PASS pip-audit "no known vulnerable Python packages"
    else
      record FAIL pip-audit "$(tail -1 "$TMP/pipaudit")"
    fi
  else
    record WARN pip-audit "pip-audit not installed (pip install pip-audit) so Python deps were not checked"
  fi
else
  record SKIP pip-audit "no Python requirements file"
fi

# 4. Unit and integration tests ------------------------------------------------
ran_tests=0
if [ -n "$PY_FILES" ] && { [ -d "$PROJECT/tests" ] || ls "$PROJECT"/test_*.py >/dev/null 2>&1 || [ -f "$PROJECT/pytest.ini" ]; }; then
  ran_tests=1
  if have python3 && python3 -c "import pytest" 2>/dev/null; then
    if (cd "$PROJECT" && python3 -m pytest -q --ignore=tests/e2e >"$TMP/pytest" 2>&1); then
      record PASS unit-tests "pytest: $(tail -1 "$TMP/pytest")"
    else
      record FAIL unit-tests "pytest: $(tail -1 "$TMP/pytest")"
    fi
  else
    record WARN unit-tests "tests exist but pytest is not installed"
  fi
fi
if [ -f "$PROJECT/package.json" ] && grep -q '"test"[[:space:]]*:' "$PROJECT/package.json" \
   && ! grep -qE '"test"[[:space:]]*:[[:space:]]*"echo \\"Error: no test specified' "$PROJECT/package.json"; then
  ran_tests=1
  if (cd "$PROJECT" && npm test --silent >"$TMP/npmtest" 2>&1); then
    record PASS unit-tests "npm test passed"
  else
    record FAIL unit-tests "npm test: $(tail -2 "$TMP/npmtest" | tr '\n' ' ' | cut -c1-160)"
  fi
fi
for t in "$PROJECT"/tests/*.sh; do
  [ -x "$t" ] || continue
  ran_tests=1
  if "$t" >"$TMP/shtest" 2>&1; then
    record PASS unit-tests "$(basename "$t"): $(tail -1 "$TMP/shtest")"
  else
    record FAIL unit-tests "$(basename "$t"): $(tail -1 "$TMP/shtest")"
  fi
done
# Node's built-in test runner: tests/**/*.test.{mjs,js,cjs} (no npm script needed)
NODE_TESTS=$(find "$PROJECT/tests" "$PROJECT/test" -type f \( -name '*.test.mjs' -o -name '*.test.js' -o -name '*.test.cjs' \) -not -path '*/node_modules/*' 2>/dev/null)
if [ -n "$NODE_TESTS" ] && have node && [ "$ran_tests" = 0 ]; then
  ran_tests=1
  if (cd "$PROJECT" && printf '%s\n' "$NODE_TESTS" | tr '\n' '\0' | xargs -0 node --test >"$TMP/nodetest" 2>&1); then
    record PASS unit-tests "node --test: $(grep -oE '(tests|pass|fail) [0-9]+' "$TMP/nodetest" | tail -3 | tr '\n' ' ')"
  else
    record FAIL unit-tests "node --test: $(grep -oE '(tests|pass|fail) [0-9]+' "$TMP/nodetest" | tail -3 | tr '\n' ' ')"
  fi
fi
[ "$ran_tests" = 0 ] && record WARN unit-tests "no test suite found: every piece should have tests before it is deployed"

# 5. End-to-end ---------------------------------------------------------------
if ls "$PROJECT"/playwright.config.* >/dev/null 2>&1; then
  if [ -x "$PROJECT/node_modules/.bin/playwright" ]; then
    if (cd "$PROJECT" && ./node_modules/.bin/playwright test >"$TMP/e2e" 2>&1); then
      record PASS e2e "Playwright: $(grep -E 'passed|failed' "$TMP/e2e" | tail -1)"
    else
      record FAIL e2e "Playwright: $(grep -E 'passed|failed' "$TMP/e2e" | tail -1)"
    fi
  else
    record WARN e2e "playwright.config found but Playwright not installed (npm i -D @playwright/test)"
  fi
elif ls "$PROJECT"/tests/e2e/*.sh >/dev/null 2>&1; then
  # plain scripts that drive a real browser; each must exit 0 to pass
  for t in "$PROJECT"/tests/e2e/*.sh; do
    [ -x "$t" ] || continue
    if (cd "$PROJECT" && "$t" >"$TMP/e2e" 2>&1); then
      record PASS e2e "$(basename "$t"): $(tail -1 "$TMP/e2e")"
    else
      record FAIL e2e "$(basename "$t"): $(tail -1 "$TMP/e2e")"
    fi
  done
elif have node && [ -n "$(find "$PROJECT/tests" -maxdepth 2 \( -path '*/e2e/*.mjs' -o -name 'browser*.mjs' -o -name 'e2e*.mjs' \) 2>/dev/null | head -1)" ]; then
  # plain Node scripts that drive a real browser (e.g. over the DevTools protocol); each must exit 0
  for t in "$PROJECT"/tests/e2e/*.mjs "$PROJECT"/tests/browser*.mjs "$PROJECT"/tests/e2e*.mjs; do
    [ -f "$t" ] || continue
    if (cd "$PROJECT" && timeout 900 node "$t" >"$TMP/e2e" 2>&1); then
      record PASS e2e "$(basename "$t"): $(grep -iE 'passed|ok' "$TMP/e2e" | tail -1 | cut -c1-80)"
    else
      record FAIL e2e "$(basename "$t"): $(grep -iE 'FAIL|passed|error' "$TMP/e2e" | tail -2 | tr '\n' ' ' | cut -c1-140)"
    fi
  done
elif [ -d "$PROJECT/tests/e2e" ] && have python3 && python3 -c "import pytest" 2>/dev/null; then
  if (cd "$PROJECT" && python3 -m pytest -q tests/e2e >"$TMP/e2e" 2>&1); then
    record PASS e2e "pytest e2e: $(tail -1 "$TMP/e2e")"
  else
    record FAIL e2e "pytest e2e: $(tail -1 "$TMP/e2e")"
  fi
else
  record WARN e2e "no end-to-end tests: have an agent click every real user path (sign in, add, pay, etc.)"
fi

# 6b. Code and CI hardening -----------------------------------------------------
# GitHub Actions: third-party actions pinned to a full commit SHA; no pull_request_target; no ${{ github.event.* }} inside run:
if [ -d "$PROJECT/.github/workflows" ]; then
  unpinned=$(grep -rhnE '^\s*-?\s*uses:\s*[^./][^@]+@' "$PROJECT/.github/workflows" 2>/dev/null | grep -vE '@[0-9a-f]{40}\b' | grep -vE 'uses:\s*actions/' | head -3)
  if [ -n "$unpinned" ]; then record WARN gha-pinning "third-party actions not pinned to a commit SHA: $(echo "$unpinned" | sed 's/^ *//' | cut -c1-80 | tr '\n' ';')"; else record PASS gha-pinning "third-party actions pinned (or none)"; fi
  if grep -rqE 'pull_request_target' "$PROJECT/.github/workflows"; then record WARN gha-triggers "pull_request_target used: outside pull requests can run with your secrets (see references/sentry-gha-security-review)"; fi
  inj=$(grep -rnE 'run:.*\$\{\{\s*github\.event\.' "$PROJECT/.github/workflows" | head -2)
  [ -n "$inj" ] && record FAIL gha-injection "untrusted github.event text inside a run: step (shell injection): $(echo "$inj" | sed "s|$PROJECT/||" | cut -c1-100 | tr '\n' ';')"
  if have zizmor; then
    zizmor --offline --no-progress "$PROJECT/.github/workflows" > "$TMP/zizmor" 2>&1; zc=$?
    [ $zc -ne 0 ] && record WARN zizmor "$(grep -cE '^(error|warning)' "$TMP/zizmor") finding(s): run zizmor --offline .github/workflows" || record PASS zizmor "no workflow findings"
  fi
fi
# npm packages that run install scripts (where supply-chain attacks hide)
if [ -f "$PROJECT/package-lock.json" ] && have node; then
  inst=$(node -e 'const l=require(process.argv[1]);const p=l.packages||{};console.log(Object.entries(p).filter(([k,v])=>k&&v.hasInstallScript).map(([k])=>k.replace(/^.*node_modules\//,"")).join(" "))' "$PROJECT/package-lock.json" 2>/dev/null)
  [ -n "$inst" ] && record WARN install-scripts "packages that run code on install: $(echo $inst | cut -c1-140) (check each is expected)"
fi
# Fail-open defaults: fallback secrets and checks that default to "off"
if [ -s "$TMP/text_files" ]; then
  grep -E '\.(py|js|ts|mjs|cjs|jsx|tsx)$' "$TMP/text_files" | grep -vE '/(tests?|vendor)/|\.test\.' | tr '\n' '\0' \
    | xargs -0 grep -EnI "(\|\||\?\?) *['\"](dev|secret|changeme|password|test|default|supersecret)['\"]|getenv\([^)]*, *['\"](false|0|off|disabled)['\"]|verify *= *False|rejectUnauthorized: *false|NODE_TLS_REJECT_UNAUTHORIZED" 2>/dev/null > "$TMP/failopen" || true
  [ -s "$TMP/failopen" ] && record WARN insecure-defaults "fallback secrets or checks that default to off: $(head -2 "$TMP/failopen" | sed "s|$PROJECT/||" | cut -c1-100 | tr '\n' ';') (see references/trailofbits-insecure-defaults)"
fi
# Tokens made with Math.random (guessable)
if [ -s "$TMP/text_files" ]; then
  mr=$(grep -E '\.(js|ts|mjs|cjs|jsx|tsx)$' "$TMP/text_files" | grep -vE '/(tests?|vendor)/' | tr '\n' '\0' | xargs -0 grep -EnI "(token|secret|code|otp|nonce|session|key|password)[A-Za-z_]* *[:=][^;]{0,40}Math\.random" 2>/dev/null | head -2)
  [ -n "$mr" ] && record FAIL weak-random "security token made with Math.random (use crypto.getRandomValues / randomUUID): $(echo "$mr" | sed "s|$PROJECT/||" | cut -c1-100 | tr '\n' ';')"
fi
# Secrets anywhere in git history (not just today's files)
if git -C "$PROJECT" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  if have gitleaks; then
    gitleaks git "$PROJECT" --redact --no-banner --exit-code 3 > "$TMP/gitleaks" 2>&1; gc=$?
    if [ $gc -eq 3 ]; then record FAIL git-history-secrets "$(grep -c 'Finding' "$TMP/gitleaks") secret(s) in git history: rotate them, then rewrite history"; else record PASS git-history-secrets "gitleaks: no secrets in git history"; fi
  else
    record SKIP git-history-secrets "gitleaks not installed (brew install gitleaks) - only current files were scanned"
  fi
fi
# Cloudflare Pages: a _headers file that sets the security headers
if grep -qE 'pages (deploy|project)|wrangler.*pages' "$PROJECT"/*.sh "$PROJECT"/package.json "$PROJECT"/wrangler.* 2>/dev/null || [ -d "$PROJECT/functions" ]; then
  if [ ! -f "$PROJECT/_headers" ] && [ ! -f "$PROJECT/public/_headers" ]; then record WARN pages-headers "Cloudflare Pages site with no _headers file: security headers (CSP, HSTS, frame-ancestors) aren't set"; fi
fi

# 6c. Backup and recovery (references/backup-and-recovery.md)
if git -C "$PROJECT" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  if [ -z "$(git -C "$PROJECT" remote)" ]; then record WARN backup-code "no git remote: the code exists only on this Mac"
  else
    ahead=$(git -C "$PROJECT" rev-list --count '@{u}..HEAD' 2>/dev/null || echo "?")
    dirty=$(git -C "$PROJECT" status --porcelain 2>/dev/null | grep -vc '^??' || true)
    if [ "$ahead" = "?" ]; then record WARN backup-code "branch has no upstream on the remote: push it"
    elif [ "$ahead" -gt 0 ] || [ "$dirty" -gt 0 ]; then record WARN backup-code "$ahead commit(s) not pushed, $dirty changed file(s) not committed"
    else record PASS backup-code "all work committed and pushed"; fi
  fi
fi
if [ -s "$TMP/text_files" ]; then
  envs=$(grep -E '\.(js|ts|mjs|cjs|py|jsx|tsx)$' "$TMP/text_files" | grep -vE '/(tests?|vendor|node_modules)/' | tr '\n' '\0' | xargs -0 grep -EhoI "process\.env\.[A-Z_][A-Z0-9_]+|os\.environ(\.get)?\[?\(?['\"][A-Z_][A-Z0-9_]+|env\.[A-Z][A-Z0-9_]{3,}" 2>/dev/null | sed -E "s/.*[.'\"\[(]([A-Z][A-Z0-9_]+).*/\1/" | sort -u | grep -E 'KEY|TOKEN|SECRET|PASS|DSN|URL|ACCOUNT|CLIENT|_ID$' | head -20)
  if [ -n "$envs" ] && ! ls "$PROJECT"/.env.example "$PROJECT"/.env.sample "$PROJECT"/.dev.vars.example >/dev/null 2>&1; then
    record WARN backup-env "code reads $(echo "$envs" | wc -l | tr -d ' ') secret name(s) ($(echo $envs | cut -c1-80)) but there's no .env.example listing them, so the app can't be rebuilt from the repo"
  fi
  if grep -E '\.(js|ts|mjs|py|sql|prisma|toml|jsonc?)$' "$TMP/text_files" | tr '\n' '\0' | xargs -0 grep -qEiI "d1_databases|env\.DB\b|r2_buckets|createClient\(|supabase|prisma|pg\.Pool|new Pool\(|mongoose|sqlite3|DATABASE_URL|kv_namespaces" 2>/dev/null; then
    if ! ls "$PROJECT"/RECOVERY.md >/dev/null 2>&1 && ! grep -qiE '^#+ .*(recovery|backup)' "$PROJECT"/README.md 2>/dev/null; then
      record WARN backup-data "stores data (database/KV/files) but has no RECOVERY.md: write down backups and test one restore (references/backup-and-recovery.md)"
    else record PASS backup-data "recovery plan written"; fi
  fi
fi

# 6. Performance ----------------------------------------------------------------
if [ -n "$URL" ]; then
  if have curl; then
    times=()
    for i in 1 2 3 4 5; do
      t=$(curl -s -o /dev/null -w '%{time_total}' --max-time 30 "$URL" || echo 30)
      times+=("$t")
    done
    median=$(printf '%s\n' "${times[@]}" | sort -n | sed -n '3p' | awk '{printf "%.2f", $1}')
    code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 30 "$URL" || echo 000)
    if [ "$code" -ge 400 ] 2>/dev/null || [ "$code" = "000" ]; then
      record FAIL perf "$URL returned HTTP $code"
    elif awk "BEGIN{exit !($median > $PERF_MAX)}"; then
      record FAIL perf "median load ${median}s is over the ${PERF_MAX}s limit (HTTP $code)"
    else
      record PASS perf "median load ${median}s over 5 requests (limit ${PERF_MAX}s, HTTP $code)"
    fi
  else
    record SKIP perf "curl not available"
  fi
else
  record SKIP perf "no --url given"
fi

# 7. Live site hardening (with --url) ---------------------------------------------------
if [ -n "$URL" ] && have curl; then
  HOST=$(printf '%s' "$URL" | sed -E 's#^[a-z]+://##; s#[/:?].*$##')
  curl -sS -I -L --max-time 20 "$URL" -o "$TMP/h_all" 2>/dev/null || true
  awk 'BEGIN{RS="\r?\n\r?\n"} {last=$0} END{print last}' "$TMP/h_all" | tr -d '\r' > "$TMP/h"
  hdr() { grep -i "^$1:" "$TMP/h" | head -1 | cut -d: -f2- | sed 's/^ *//'; }
  SHOPIFY=""; grep -qiE '^(x-shopid|x-shopify|powered-by: *shopify)' "$TMP/h" && SHOPIFY=1
  lvl() { [ -n "$SHOPIFY" ] && echo WARN || echo "$1"; }   # Shopify sets most headers itself: report, don't block
  missing=""
  [ -z "$(hdr strict-transport-security)" ] && missing="$missing HSTS"
  [ -z "$(hdr x-content-type-options)" ] && missing="$missing X-Content-Type-Options"
  [ -z "$(hdr referrer-policy)" ] && missing="$missing Referrer-Policy"
  CSP="$(hdr content-security-policy)"
  [ -z "$CSP" ] && missing="$missing Content-Security-Policy"
  if [ -z "$(hdr x-frame-options)" ] && ! printf '%s' "$CSP" | grep -qi 'frame-ancestors'; then missing="$missing frame-ancestors/X-Frame-Options(clickjacking)"; fi
  if [ -n "$missing" ]; then record "$(lvl FAIL)" security-headers "missing:$missing${SHOPIFY:+ (Shopify controls these; note for the record)}"; else record PASS security-headers "HSTS, CSP, nosniff, Referrer-Policy and framing rules set"; fi
  if [ -n "$CSP" ] && printf '%s' "$CSP" | grep -qE "unsafe-eval|script-src[^;]*\*[ ;]|script-src[^;]*unsafe-inline"; then record WARN csp-strength "CSP allows unsafe-inline/unsafe-eval or * scripts (references/owasp-cheatsheets/Content_Security_Policy_Cheat_Sheet.md)"; fi
  srv="$(hdr server) $(hdr x-powered-by)"; printf '%s' "$srv" | grep -qE '[0-9]+\.[0-9]+' && record WARN server-version "server software version shown in headers: $srv"
  # cookies
  bad_cookies=$(grep -i '^set-cookie:' "$TMP/h" | grep -viE 'secure.*samesite|samesite.*secure' | sed -E 's/^[Ss]et-[Cc]ookie: *([^=]+)=.*/\1/' | head -5 | tr '\n' ' ')
  [ -n "$bad_cookies" ] && record WARN cookie-flags "cookies without Secure or SameSite: $bad_cookies"
  # http -> https
  hcode=$(curl -s -o /dev/null -w '%{http_code} %{redirect_url}' --max-time 15 "http://$HOST/" 2>/dev/null)
  case "$hcode" in 30[1278]\ https://*) record PASS https-redirect "http redirects to https";; *) record FAIL https-redirect "http://$HOST/ answered '$hcode' instead of redirecting to https";; esac
  # mixed content
  mixed=$(curl -s --max-time 20 "$URL" | grep -Eo '(src|href|action)="http://[^"]+' | grep -vE 'http://(www\.)?w3\.org|schema\.org' | head -3)
  [ -n "$mixed" ] && record FAIL mixed-content "page loads http:// resources on https: $(echo "$mixed" | tr '\n' ' ' | cut -c1-140)"
  # files that must never be public
  exposed=""
  for f in /.git/HEAD /.git/config /.env /.env.local /.DS_Store /wrangler.toml /wrangler.jsonc /package.json /.npmrc /config.json /backup.zip /db.sqlite; do
    c=$(curl -s -o "$TMP/ex" -w '%{http_code}' --max-time 10 "${URL%/}$f")
    if [ "$c" = "200" ] && ! grep -qiE '<html|<!doctype' "$TMP/ex"; then exposed="$exposed $f"; fi
  done
  maps=$(curl -s --max-time 20 "$URL" | grep -Eo 'src="[^"]+\.js[^"]*"' | head -3 | sed -E 's/src="([^"?]+).*/\1/')
  for m in $maps; do mu="$m"; case "$m" in http*) ;; /*) mu="${URL%/}$m";; *) mu="${URL%/}/$m";; esac
    [ "$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 "$mu.map")" = "200" ] && exposed="$exposed $m.map"; done
  # keys in what the live site actually serves (page + its scripts)
  curl -s --max-time 20 "$URL" > "$TMP/live_page"
  for j in $(grep -Eo 'src="[^"]+\.js[^"]*"' "$TMP/live_page" | head -15 | sed -E 's/src="([^"]+)"/\1/'); do ju="$j"; case "$j" in http*) ;; //*) ju="https:$j";; /*) ju="${URL%/}$j";; *) ju="${URL%/}/$j";; esac
    curl -s --max-time 15 "$ju" >> "$TMP/live_page"; done
  live_keys=$(grep -EoI "$SECRET_RE" "$TMP/live_page" | grep -viE 'example|placeholder|xxxx' | cut -c1-12 | sort -u | head -3 | tr '\n' ' ')
  [ -n "$live_keys" ] && record FAIL live-secrets "the live site serves key(s) starting: $live_keys- rotate now" || record PASS live-secrets "no keys in the live page or its scripts"
  [ -n "$exposed" ] && record FAIL exposed-files "publicly downloadable:$exposed" || record PASS exposed-files "no .git, .env, config or source-map files exposed"
  # CORS: a random site must not be allowed to read responses with the visitor's cookies
  cors=$(curl -s -I -H 'Origin: https://evil.example' --max-time 15 "$URL" | tr -d '\r')
  if printf '%s' "$cors" | grep -qi '^access-control-allow-origin: *https://evil.example' && printf '%s' "$cors" | grep -qi '^access-control-allow-credentials: *true'; then
    record FAIL cors "any website can read responses with the visitor's cookies (Origin echoed + credentials)"
  elif printf '%s' "$cors" | grep -qi '^access-control-allow-origin: *https://evil.example'; then record WARN cors "Origin is echoed back: check nothing private is served this way"; fi
  # security.txt (how researchers report problems)
  [ "$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 "${URL%/}/.well-known/security.txt")" = "200" ] || record WARN security-txt "no /.well-known/security.txt (how to report a security problem; references/owasp-cheatsheets/Vulnerability_Disclosure_Cheat_Sheet.md)"
  # email domain: SPF and DMARC stop others sending "order" emails as you
  DOMAIN=$(printf '%s' "$HOST" | sed -E 's/^www\.//')
  if have dig && ! printf '%s' "$DOMAIN" | grep -qE '\.(pages\.dev|workers\.dev|github\.io|myshopify\.com|netlify\.app|vercel\.app)$|^localhost|^[0-9.]+$'; then
    spf=$(dig +short TXT "$DOMAIN" | tr -d '"' | grep -i 'v=spf1')
    dmarc=$(dig +short TXT "_dmarc.$DOMAIN" | tr -d '"' | grep -i 'v=DMARC1')
    if [ -z "$spf" ]; then record FAIL email-spf "$DOMAIN has no SPF record: anyone can send mail as you"
    elif printf '%s' "$spf" | grep -q '+all'; then record FAIL email-spf "SPF ends in +all (allows everyone)"
    else record PASS email-spf "SPF set"; fi
    if [ -z "$dmarc" ]; then record FAIL email-dmarc "$DOMAIN has no DMARC record: spoofed emails get delivered"
    elif printf '%s' "$dmarc" | grep -qi 'p=none'; then record WARN email-dmarc "DMARC is p=none (monitor only); move to quarantine or reject once reports look clean"
    else record PASS email-dmarc "DMARC enforced ($(printf '%s' "$dmarc" | grep -oi 'p=[a-z]*'))"; fi
    # dangling DNS: common subdomains pointing at hosting that no longer exists (references/subdomain-takeover)
    dang=""
    for sub in www shop store blog app portal staging dev demo mail; do
      cn=$(dig +short CNAME "$sub.$DOMAIN" | head -1); [ -z "$cn" ] && continue
      if printf '%s' "$cn" | grep -qE '(pages\.dev|github\.io|herokuapp\.com|netlify\.app|vercel\.app|azurewebsites\.net|cloudfront\.net|s3[.-][a-z0-9-]*\.?amazonaws\.com|myshopify\.com|surge\.sh|fly\.dev)\.?$'; then
        [ -z "$(dig +short "${cn%.}" | head -1)" ] && dang="$dang $sub->$cn"
        c=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 "https://$sub.$DOMAIN/"); [ "$c" = "404" ] && dang="$dang $sub->$cn(404)"
      fi
    done
    [ -n "$dang" ] && record FAIL subdomain-takeover "subdomains pointing at hosting that may be gone (someone could claim it):$dang" || record PASS subdomain-takeover "no dangling CNAMEs on common subdomains"
  fi
fi

# 8. OWASP ZAP passive scan of the live site (--url --zap): crawls and inspects responses, sends no attacks.
# For an attacking (active) scan use ./zap-scan.sh <local-or-staging-url> --active.
if [ -n "$URL" ] && [ "$ZAP" = 1 ]; then
  zout=$("$(dirname "$0")/zap-scan.sh" "$URL" --minutes 2 --out "$TMP/zap" 2>&1); zc=$?
  zline=$(printf '%s\n' "$zout" | grep -E '^(FAIL|WARN|PASS|SKIP) +zap ' | tail -1)
  zdet=$(printf '%s\n' "$zout" | grep -E 'zap-(high|medium)' | sed -E 's/^[A-Z]+ +zap-[a-z]+ +//' | tr '\n' ' ' | cut -c1-200)
  case "$zline" in FAIL*) record FAIL zap "high-risk findings: $zdet";; WARN*) record WARN zap "medium findings: $zdet";; PASS*) record PASS zap "no medium or high findings";; *) record SKIP zap "$(printf '%s' "$zout" | tail -1 | cut -c1-120)";; esac
fi

# Report --------------------------------------------------------------------------
echo "------------------------------------------------------------"
if [ "$FAILED" = 1 ]; then VERDICT="DO NOT DEPLOY: fix every FAIL first"; else VERDICT="OK TO DEPLOY (review any WARN)"; fi
echo "$VERDICT"

if [ -n "$REPORT" ]; then
  {
    echo "# pre-deploy check report"
    echo
    echo "Project: \`$PROJECT\`  "
    echo "Run: $(date '+%Y-%m-%d %I:%M %p')"
    echo
    echo "| Result | Stage | Detail |"
    echo "| --- | --- | --- |"
    for r in "${RESULTS[@]}"; do
      IFS='|' read -r s st d <<< "$r"
      echo "| $s | $st | $(echo "$d" | sed 's/|/\\|/g') |"
    done
    echo
    echo "**Verdict:** $VERDICT"
  } > "$REPORT"
  echo "report written to $REPORT"
fi

exit "$FAILED"
