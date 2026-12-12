#!/usr/bin/env bash
# zap-scan: OWASP ZAP scan of a running site, through ZAP's Automation Framework (no Docker needed).
#
#   ./zap-scan.sh <url> [--active] [--minutes N] [--out DIR]
#
# Default is PASSIVE: ZAP crawls the site (normal page loads, at most N minutes) and inspects every response for
# problems (missing headers, cookie flags, leaked errors, mixed content, info leaks). It sends no attacks, so it is
# safe on a live site.
# --active also sends real attack payloads (SQL injection, XSS, path traversal...). Only on local or staging copies:
# it refuses any other host unless ZAP_ALLOW_ACTIVE=<that exact host> is set, and it never runs against a site you
# don't own. Exit 1 on any High finding.
#
# ZAP is looked for in /Applications, ~/Applications, an external drive, /opt/zaproxy or /usr/share/zaproxy; set ZAP_HOME to its Contents/Java (or install) folder to override.
set -uo pipefail
URL="${1:?usage: zap-scan.sh <url> [--active] [--minutes N] [--out DIR]}"; shift
ACTIVE=0; MIN=3; OUT="${PWD}/reports"
while [ $# -gt 0 ]; do case "$1" in --active) ACTIVE=1; shift;; --minutes) MIN="$2"; shift 2;; --out) OUT="$2"; shift 2;; *) shift;; esac; done
ZAP_HOME="${ZAP_HOME:-}"
if [ -z "$ZAP_HOME" ]; then for d in "/Applications/ZAP.app/Contents/Java" "/Volumes/My Passport/Applications/ZAP.app/Contents/Java" "$HOME/Applications/ZAP.app/Contents/Java" /opt/zaproxy /usr/share/zaproxy; do [ -x "$d/zap.sh" ] && ZAP_HOME="$d" && break; done; fi
if [ ! -x "$ZAP_HOME/zap.sh" ]; then echo "SKIP  zap  ZAP not found at $ZAP_HOME (brew install --cask zap, or set ZAP_HOME)"; exit 0; fi
HOST=$(printf '%s' "$URL" | sed -E 's#^[a-z]+://##; s#[/:?].*$##')
if [ "$ACTIVE" = 1 ] && ! printf '%s' "$HOST" | grep -qE '^(localhost|127\.0\.0\.1|\[::1\]|[^.]+\.localhost|.*\.test)$' && [ "${ZAP_ALLOW_ACTIVE:-}" != "$HOST" ]; then
  echo "Refusing an ACTIVE (attacking) scan of $HOST. Use a local or staging copy, or set ZAP_ALLOW_ACTIVE=$HOST if it's a staging site you own."; exit 2
fi
mkdir -p "$OUT"; STAMP=$(date +%Y%m%d-%H%M); NAME="zap-$(printf '%s' "$HOST" | tr '.' '-')-$STAMP"
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
ACTIVE_JOB=""
[ "$ACTIVE" = 1 ] && ACTIVE_JOB="  - type: activeScan
    parameters:
      maxScanDurationInMins: $((MIN * 3))
      maxRuleDurationInMins: 2"
cat > "$WORK/plan.yaml" <<EOF
env:
  contexts:
    - name: site
      urls: ["$URL"]
      includePaths: ["$(printf '%s' "$URL" | sed -E 's#^(https?://[^/]+).*#\1#' | sed 's/\./\\\\./g').*"]
  parameters:
    failOnError: false
    progressToStdout: false
jobs:
  - type: passiveScan-config
    parameters:
      maxAlertsPerRule: 10
  - type: spider
    parameters:
      context: site
      maxDuration: $MIN
      maxChildren: 50
  - type: passiveScan-wait
    parameters:
      maxDuration: 5
$ACTIVE_JOB
  - type: report
    parameters:
      template: traditional-json
      reportDir: "$OUT"
      reportFile: "$NAME.json"
  - type: report
    parameters:
      template: traditional-html
      reportDir: "$OUT"
      reportFile: "$NAME.html"
EOF
echo "ZAP $( [ "$ACTIVE" = 1 ] && echo ACTIVE || echo passive ) scan of $URL (up to ${MIN} min crawl)..."
( cd "$ZAP_HOME" && ./zap.sh -cmd -silent -nostdout -dir "$WORK/home" -autorun "$WORK/plan.yaml" ) > "$WORK/zap.log" 2>&1
if [ ! -s "$OUT/$NAME.json" ]; then echo "FAIL  zap  ZAP did not produce a report: $(tail -3 "$WORK/zap.log" | tr '\n' ' ' | cut -c1-200)"; exit 1; fi
python3 -I - "$OUT/$NAME.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1])); alerts = [a for s in d.get("site", []) for a in s.get("alerts", [])]
rank = {"3": "High", "2": "Medium", "1": "Low", "0": "Info"}
by = {}
for a in alerts: by.setdefault(rank.get(str(a.get("riskcode")), "Info"), []).append(f'{a.get("alert")} ({a.get("count", len(a.get("instances", [])))}x)')
status = "FAIL" if by.get("High") else "WARN" if by.get("Medium") else "PASS"
for lvl in ("High", "Medium", "Low"):
    if by.get(lvl): print(f'{"FAIL" if lvl == "High" else "WARN" if lvl == "Medium" else "INFO":5s} zap-{lvl.lower():6s} ' + "; ".join(sorted(set(by[lvl]))[:6]))
print(f"{status:5s} zap  {len(alerts)} alert types; report: {sys.argv[1].replace('.json', '.html')}")
sys.exit(1 if status == "FAIL" else 0)
PY
