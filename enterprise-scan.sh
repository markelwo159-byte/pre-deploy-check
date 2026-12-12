#!/usr/bin/env bash
# enterprise-scan: reads a codebase for the three things enterprise security review checks first.
#   1. Role-based access control: every route that changes data checks a permission on the server; roles never come
#      from the request body (mass assignment).
#   2. Immutable audit logs: security events are written to an audit log, and nothing updates or deletes it.
#   3. Tenant isolation: the tenant comes from the session, never the request, and the database enforces it
#      (row-level security or a schema per tenant).
# Static signals only (grep), so a PASS means "the pieces are there", not "proven". Prove it with
# enterprise-tests.mjs against a running copy. Read-only.
#
# Usage: ./enterprise-scan.sh <project-dir>        Exit 1 on any FAIL.
set -uo pipefail
PROJECT="${1:?usage: enterprise-scan.sh <project-dir>}"
PROJECT="$(cd "$PROJECT" && pwd)"
FAILED=0
record() { printf '%-6s %-22s %s\n' "$1" "$2" "$3"; [ "$1" = FAIL ] && FAILED=1; }
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT

# source files (tracked if git), skipping vendor, builds and tests
if git -C "$PROJECT" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  git -C "$PROJECT" ls-files -co --exclude-standard | sed "s|^|$PROJECT/|"
else
  find "$PROJECT" -type f -not -path '*/node_modules/*' -not -path '*/.git/*'
fi | grep -E '\.(js|mjs|cjs|ts|tsx|jsx|py|rb|go|php|sql|prisma)$' \
   | while IFS= read -r f; do r="${f#$PROJECT/}"; printf '%s\t%s\n' "$r" "$f"; done \
   | grep -vE '^[^\t]*(^|/)(vendor|dist|build|node_modules|\.next|coverage|tests?|__tests__|spec)/|^[^\t]*\.(test|spec)\.|^[^\t]*\.min\.js\t' \
   | cut -f2 > "$TMP/src"
SQL="$(grep -E '\.(sql|prisma)$' "$TMP/src" || true)"
CODE="$(grep -vE '\.(sql|prisma)$' "$TMP/src" || true)"
g() { [ -n "$CODE" ] && printf '%s\n' "$CODE" | tr '\n' '\0' | xargs -0 grep -HEnI "$@" 2>/dev/null; }

echo "enterprise readiness scan: $PROJECT"
echo "------------------------------------------------------------"

# Is there a server at all?  (static sites and browser-only demos: everything below is "missing by design")
g -l 'onRequest(Get|Post|Put|Patch|Delete)?\b|export (async )?function (GET|POST|PUT|PATCH|DELETE)\b|app\.(get|post|put|patch|delete)\(|router\.(get|post|put|patch|delete)\(|@(app|router)\.(get|post|put|patch|delete)\(|@(Get|Post|Put|Patch|Delete)\(|Route::(get|post|put|patch|delete)|http\.HandleFunc' > "$TMP/routes_files" || true
if [ ! -s "$TMP/routes_files" ]; then
  record INFO server "no server routes found: a static site or browser-only demo. RBAC, audit logs and tenant isolation are MISSING by design; list them as must-haves for the real version."
  exit 0
fi
echo "server route files: $(wc -l < "$TMP/routes_files" | tr -d ' ')"

# 1. RBAC ---------------------------------------------------------------------------
AUTH_RE='requirePermission|requireRole|hasPermission|checkPermission|authorize|can\(|ability|permit\(|guard|isAuthorized|withAuth|getSession|auth\(\)|currentUser|req\.user|request\.user|ctx\.user|locals\.user|Depends\(get_current|@login_required|@permission_required|PreAuthorize|policy'
while IFS= read -r f; do
  # files that change data (write methods) but never mention any auth/permission check
  if grep -qEI 'onRequest(Post|Put|Patch|Delete)?\b[^;]*\b(POST|PUT|PATCH|DELETE)\b|onRequest(Post|Put|Patch|Delete)\b|function (POST|PUT|PATCH|DELETE)\b|\b(app|router|server|api|route|routes)\.(post|put|patch|delete)\(|@(app|router)\.(post|put|patch|delete)|@(Post|Put|Patch|Delete)\(|method *(===|==) *.(POST|PUT|PATCH|DELETE)' "$f" \
     && ! grep -qEI "$AUTH_RE" "$f"; then echo "${f#$PROJECT/}"; fi
done < "$TMP/routes_files" > "$TMP/noauth"
if [ -s "$TMP/noauth" ]; then
  record FAIL rbac-routes "$(wc -l < "$TMP/noauth" | tr -d ' ') file(s) with data-changing routes and no permission check: $(head -3 "$TMP/noauth" | tr '\n' ' ')"
else
  record PASS rbac-routes "every data-changing route file references a permission/session check"
fi
g -E '(role|roles|isAdmin|is_admin|permissions|plan|credits?)[^=\n]{0,20}=[^=\n]{0,40}(req|request|ctx)\.(body|json|query|params|form)|\.\.\.(req|request)\.body|Object\.assign\([^)]*(req|request)\.body|\.update\((req|request)\.body\)|\*\*(request\.json|data)\b' > "$TMP/massassign" || true
if [ -s "$TMP/massassign" ]; then
  record FAIL rbac-mass-assign "role/permission/plan fields set straight from the request (admin-at-signup): $(head -3 "$TMP/massassign" | sed "s|$PROJECT/||" | cut -c1-110 | tr '\n' ';')"
else
  record PASS rbac-mass-assign "no role or plan fields copied from request bodies"
fi
if g -qE '(permissions?|PERMISSIONS)\s*[:=]\s*[\[{]|ROLE_PERMISSIONS|rolePermissions|"[a-z_]+\.(read|write|create|update|delete|manage)"' ; then
  record PASS rbac-granular "named permissions found (not just admin/user)"
else
  record WARN rbac-granular "no named permissions (e.g. orders.update) found; admin/user only won't pass enterprise review"
fi

# 2. Audit logs ---------------------------------------------------------------------
if g -qiE 'audit_?log|auditLog|audit\.(log|write|record)|logAudit|AuditEvent|audit_events'; then
  record PASS audit-writes "audit log writes found"
  { g -iE '(update|delete|truncate)[^;\n]{0,60}audit|audit[^;\n]{0,40}\.(update|delete|destroy|remove)\(' ; \
    [ -n "$SQL" ] && printf '%s\n' "$SQL" | tr '\n' '\0' | xargs -0 grep -HEniI '(update|delete from|truncate)[^;]{0,40}audit' ; } 2>/dev/null | grep -viE 'revoke|grant|policy|trigger|raise|exception' > "$TMP/auditmut" || true
  if [ -s "$TMP/auditmut" ]; then
    record FAIL audit-immutable "code updates or deletes audit records (must be append-only): $(head -2 "$TMP/auditmut" | sed "s|$PROJECT/||" | cut -c1-110 | tr '\n' ';')"
  else
    record PASS audit-immutable "no updates or deletes on audit records in code"
  fi
  if [ -n "$SQL" ] && printf '%s\n' "$SQL" | tr '\n' '\0' | xargs -0 grep -qiE 'revoke (update|delete)[^;]*audit|audit[^;]*(object.?lock|worm|append.?only)|create (or replace )?(trigger|rule)[^;]*audit[^;]*(prevent|deny|raise)'; then
    record PASS audit-enforced "database blocks changes to the audit table (revoke/trigger/rule)"
  else
    record WARN audit-enforced "append-only isn't enforced by the database or storage (REVOKE UPDATE, DELETE; a blocking trigger; or object-lock storage)"
  fi
  for ev in 'login|sign.?in' 'role|permission' 'export|download' 'delete'; do
    g -qiE "audit[^;]{0,80}($ev)|($ev)[^;]{0,80}audit" || record WARN audit-coverage "no audit entry found near '$ev' events"
  done
else
  record FAIL audit-writes "no audit log found: who did what and when must be recorded in a separate, append-only log"
fi

# 3. Tenant isolation -----------------------------------------------------------------
if g -qiE 'tenant_?id|org(anization)?_?id|account_?id|workspace_?id|team_?id'; then
  g -iE '(tenant|org|organization|account|workspace|team)_?[iI]d *[:=] *(await )?(req|request|ctx|event)\.(body|query|params|json|headers)|(searchParams|query|body|params)\.(get\()?.?(tenant|org|account|workspace|team)_?[iI]d' > "$TMP/tenantreq" || true
  if [ -s "$TMP/tenantreq" ]; then
    record FAIL tenant-source "tenant id taken from the request (must come from the signed-in session): $(head -3 "$TMP/tenantreq" | sed "s|$PROJECT/||" | cut -c1-110 | tr '\n' ';')"
  else
    record PASS tenant-source "tenant id not read from request bodies, queries or headers"
  fi
  if [ -n "$SQL" ] && printf '%s\n' "$SQL" | tr '\n' '\0' | xargs -0 grep -qiE 'enable row level security|create policy|force row level security'; then
    record PASS tenant-db "database row-level security policies found"
  elif g -qiE 'search_path|schema_per_tenant|tenantSchema|createTenantDatabase|database_per_tenant'; then
    record PASS tenant-db "schema or database per tenant found"
  else
    record FAIL tenant-db "tenant separation lives only in app code; add row-level security (or a schema per tenant) so a forgotten filter returns nothing"
  fi
  if g -qiE '(r2|s3|bucket|storage|put|upload)[^;]{0,80}(tenant|org|account)_?id|(tenant|org|account)_?[iI]d[^;]{0,40}/(uploads|files|media)'; then
    record PASS tenant-files "file storage keys include the tenant"
  else
    record WARN tenant-files "file storage paths don't include the tenant (check uploads and signed URLs)"
  fi
else
  record WARN tenant "no tenant/org/account ids in code: single-customer app, or isolation not built yet"
fi

echo "------------------------------------------------------------"
[ "$FAILED" = 1 ] && echo "NOT ENTERPRISE READY: fix every FAIL" || echo "Static signals look right. Prove them with enterprise-tests.mjs against a running copy."
exit $FAILED
