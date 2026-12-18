#!/usr/bin/env bash
# Unbreach my web - deterministic scanners, in parallel.
# Usage: bash run_scanners.sh <project> [output_folder]
# Optional variables:
#   UPLOAD_DIRS="path1 path2"  upload folders (relative to the project)
#   SERIAL=1                    run serially (for debugging)
#
# It does not stop when a scanner finds something (many exit with a non-zero
# code when there are findings). Each tool records its status in summary.txt:
# RAN, NOT INSTALLED, N/A, MISSING or ERROR.

set -u
export LC_ALL=C.UTF-8 2>/dev/null

PROJECT="${1:-}"
if [ -z "$PROJECT" ] || [ ! -d "$PROJECT" ]; then
  echo "Usage: bash run_scanners.sh <project> [output_folder]" >&2
  exit 2
fi
PROJECT="$(cd "$PROJECT" && pwd)"
OUT="${2:-$PROJECT/security-audit}"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
ST="$OUT/.status"
rm -rf "$ST"; mkdir -p "$ST"
SUMMARY="$OUT/summary.txt"
START=$(date +%s)

have() { command -v "$1" >/dev/null 2>&1; }
# semgrep: no telemetry or version check (otherwise it waits ~90 s without network)
export SEMGREP_ENABLE_VERSION_CHECK=0 SEMGREP_SEND_METRICS=off
# status <order> <name> <text>: each task writes its own file (no races)
status() {
  local pad=$(( 27 - ${#2} )); [ "$pad" -lt 1 ] && pad=1
  printf '%s%*s%s\n' "$2" "$pad" '' "$3" >"$ST/$1-$(printf '%s' "$2" | tr ' /()' '____')"
}

IS_GIT=0
git -C "$PROJECT" rev-parse --is-inside-work-tree >/dev/null 2>&1 && IS_GIT=1

PATTERNS='(^|/)\.env(\..*)?$|\.pem$|\.key$|\.p12$|\.pfx$|(^|/)id_(rsa|ed25519|ecdsa)$|\.sql$|\.sqlite3?$|\.bak$|\.dump$|(^|/)backup.*\.(zip|tar|gz)$|(^|/)wp-config\.php\..+$|(^|/)\.htpasswd$'
SAFE_ENV='(^|/)\.env\.(example|sample|template)$'

# ------------------------------------------------------------------ tasks ---
t_gitleaks() {
  have gitleaks || { status 10 gitleaks "NOT INSTALLED"; return; }
  local rep="$OUT/gitleaks.json" logf="$OUT/gitleaks.log"
  if [ "$IS_GIT" = 1 ]; then
    if gitleaks git --help >/dev/null 2>&1; then
      gitleaks git --redact --no-banner --report-format json --report-path "$rep" "$PROJECT" >"$logf" 2>&1
    else
      gitleaks detect --source "$PROJECT" --redact --no-banner --report-format json --report-path "$rep" >"$logf" 2>&1
    fi
  else
    gitleaks dir --redact --no-banner --report-format json --report-path "$rep" "$PROJECT" >"$logf" 2>&1 \
    || gitleaks detect --no-git --source "$PROJECT" --redact --no-banner --report-format json --report-path "$rep" >"$logf" 2>&1
  fi
  if [ -f "$rep" ]; then
    status 10 gitleaks "RAN ($(grep -c '"RuleID"' "$rep" 2>/dev/null || echo 0) findings; git history: $([ $IS_GIT = 1 ] && echo yes || echo no))"
  else
    status 10 gitleaks "ERROR (see gitleaks.log)"
  fi
}

t_trufflehog() {
  have trufflehog || { status 11 trufflehog "NOT INSTALLED"; return; }
  local o="$OUT/trufflehog.jsonl" l="$OUT/trufflehog.log"
  if [ "$IS_GIT" = 1 ]; then
    trufflehog git "file://$PROJECT" --results=verified,unknown --json >"$o" 2>"$l" \
    || trufflehog git "file://$PROJECT" --json >"$o" 2>"$l"
  else
    trufflehog filesystem "$PROJECT" --results=verified,unknown --json >"$o" 2>"$l" \
    || trufflehog filesystem "$PROJECT" --json >"$o" 2>"$l"
  fi
  status 11 trufflehog "RAN ($(grep -c . "$o" 2>/dev/null || echo 0) findings)"
}

t_sensitive_files() {
  {
    echo "# Sensitive files"
    if [ "$IS_GIT" = 1 ]; then
      echo "## Currently committed (git ls-files)"
      git -C "$PROJECT" ls-files | grep -Ei "$PATTERNS" | grep -Ev "$SAFE_ENV" || echo "(none)"
      echo ""
      echo "## Ever in the history"
      git -C "$PROJECT" log --all --name-only --pretty=format: 2>/dev/null | sort -u \
        | grep -Ei "$PATTERNS" | grep -Ev "$SAFE_ENV" || echo "(none)"
      echo ""
      echo "## .gitignore covers .env"
      if git -C "$PROJECT" check-ignore -q .env 2>/dev/null; then echo "yes"; else echo "NO"; fi
    else
      echo "## Present on disk (project without git)"
      (cd "$PROJECT" && find . \( -path ./node_modules -o -path ./vendor -o -path ./security-audit \) -prune \
        -o -type f -print | sed 's|^\./||' | grep -Ei "$PATTERNS" | grep -Ev "$SAFE_ENV") || echo "(none)"
    fi
    echo ""
    echo "## In public folders (includes source maps)"
    local found=0 d
    for d in public static dist build www htdocs web out; do
      [ -d "$PROJECT/$d" ] || continue
      (cd "$PROJECT" && find "$d" -type f | grep -Ei "$PATTERNS|\.map$") && found=1
    done
    [ "$found" = 0 ] && echo "(none)"
  } >"$OUT/sensitive-files.txt" 2>&1
  status 20 "sensitive files" "RAN (see sensitive-files.txt)"
}

t_public_vars() {
  grep -rnE --exclude-dir={node_modules,vendor,.git,security-audit,.next,dist,build} \
    '(NEXT_PUBLIC_|VITE_|REACT_APP_|EXPO_PUBLIC_|PUBLIC_)[A-Z0-9_]*(SECRET|PRIVATE|SERVICE_ROLE|PASSWORD|TOKEN)' \
    "$PROJECT" >"$OUT/public-variables.txt" 2>/dev/null || echo "(none)" >"$OUT/public-variables.txt"
  status 21 "public variables" "RAN ($(grep -vc '^(none)$' "$OUT/public-variables.txt") matches)"
}

t_osv() {
  have osv-scanner || { status 30 osv-scanner "NOT INSTALLED"; return; }
  osv-scanner scan source -r --format json "$PROJECT" >"$OUT/osv.json" 2>"$OUT/osv.log"
  [ -s "$OUT/osv.json" ] || osv-scanner -r --format json "$PROJECT" >"$OUT/osv.json" 2>"$OUT/osv.log"
  if [ -s "$OUT/osv.json" ]; then status 30 osv-scanner "RAN"; else status 30 osv-scanner "ERROR (see osv.log)"; fi
}

t_native_audits() {
  local lock=0
  if [ -f "$PROJECT/package.json" ]; then
    if [ -f "$PROJECT/package-lock.json" ]; then lock=1
      if have npm; then (cd "$PROJECT" && npm audit --json >"$OUT/npm-audit.json" 2>"$OUT/npm-audit.log"); status 31 "npm audit" "RAN"
      else status 31 "npm audit" "NOT INSTALLED"; fi
    fi
    if [ -f "$PROJECT/pnpm-lock.yaml" ]; then lock=1
      if have pnpm; then (cd "$PROJECT" && pnpm audit --json >"$OUT/pnpm-audit.json" 2>"$OUT/pnpm-audit.log"); status 32 "pnpm audit" "RAN"
      else status 32 "pnpm audit" "NOT INSTALLED"; fi
    fi
    if [ -f "$PROJECT/yarn.lock" ]; then lock=1
      if have yarn; then (cd "$PROJECT" && { yarn npm audit --json || yarn audit --json; } >"$OUT/yarn-audit.json" 2>"$OUT/yarn-audit.log"); status 33 "yarn audit" "RAN"
      else status 33 "yarn audit" "NOT INSTALLED"; fi
    fi
    { [ -f "$PROJECT/bun.lockb" ] || [ -f "$PROJECT/bun.lock" ]; } && lock=1
    [ "$lock" = 0 ] && status 34 "JS lockfile" "MISSING (package.json without a lockfile: FAIL)"
  fi
  if ls "$PROJECT"/requirements*.txt >/dev/null 2>&1 || [ -f "$PROJECT/pyproject.toml" ]; then
    if have pip-audit; then
      if ls "$PROJECT"/requirements*.txt >/dev/null 2>&1; then
        local r
        for r in "$PROJECT"/requirements*.txt; do
          pip-audit -r "$r" --format json >"$OUT/pip-audit-$(basename "$r" .txt).json" 2>>"$OUT/pip-audit.log"
        done
      else
        (cd "$PROJECT" && pip-audit --format json >"$OUT/pip-audit.json" 2>"$OUT/pip-audit.log")
      fi
      status 35 pip-audit "RAN"
    else status 35 pip-audit "NOT INSTALLED"; fi
  fi
  if [ -f "$PROJECT/composer.json" ]; then
    [ -f "$PROJECT/composer.lock" ] || status 36 "PHP lockfile" "MISSING (composer.json without composer.lock)"
    if have composer; then (cd "$PROJECT" && composer audit --format=json >"$OUT/composer-audit.json" 2>"$OUT/composer-audit.log"); status 37 "composer audit" "RAN"
    else status 37 "composer audit" "NOT INSTALLED"; fi
  fi
}

SKILL_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LOCAL_RULES="$SKILL_DIR/rules/ubmw.yml"
SG_EXCL="--exclude node_modules --exclude vendor --exclude security-audit --exclude dist --exclude build --exclude .next"

t_semgrep_local() {
  have semgrep || { status 40 "semgrep (local rules)" "NOT INSTALLED"; return; }
  # shellcheck disable=SC2086
  semgrep scan --metrics=off --config "$LOCAL_RULES" --json -o "$OUT/semgrep-local.json" $SG_EXCL \
    "$PROJECT" >"$OUT/semgrep-local.log" 2>&1
  if [ -s "$OUT/semgrep-local.json" ]; then
    local summ
    summ="$(python3 - "$OUT/semgrep-local.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
errs = [e for e in d.get("errors", []) if e.get("level", "error") == "error"]
print(("ERROR" if errs else "OK"), len(d.get("results", [])), len(errs))
PY
)"
    set -- $summ
    if [ "$1" = "ERROR" ]; then
      status 40 "semgrep (local rules)" "ERROR ($3 semgrep errors; see semgrep-local.json; the $2 findings may be incomplete)"
    else
      status 40 "semgrep (local rules)" "RAN ($2 findings)"
    fi
  else
    status 40 "semgrep (local rules)" "ERROR (see semgrep-local.log)"
  fi
}

t_semgrep_registry() {
  have semgrep || { status 41 "semgrep (registry)" "NOT INSTALLED"; return; }
  if ! curl -s -o /dev/null --max-time 8 https://semgrep.dev/c/p/default; then
    status 41 "semgrep (registry)" "NOT VERIFIED (semgrep.dev unreachable; only the local rules were applied)"
    return
  fi
  local c="--config p/owasp-top-ten --config p/secrets --config p/default"
  local pj="$PROJECT/package.json"
  [ -f "$pj" ] && c="$c --config p/javascript --config p/typescript"
  grep -q '"next"' "$pj" 2>/dev/null && c="$c --config p/nextjs"
  grep -q '"react"' "$pj" 2>/dev/null && c="$c --config p/react"
  grep -q '"express"' "$pj" 2>/dev/null && c="$c --config p/express"
  if [ -f "$PROJECT/composer.json" ] || ls "$PROJECT"/*.php >/dev/null 2>&1; then c="$c --config p/php"; fi
  [ -f "$PROJECT/manage.py" ] && c="$c --config p/django"
  # shellcheck disable=SC2086
  semgrep scan --metrics=off $c --json -o "$OUT/semgrep.json" $SG_EXCL "$PROJECT" >"$OUT/semgrep.log" 2>&1
  if [ -s "$OUT/semgrep.json" ] && ! grep -q '"level": *"error"' "$OUT/semgrep.json"; then status 41 "semgrep (registry)" "RAN"
  elif [ -s "$OUT/semgrep.json" ]; then status 41 "semgrep (registry)" "ERROR (semgrep reported errors; see semgrep.json)"
  else status 41 "semgrep (registry)" "ERROR (see semgrep.log)"; fi
}

UPL="${UPLOAD_DIRS:-}"
if [ -z "$UPL" ]; then
  for d in uploads public/uploads wp-content/uploads storage/app/public media static/uploads; do
    [ -d "$PROJECT/$d" ] && UPL="$UPL $d"
  done
fi

t_uploads() {
  if [ -z "$UPL" ]; then
    status 50 clamscan "N/A (no upload folder detected; use UPLOAD_DIRS)"
    return
  fi
  local d
  { for d in $UPL; do
      find "$PROJECT/$d" -type f \( -iname '*.php*' -o -iname '*.phtml' -o -iname '*.phar' -o -iname '*.js' \
        -o -iname '*.html' -o -iname '*.htm' -o -iname '*.svg' -o -iname '.htaccess' -o -iname '*.sh' \
        -o -iname '*.py' -o -iname '*.exe' -o -iname '*.jsp' -o -iname '*.asp*' \) 2>/dev/null
    done; } >"$OUT/executables-in-uploads.txt"
  status 51 "executables in uploads" "RAN ($(grep -c . "$OUT/executables-in-uploads.txt" || true) suspicious)"
  if have clamscan; then
    : >"$OUT/clamscan.txt"
    for d in $UPL; do clamscan -r --infected "$PROJECT/$d" >>"$OUT/clamscan.txt" 2>&1; done
    status 50 clamscan "RAN on:$UPL"
  else
    status 50 clamscan "NOT INSTALLED (folders:$UPL)"
  fi
}

t_wordpress() {
  if [ -f "$PROJECT/wp-config.php" ] || [ -d "$PROJECT/wp-content" ]; then
    status 60 wordpress "DETECTED: read references/wordpress.md and run wpscan against staging"
  fi
}

# -------------------------------------------------------------------- run ---
TASKS="t_gitleaks t_trufflehog t_sensitive_files t_public_vars t_osv t_native_audits t_semgrep_local t_semgrep_registry t_uploads t_wordpress"
echo "Launching scanners $([ "${SERIAL:-0}" = 1 ] && echo 'serially' || echo 'in parallel')..." >&2
for t in $TASKS; do
  if [ "${SERIAL:-0}" = 1 ]; then "$t"; else "$t" & fi
done
wait

{
  echo "Project:  $PROJECT"
  echo "Output:   $OUT"
  echo "Date:     $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "Duration: $(( $(date +%s) - START )) s"
  echo ""
  cat $(ls "$ST"/* 2>/dev/null | sort) 2>/dev/null
  echo ""
  echo "Tools marked NOT INSTALLED or ERROR leave their items as NOT VERIFIED."
} >"$SUMMARY"
rm -rf "$ST"
cat "$SUMMARY"
exit 0
