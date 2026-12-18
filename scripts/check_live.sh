#!/usr/bin/env bash
# Unbreach my web - passive checks on a deployed domain.
# Usage: bash check_live.sh https://domain [output_folder]
# It only sends normal GET and HEAD requests. Use it only on domains that
# belong to the user or to clients who have authorized it.

set -u
URL="${1:-}"
case "$URL" in
  https://*|http://*) ;;
  *) echo "Usage: bash check_live.sh https://domain [output_folder]" >&2; exit 2;;
esac
URL="${URL%/}"
HOST="$(printf '%s' "$URL" | sed -E 's#^https?://##; s#/.*##; s#:.*##')"
OUT="${2:-.}"
mkdir -p "$OUT"
REPORT="$OUT/live-$HOST.txt"
: >"$REPORT"
say() { echo "$*" | tee -a "$REPORT"; }
have() { command -v "$1" >/dev/null 2>&1; }
UA="unbreach-my-web/2 (authorized audit)"

say "Domain: $HOST"
say "Date:   $(date -u +%Y-%m-%dT%H:%M:%SZ)"
say ""

HDRS="$(curl -sS -I -L --max-time 20 -A "$UA" "https://$HOST/" 2>&1)"
if [ -z "$HDRS" ] || printf '%s' "$HDRS" | grep -qi '^curl:'; then
  say "ERROR: could not connect to https://$HOST/ ($HDRS)"
  say "The live checks stay NOT VERIFIED."
  exit 1
fi
# Headers of the final response (after redirects)
FINAL="$(printf '%s\n' "$HDRS" | awk 'BEGIN{RS="\r?\n\r?\n"} NF{last=$0} END{print last}')"
printf '%s\n' "$FINAL" >"$OUT/headers-$HOST.txt"

say "== Security headers (final response) =="
check_header() {
  local name="$1" note="$2"
  local val
  val="$(printf '%s\n' "$FINAL" | grep -i "^$name:" | head -1 | cut -d: -f2- | sed 's/^ *//; s/\r$//')"
  if [ -n "$val" ]; then say "OK      $name: $val"; else say "FAIL    $name missing. $note"; fi
}
check_header "Strict-Transport-Security" "Add HSTS (max-age of at least 6 months)."
check_header "Content-Security-Policy" "Define a CSP; start in Report-Only mode if needed."
check_header "X-Content-Type-Options" "Must be nosniff."
check_header "Referrer-Policy" "strict-origin-when-cross-origin is recommended."
check_header "Permissions-Policy" "Disable APIs that are not used (camera, microphone, geolocation...)."
if printf '%s\n' "$FINAL" | grep -qi '^content-security-policy:.*frame-ancestors'; then
  say "OK      frame-ancestors in the CSP"
else
  check_header "X-Frame-Options" "No frame-ancestors or X-Frame-Options: clickjacking risk."
fi
for h in X-Powered-By Server X-AspNet-Version X-Generator; do
  v="$(printf '%s\n' "$FINAL" | grep -i "^$h:" | head -1 | cut -d: -f2- | sed 's/^ *//; s/\r$//')"
  if [ -n "$v" ] && printf '%s' "$v" | grep -qE '[0-9]'; then say "FAIL    $h reveals a version: $v"
  elif [ -n "$v" ] && [ "$h" = "X-Powered-By" ]; then say "LOW     X-Powered-By present: $v"; fi
done
printf '%s\n' "$FINAL" | grep -i '^set-cookie:' | while read -r line; do
  name="$(printf '%s' "$line" | cut -d: -f2- | cut -d= -f1 | sed 's/^ *//')"
  miss=""
  printf '%s' "$line" | grep -qi 'secure' || miss="$miss Secure"
  printf '%s' "$line" | grep -qi 'httponly' || miss="$miss HttpOnly"
  printf '%s' "$line" | grep -qi 'samesite' || miss="$miss SameSite"
  if [ -n "$miss" ]; then say "REVIEW  cookie $name missing:$miss"; else say "OK      cookie $name"; fi
done
say ""

say "== Redirects =="
code_http="$(curl -s -o /dev/null -w '%{http_code} %{redirect_url}' --max-time 15 -A "$UA" "http://$HOST/")"
case "$code_http" in
  30[1278]*https://*) say "OK      http -> https ($code_http)";;
  *) say "FAIL    http://$HOST/ does not redirect to https ($code_http)";;
esac
say ""

say "== Files that should not be reachable =="
PATHS="/.git/HEAD /.git/config /.env /.env.local /.env.production /.DS_Store /.htaccess /.htpasswd
/backup.zip /backup.tar.gz /site.zip /db.sql /dump.sql /database.sql /phpinfo.php /info.php
/server-status /server-info /wp-config.php.bak /wp-config.php~ /config.php.bak /.svn/entries
/composer.json /composer.lock /package.json /docker-compose.yml /Dockerfile /.npmrc
/web.config /debug.log /wp-content/debug.log /storage/logs/laravel.log /elmah.axd /actuator/env"
TMP="$(mktemp -d)"
probe() {  # runs in parallel; each path writes its own file
  local i="$1" p="$2" body="$TMP/b$1" c size
  c="$(curl -s -o "$body" -w '%{http_code}' --max-time 10 -A "$UA" "https://$HOST$p")"
  size=$(wc -c <"$body" 2>/dev/null || echo 0)
  if [ "$c" = "200" ] && [ "$size" -gt 0 ]; then
    # Many SPAs return index.html with 200 for any path
    if head -c 512 "$body" | grep -qi '<!doctype html\|<html'; then
      case "$p" in *.php|/server-status|/server-info|/elmah.axd) echo "REVIEW  $p -> 200 HTML ($size bytes)" >"$TMP/r$i";; esac
    else
      echo "FAIL    $p -> 200 ($size bytes)" >"$TMP/r$i"
    fi
  fi
}
i=0
for p in $PATHS; do i=$((i+1)); probe "$i" "$p" & done
wait
n=0
for k in $(seq 1 "$i"); do [ -f "$TMP/r$k" ] && { say "$(cat "$TMP/r$k")"; n=$((n+1)); }; done
[ "$n" = 0 ] && say "OK      no sensitive path responded with content"
rm -rf "$TMP"
say "(only paths that responded with content are listed; SPAs with an HTML fallback are ignored except on diagnostic paths)"
say ""

say "== Source maps =="
JS="$(curl -s --max-time 15 -A "$UA" "https://$HOST/" | grep -oE 'src="[^"]+\.js[^"]*"' | head -5 | sed 's/src="//; s/"$//')"
if [ -z "$JS" ]; then say "NOT VERIFIED (no scripts found on the home page)"; fi
for j in $JS; do
  case "$j" in http*) u="$j";; //*) u="https:$j";; /*) u="https://$HOST$j";; *) u="https://$HOST/$j";; esac
  u="${u%%\?*}"
  c="$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 -A "$UA" "$u.map")"
  if [ "$c" = "200" ]; then say "REVIEW  $u.map reachable (check that it contains no secrets or private code)"; fi
done
say ""

say "== DNS and email =="
if have dig; then
  APEX="$HOST"; case "$HOST" in www.*) APEX="${HOST#www.}";; esac
  spf="$(dig +short TXT "$APEX" | grep -i 'v=spf1')"
  [ -n "$spf" ] && say "OK      SPF: $spf" || say "FAIL    no SPF record on $APEX (if the domain sends email)"
  dm="$(dig +short TXT "_dmarc.$APEX" | grep -i 'v=dmarc1')"
  if [ -z "$dm" ]; then say "FAIL    no DMARC on _dmarc.$APEX"
  elif printf '%s' "$dm" | grep -qi 'p=none'; then say "MEDIUM  DMARC at p=none: $dm"
  else say "OK      DMARC: $dm"; fi
  caa="$(dig +short CAA "$APEX")"
  [ -n "$caa" ] && say "OK      CAA: $(echo $caa)" || say "LOW     no CAA record"
  say "INFO    DKIM: check with the provider's selector (dig TXT <selector>._domainkey.$APEX)"
  say "INFO    Subdomain takeover: check the DNS panel for CNAMEs pointing to decommissioned services"
else
  say "NOT VERIFIED: dig not installed"
fi
say ""

say "== TLS =="
if have testssl.sh; then
  testssl.sh --quiet --color 0 --severity MEDIUM "$HOST" >"$OUT/testssl-$HOST.txt" 2>&1
  say "RAN     testssl.sh (see testssl-$HOST.txt)"
elif have testssl; then
  testssl --quiet --color 0 --severity MEDIUM "$HOST" >"$OUT/testssl-$HOST.txt" 2>&1
  say "RAN     testssl (see testssl-$HOST.txt)"
else
  for v in tls1 tls1_1; do
    if echo | timeout 10 openssl s_client -connect "$HOST:443" -servername "$HOST" -$v >/dev/null 2>&1; then
      say "FAIL    accepts ${v/_/.}"
    else
      say "PARTIAL the ${v/_/.} connection failed, but it may be the local openssl; confirm with SSL Labs"
    fi
  done
  exp="$(echo | timeout 10 openssl s_client -connect "$HOST:443" -servername "$HOST" 2>/dev/null | openssl x509 -noout -enddate 2>/dev/null)"
  [ -n "$exp" ] && say "INFO    certificate $exp"
  say "PARTIAL testssl.sh not installed; complete with SSL Labs"
fi
say ""
say "Complete with Mozilla Observatory and SSL Labs for an external check."
