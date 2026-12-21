#!/bin/bash
# Isolated functional tests. No production config, system services or mail.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
if (( EUID != 0 )); then
    # Map current user to namespace root; no host root privileges.
    exec unshare -Ur bash "$PWD/test.sh"
fi
SCRIPT=$PWD/security-check.sh
"$PWD/update.sh" --help >/dev/null
# shellcheck source=/dev/null
source "$SCRIPT"
FIXTURE=$(mktemp -d)
trap 'rm -rf -- "$FIXTURE"' EXIT
(
    # shellcheck source=/dev/null
    source "$PWD/update.sh"
    printf 'same\n' > "$FIXTURE/release-file"
    cp "$FIXTURE/release-file" "$FIXTURE/installed-file"
    SOURCES=("$FIXTURE/release-file")
    TARGETS=("$FIXTURE/installed-file")
    if release_differs; then
        echo 'FAIL: identical release reported as changed'
        exit 1
    fi
    printf 'changed\n' > "$FIXTURE/release-file"
    release_differs
    TARGETS=("$FIXTURE/missing-file")
    release_differs
    version_is_older 1.2 1.2.1
    if version_is_older 1.2.1 1.2; then
        echo 'FAIL: patch release reported as downgrade'
        exit 1
    fi
)
GENERATED=$FIXTURE/generated.conf
"$PWD/configure.sh" --defaults --output "$GENERATED" >/dev/null
[[ $(stat -c %a "$GENERATED") == 600 ]]
bash -n "$GENERATED"
if "$PWD/configure.sh" --defaults --output "$GENERATED" > /dev/null 2>&1; then
    echo 'FAIL: configurator overwrote an existing file'
    exit 1
fi
DISCOVERED=$FIXTURE/discovered.conf
"$PWD/configure.sh" --discover --defaults --output "$DISCOVERED" >/dev/null 2>&1
bash -n "$DISCOVERED"
INTERACTIVE=$FIXTURE/interactive.conf
# Default interactive workflow: accept discovery and leave email empty.
printf '\n\n' | "$PWD/configure.sh" --output "$INTERACTIVE" > "$FIXTURE/wizard-output" 2>&1
cmp "$DISCOVERED" "$INTERACTIVE"
grep -Fq 'Discovery summary' "$FIXTURE/wizard-output"
grep -Fq 'Customize paths and advanced checks first?' "$FIXTURE/wizard-output"
# Discover actual directives in a temporary web server configuration tree.
WEB_FIXTURE=$FIXTURE/web-discovery
mkdir -p "$WEB_FIXTURE/etc/apache2/sites-enabled" \
    "$WEB_FIXTURE/etc/apache2/sites-available" "$WEB_FIXTURE/etc/apache/sites_enabled" \
    "$WEB_FIXTURE/etc/nginx/conf.d" "$WEB_FIXTURE/data/www/site/public/uploads" \
    "$WEB_FIXTURE/data/www/other-site" "$WEB_FIXTURE/opt/www/another-site" \
    "$WEB_FIXTURE/opt/site root" "$WEB_FIXTURE/custom/site" "$WEB_FIXTURE/inactive"
printf 'DocumentRoot "%s"\nDocumentRoot "%s"\n' \
    "$WEB_FIXTURE/data/www/site/public" "$WEB_FIXTURE/data/www/site/public" \
    > "$WEB_FIXTURE/etc/apache2/sites-available/example.conf"
ln -s ../sites-available/example.conf "$WEB_FIXTURE/etc/apache2/sites-enabled/example"
printf 'DocumentRoot "%s"\n' "$WEB_FIXTURE/inactive" \
    > "$WEB_FIXTURE/etc/apache2/sites-available/disabled.conf"
printf 'documentroot "%s"\n' "$WEB_FIXTURE/opt/site root" \
    > "$WEB_FIXTURE/etc/apache/sites_enabled/legacy.conf"
printf "root '%s';\nroot /;\nroot /nonexistent-example;\n" "$WEB_FIXTURE/custom/site" \
    > "$WEB_FIXTURE/etc/nginx/conf.d/example.conf"
(
    # shellcheck source=/dev/null
    source "$PWD/configure.sh"
    discover_web_config "$WEB_FIXTURE"
    contains "$WEB_FIXTURE/data/www/site/public" "${CONFIG_WEB_ROOTS[@]}"
    contains "$WEB_FIXTURE/opt/site root" "${CONFIG_WEB_ROOTS[@]}"
    contains "$WEB_FIXTURE/custom/site" "${CONFIG_WEB_ROOTS[@]}"
    (( ${#CONFIG_WEB_ROOTS[@]} == 3 ))
    contains "$WEB_FIXTURE/data/www/site/public/uploads" "${UPLOAD_ROOTS[@]}"
    contains "$WEB_FIXTURE/data/www/other-site" "${COMMON_WEB_ROOTS[@]}"
    contains "$WEB_FIXTURE/opt/www/another-site" "${COMMON_WEB_ROOTS[@]}"
    (( ${#WEB_ROOTS[@]} == 5 ))
    contains "$WEB_FIXTURE/etc/nginx" "${QUICK_APP_PATHS[@]}"
)
(
    # shellcheck source=/dev/null
    source "$DISCOVERED"
    (( ${#ALLOWED_SSH_IPS[@]} == 0 ))
    (( ${#ALLOWED_REMOTE_IPS[@]} == 0 ))
    (( ${#EXCLUDE_PATHS[@]} == 0 ))
)
CONFIG=$FIXTURE/security.conf
STATE=$FIXTURE/state
LOG=$FIXTURE/log
mkdir -m 700 "$STATE" "$STATE/candidates" "$LOG" "$FIXTURE/quick" "$FIXTURE/full" "$FIXTURE/web"
mkdir "$FIXTURE/web/cache" "$FIXTURE/web/uploads" "$FIXTURE/code" "$FIXTURE/apache" "$FIXTURE/vhosts"
chmod 755 "$FIXTURE/code"
printf "code fixture\n" > "$FIXTURE/code/app.php"
chmod 644 "$FIXTURE/code/app.php"
: > "$FIXTURE/established"
: > "$FIXTURE/apache/access.log"
: > "$FIXTURE/apache/error.log"
printf 'original\n' > "$FIXTURE/quick/authorized keys"
printf 'original\n' > "$FIXTURE/full/config"
printf 'ignored\n' > "$FIXTURE/web/cache/ignore.php"
printf 'safe\n' > "$FIXTURE/web/index.php"
printf 'special\n' > "$FIXTURE/full/"$'line\nbreak'
ln -s /nonexistent "$FIXTURE/full/link"
printf 'tcp LISTEN 0 128 127.0.0.1:22 0.0.0.0:*\n' > "$FIXTURE/ss"
cat > "$CONFIG" <<CONF
QUICK_PATHS=("$FIXTURE/quick")
FULL_PATHS=("$FIXTURE/full")
SUID_ROOTS=("$FIXTURE/full")
APP_PATHS=()
WEB_ROOTS=("$FIXTURE/web")
WEB_CONFIG_PATHS=()
APACHE_AUTO_LOGS=0
EXCLUDE_PATHS=("$FIXTURE/web/cache" "$FIXTURE/web/uploads")
UPLOAD_ROOTS=("$FIXTURE/web/uploads")
WEB_CODE_ROOTS=("$FIXTURE/code")
WEB_SERVICE_USERS=()
APACHE_LOG_DIRS=("$FIXTURE/apache")
APACHE_VHOST_DIRS=("$FIXTURE/vhosts")
APACHE_DEFAULT_LOG_DIR="$FIXTURE/apache"
APACHE_LOGS=("$FIXTURE/apache/access.log")
APACHE_5XX_THRESHOLD=2
CHECK_OUTBOUND=1
OUTBOUND_MODE=likely-outbound
ALLOWED_REMOTE_IPS=(192.0.2.10 2001:db8::10)

SSH_UNITS=()
GITEA_UNITS=()
CHECK_TEMP=0
CHECK_DPKG=0
CHECK_UPDATES=0
CHECK_CVE=0
CONF
chmod 600 "$CONFIG"
# Mock unstable host-dependent inventory, keep real manifest hashing,
# filesystem traversal, config, baseline, log, lock and scanning code.
ss() { if [[ $* == *established* ]]; then cat "$FIXTURE/established"; else cat "$FIXTURE/ss"; fi; }
ssh_home_paths() { :; }
processes() { :; }
accounts() { :; }
run() {
    local expected=$1 actual=0
    shift
    # Disable errexit: production script explicitly handles nonzero statuses.
    (set +e; main "$@") > "$FIXTURE/result" 2>&1 || actual=$?
    if [[ $actual != "$expected" ]]; then
        cat "$FIXTURE/result"; echo "FAIL: $* expected=$expected actual=$actual"; exit 1
    fi
}
has() { grep -Fq -- "$1" "$FIXTURE/result" || { cat "$FIXTURE/result"; echo "FAIL: expected $1"; exit 1; }; }
run 2 --quick
has 'No approved baseline'
run 0 --candidate
has 'Not approved'
id=$(awk '/^Candidate:/ {print $2}' "$FIXTURE/result")
digest=$(awk '/^SHA256:/ {print $2}' "$FIXTURE/result")
[[ ! -e $STATE/current ]]
run 0 --review "$id"
has 'quick.tsv'
run 2 --approve "$id" "$(printf '%064d' 0)"
has 'Digest mismatch'
run 0 --approve "$id" "$digest"
run 0 --status
has "Approved: $id"
run 0 --quick
run 0 --full
# 1.1 checks: incoming on known listening port and allowlisted outbound
# are not flagged in likely-outbound mode; other peers are flagged.
cat > "$FIXTURE/established" <<'SOCKETS'
0 0 127.0.0.1:22 198.51.100.1:50000 users:(("sshd",pid=10,fd=5))
0 0 192.0.2.1:50001 192.0.2.10:443 users:(("app",pid=11,fd=5))
0 0 [2001:db8::1]:50002 [2001:db8::10]:443 users:(("app",pid=11,fd=6))
SOCKETS
run 0 --quick
printf '%s\n' '0 0 192.0.2.1:50003 198.51.100.2:443 users:(("app",pid=11,fd=7))' >> "$FIXTURE/established"
# Safe test fixture: a PHP comment, never executed.
printf '%s\n' 'fake image <?php /* fixture only */ ?>' > "$FIXTURE/web/uploads/photo.jpg"
printf '%s\n' 'fixture' > "$FIXTURE/web/uploads/strange.php"
printf '%s\n' 'fixture' > "$FIXTURE/web/uploads/.user.ini"
ln -s /nonexistent "$FIXTURE/web/uploads/link"
chmod 666 "$FIXTURE/code/app.php"
cat > "$FIXTURE/apache/access.log" <<'LOGS'
192.0.2.2 - - [21/Dec/2026:12:00:00 +0000] "GET /.env HTTP/1.1" 200 44 "-" "-"
192.0.2.2 - - [21/Dec/2026:12:00:01 +0000] "GET /abc HTTP/1.1" 500 44 "-" "-"
192.0.2.2 - - [21/Dec/2026:12:00:02 +0000] "GET /abc HTTP/1.1" 503 44 "-" "-"
LOGS
cat > "$FIXTURE/vhosts/site.conf" <<VHOST
CustomLog \${APACHE_LOG_DIR}/access.log combined
ErrorLog "$FIXTURE/unmonitored.log"
VHOST
run 1 --quick
has 'Apache vhost log not in current scan'
has 'unmonitored.log'
if grep -F 'Apache vhost log not in current scan' "$FIXTURE/result" | grep -Fq 'access.log'; then echo 'FAIL: known Apache log marked unmonitored'; exit 1; fi
has 'Established TCP peer outside allowlist' 
has '198.51.100.2:443'
has 'PHP opening tag in upload content'
has 'Script-like filename in upload tree'
has 'Server/runtime control file in upload tree'
has 'Symlink in upload tree'
has 'suspicious request(s) with 2xx status'
has '2 HTTP 5xx responses'
[[ $(grep -c 'Apache log checked: .*access.log' "$FIXTURE/result") == 1 ]]
run 1 --full
has 'Immutable code writable by web account or everyone'
# Confirm a normal upload is ignored and not altered.
printf 'ordinary upload' > "$FIXTURE/web/uploads/normal.txt"
run 1 --full
if grep -Fq 'normal.txt' "$FIXTURE/result"; then echo 'FAIL: normal upload flagged'; exit 1; fi
# Changes with spaces/newline, exclusions, symlinks, new port, SUID and webshell.
printf 'changed\n' > "$FIXTURE/quick/authorized keys"
printf 'changed\n' > "$FIXTURE/web/cache/ignore.php"
printf 'tcp LISTEN 0 128 0.0.0.0:4444 0.0.0.0:*\n' >> "$FIXTURE/ss"
printf 'fixture only\n' > "$FIXTURE/full/setuid"
chmod 4755 "$FIXTURE/full/setuid"
# A string for regex testing only, not executed or made executable.
printf '%s\n' '<?php /* eval(base64_decode( */ ?>' > "$FIXTURE/web/suspect.php"
run 1 --quick
has 'quick.tsv differs'
has 'ports.tsv differs'
run 1 --full
has 'privileged.tsv differs'
has 'Possible PHP webshell pattern'
[[ -f $FIXTURE/web/suspect.php && -f $FIXTURE/full/setuid ]]
if grep -Fq 'ignore.php' "$FIXTURE/result"; then echo 'FAIL: exclusion'; exit 1; fi
# Candidate review must show differences but cannot implicitly approve.
run 0 --candidate
newid=$(awk '/^Candidate:/ {print $2}' "$FIXTURE/result")
newdigest=$(awk '/^SHA256:/ {print $2}' "$FIXTURE/result")
run 0 --review "$newid"
has 'quick.tsv differs'
run 0 --status
has "Approved: $id"
# Verify candidate tampering is refused.
printf 'tamper\n' >> "$STATE/candidates/$newid/ports.tsv"
run 2 --approve "$newid" "$newdigest"
has 'Digest mismatch'
# Verify approved baseline alteration surfaces an error.
printf 'tamper\n' >> "$STATE/candidates/$id/ports.tsv"
run 2 --quick
has 'Approved baseline invalid'
# An incomplete inventory should never result in a candidate.
ss() { return 1; }
run 2 --candidate
has 'Incomplete candidate'
# Insecure config rejected.
chmod 666 "$CONFIG"
run 2 --quick
has 'Missing or insecure configuration'
echo 'PASS: baseline, socket allowlist, Apache vhost discovery/status, upload content/name/control/symlink, immutable code permissions, SUID, exclusion, tamper and failure tests'
