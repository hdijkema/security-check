#!/bin/bash
# security-check 1.2.1 -- local, read-only-oriented Linux intrusion detection.
#
# Purpose
#   Compare security-relevant filesystem, account and listening-port state with
#   a manually approved baseline, and supplement that comparison with bounded
#   heuristic checks of processes, logs, uploads and package metadata.
#
# Trust model
#   Run as root on Debian-family systems. The configuration is sourced as Bash,
#   so it must be a regular, root-owned file that is not group/world-writable.
#   Candidates are never trusted automatically: an operator must review a
#   candidate and approve its exact SHA-256 digest. Local results are not
#   trustworthy after a root compromise; preserve and verify them externally.
#
# Side effects
#   This script does not quarantine files, stop processes, change firewall or
#   application settings, or remediate findings. It only creates private state,
#   temporary files, candidate baselines, an audit log and optional mail state.
#
# Main flow
#   read_config -> snapshot -> compare with approved candidate -> heuristics
#   -> report/log -> optional notification. See README.md for installation,
#   operation, limitations and the precise meaning of the exit statuses.
set -u
set -o pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
umask 077

# Fixed installation paths. Tests override these after sourcing this file.
VERSION=1.2.1
CONFIG=/etc/security-check/security.conf
STATE=/var/lib/security-check
LOG=/var/log/security-check
WARN=0
ERROR=0
MODE=
WORK=
REPORT=
HOST_ID=
BASELINE=
# Configuration defaults. The config is trusted root-owned Bash.
QUICK_PATHS=(/etc/passwd /etc/group /etc/shadow /etc/gshadow /etc/sudoers /etc/sudoers.d /etc/ssh /etc/pam.d /etc/ld.so.preload /etc/ld.so.conf.d /etc/crontab /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /var/spool/cron /var/spool/at /etc/systemd/system /etc/systemd/user /run/systemd/system /etc/systemd/system-generators /etc/init.d /etc/rc.local /root/.ssh /etc/anacrontab /etc/profile /etc/profile.d /etc/bash.bashrc /etc/apt/apt.conf.d /etc/udev/rules.d /etc/systemd/user-generators)
FULL_PATHS=(/etc /usr/local/bin /usr/local/sbin /usr/local/lib /usr/lib/systemd/system /usr/lib/systemd/system-generators /boot)
APP_PATHS=()
QUICK_APP_PATHS=()
WEB_CONFIG_PATHS=(/etc/apache2 /etc/php)
WEB_CODE_ROOTS=()
WEB_SERVICE_USERS=(www-data)
UPLOAD_ROOTS=()
UPLOAD_EXCLUDE_PATHS=()
UPLOAD_QUICK=1
UPLOAD_LOOKBACK_MIN=30
UPLOAD_SAMPLE_BYTES=65536
SUID_ROOTS=(/)
WEB_ROOTS=()
EXCLUDE_PATHS=()
ALLOWED_UID0=(root)
ALLOWED_SSH_IPS=()
ALLOWED_REMOTE_IPS=()
APACHE_LOGS=()
APACHE_LOG_DIRS=()
APACHE_VHOST_DIRS=()
APACHE_DEFAULT_LOG_DIR=/var/log/apache2
APACHE_AUTO_LOGS=1
APACHE_5XX_THRESHOLD=50
GITEA_LOGS=()
GITEA_UNITS=(gitea.service)
SSH_UNITS=(ssh.service sshd.service)
SSH_LOOKBACK_MIN=20
FULL_LOOKBACK_MIN=1500
SSH_FAIL_THRESHOLD=20
LOG_TAIL_LINES=2000
WEB_MAX_BYTES=2097152
SCAN_TIMEOUT=1800
MAIL_TO=
MAIL_REPEAT=0
CHECK_DPKG=1
CHECK_UPDATES=1
APT_MAX_INDEX_AGE_HOURS=48
UPDATE_MAX_LINES=200
CHECK_CVE=0
CVE_BACKEND=auto
CVE_TIMEOUT=300
CVE_MAX_LINES=500
CHECK_TEMP=1
CHECK_OUTBOUND=0
OUTBOUND_MODE=all

# ---------------------------------------------------------------------------
# Output, validation and configuration
# ---------------------------------------------------------------------------

say() { printf '%s\n' "$*"; }
note() { say "INFO  $*"; }
warn() { WARN=$((WARN+1)); say "WARN  $*"; }
err() { ERROR=$((ERROR+1)); say "ERROR $*"; }
die() { say "ERROR $*" >&2; exit 2; }
quote() { printf '%q' "$1"; }
contains() { local needle=$1 item; shift; for item; do [[ $needle == "$item" ]] && return 0; done; return 1; }
trusted() {
    local f=$1 own mode
    [[ -f $f && ! -L $f ]] || return 1
    read -r own mode < <(stat -c '%u %a' -- "$f") || return 1
    [[ $own == 0 && $mode =~ ^[0-7]+$ ]] && (( (8#$mode & 022) == 0 ))
}
private_dir() {
    local d=$1 mode own
    [[ -d $d && ! -L $d ]] || return 1
    read -r own mode < <(stat -c '%u %a' -- "$d") || return 1
    [[ $own == 0 && $mode == 700 ]]
}
read_config() {
    local v p
    trusted "$CONFIG" || die "Missing or insecure configuration: $CONFIG"
    # shellcheck source=/dev/null
    CONFIG_HASH=$(sha256sum < "$CONFIG") || die "Cannot hash configuration"
    source "$CONFIG" || die "Configuration failed"
    for v in SSH_LOOKBACK_MIN FULL_LOOKBACK_MIN SSH_FAIL_THRESHOLD LOG_TAIL_LINES WEB_MAX_BYTES SCAN_TIMEOUT UPLOAD_LOOKBACK_MIN UPLOAD_SAMPLE_BYTES APACHE_5XX_THRESHOLD APT_MAX_INDEX_AGE_HOURS UPDATE_MAX_LINES CVE_TIMEOUT CVE_MAX_LINES; do
        [[ ${!v} =~ ^[1-9][0-9]{0,8}$ ]] || die "Invalid numeric setting: $v"
    done
    for v in MAIL_REPEAT CHECK_DPKG CHECK_UPDATES CHECK_CVE CHECK_TEMP CHECK_OUTBOUND APACHE_AUTO_LOGS UPLOAD_QUICK; do
        [[ ${!v} == 0 || ${!v} == 1 ]] || die "Invalid switch: $v"
    done
    [[ $OUTBOUND_MODE == all || $OUTBOUND_MODE == likely-outbound ]] || die "Invalid OUTBOUND_MODE"
    [[ $CVE_BACKEND == auto || $CVE_BACKEND == debsecan || $CVE_BACKEND == ubuntu-pro ]] || die "Invalid CVE_BACKEND"
    for p in "${QUICK_PATHS[@]}" "${FULL_PATHS[@]}" "${APP_PATHS[@]}" "${WEB_ROOTS[@]}" "${APACHE_LOGS[@]}" "${GITEA_LOGS[@]}" "${QUICK_APP_PATHS[@]}" "${WEB_CONFIG_PATHS[@]}" "${WEB_CODE_ROOTS[@]}" "${UPLOAD_ROOTS[@]}" "${APACHE_LOG_DIRS[@]}" "${APACHE_VHOST_DIRS[@]}" "$APACHE_DEFAULT_LOG_DIR"; do
        [[ $p == /* && $p != / ]] || die "Path must be absolute and not /: $p"
    done
    for p in "${SUID_ROOTS[@]}"; do [[ $p == /* ]] || die "Invalid SUID root: $p"; done
    [[ -z $MAIL_TO || $MAIL_TO =~ ^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+$ ]] || die "MAIL_TO must be one email address"
}

# ---------------------------------------------------------------------------
# Snapshot and baseline primitives
# ---------------------------------------------------------------------------

# Every manifest line is stable and has an escaped pathname. Only hashes,
# link targets and metadata are retained, never file contents.
record() {
    local p=$1 meta hash target before after
    meta=$(stat -c '%F|%a|%u|%g' -- "$p") || return 1
    if [[ -L $p ]]; then
        target=$(readlink -z -- "$p" | sha256sum) || return 1
        hash=${target%% *}
    elif [[ -f $p ]]; then
        before=$(stat -c "%s|%y|%z|%i" -- "$p") || return 1
        hash=$(sha256sum < "$p") || return 1
        after=$(stat -c "%s|%y|%z|%i" -- "$p") || return 1
        [[ $before == "$after" ]] || return 1
        hash=${hash%% *}
    else
        hash=-
    fi
    printf '%q\t%s\t%s\n' "$p" "$meta" "$hash"
}
# GNU find -P, one filesystem per configured root; exclusions prune traversal.
walk() {
    local root=$1 out=$2 p
    local -a filters=()
    for p in "${EXCLUDE_PATHS[@]}"; do
        (( ${#filters[@]} )) && filters+=(-o)
        filters+=(-path "$p")
    done
    if (( ${#filters[@]} )); then
        timeout "$SCAN_TIMEOUT" find -P "$root" -xdev \( "${filters[@]}" \) -prune -o -print0 > "$out"
    else
        timeout "$SCAN_TIMEOUT" find -P "$root" -xdev -print0 > "$out"
    fi
}
manifest() {
    local out=$1 root p bad=0
    shift
    : > "$out.raw" || { err "Cannot create manifest"; return 1; }
    for root; do
        if [[ ! -e $root && ! -L $root ]]; then
            printf '%q\tMISSING\t-\n' "$root" >> "$out.raw" || { err "Cannot write manifest"; return 1; }
            continue
        fi
        if ! walk "$root" "$WORK/paths"; then err "Incomplete traversal: $(quote "$root")"; bad=1; continue; fi
        while IFS= read -r -d '' p; do
            if ! record "$p" >> "$out.raw"; then
                err "Cannot record: $(quote "$p")"; bad=1
            fi
        done < "$WORK/paths"
    done
    sort -u "$out.raw" > "$out" || { err "Cannot sort manifest"; return 1; }
    (( bad == 0 ))
}
ssh_home_paths() {
    local name x uid gid desc home shell
    while IFS=: read -r name x uid gid desc home shell; do
        [[ $home == /* && $home != / ]] || continue
        # Include missing files as well, so creation is detectable.
        printf '%s\0' "$home/.ssh/authorized_keys" "$home/.ssh/authorized_keys2" "$home/.ssh/rc" "$home/.config/systemd/user"
        case "$shell" in */bash|*/sh|*/dash|*/zsh|*/fish|*/ksh)
            printf '%s\0' "$home/.profile" "$home/.bashrc" "$home/.bash_profile" "$home/.zshrc" "$home/.config/autostart"
        esac
    done < /etc/passwd
}
ports() {
    local out=$1
    if ! ss -H -lntu > "$WORK/ss"; then err "ss listening sockets failed"; return 1; fi
    # Drop queues, peer addresses and volatile PIDs; preserve protocol and bind.
    awk '{print $1 "\t" $5}' "$WORK/ss" | sort -u > "$out" || { err "Socket inventory failed"; return 1; }
}
snapshot() {
    local dest=$1 type=$2
    local -a homes=()
    mkdir -p -- "$dest" || { err "Cannot create snapshot"; return 1; }
    mapfile -d '' -t homes < <(ssh_home_paths)
    manifest "$dest/quick.tsv" "${QUICK_PATHS[@]}" "${homes[@]}" "${WEB_CONFIG_PATHS[@]}" "${QUICK_APP_PATHS[@]}"
    ports "$dest/ports.tsv"
    if ! { awk -F: '{printf "USER\t%s\t%s\t%s\t%s\t%s\n",$1,$3,$4,$6,$7}' /etc/passwd &&
           awk -F: '{printf "GROUP\t%s\t%s\t%s\n",$1,$3,$4}' /etc/group; } | sort -u > "$dest/accounts.tsv"; then
        err "Account inventory failed"
    fi
    if [[ $type == full ]]; then
        manifest "$dest/full.tsv" "${FULL_PATHS[@]}" "${APP_PATHS[@]}" "${WEB_ROOTS[@]}" "${WEB_CODE_ROOTS[@]}"
        # Privileged files on the root filesystem and explicitly configured
        # filesystems (not followed across other mountpoints).
        local r p meta
        : > "$dest/privileged.tsv.raw" || { err "Cannot create privileged inventory"; return 1; }
        for r in "${SUID_ROOTS[@]}"; do
            [[ -d $r && ! -L $r ]] || { err "Invalid SUID scan root: $(quote "$r")"; continue; }
            if ! timeout "$SCAN_TIMEOUT" find -P "$r" -xdev -type f -perm /6000 -print0 > "$WORK/suid"; then
                err "Incomplete SUID/SGID search: $(quote "$r")"; continue
            fi
            while IFS= read -r -d '' p; do
                meta=$(stat -c '%a|%u|%g' -- "$p") || { err "Cannot stat privileged file: $(quote "$p")"; continue; }
                printf '%q\t%s\n' "$p" "$meta" >> "$dest/privileged.tsv.raw" || { err "Cannot write privileged inventory"; return 1; }
            done < "$WORK/suid"
        done
        sort -u "$dest/privileged.tsv.raw" > "$dest/privileged.tsv" || err "Cannot sort privileged inventory"
    fi
    printf '%s\n' "$HOST_ID" > "$dest/host" || err "Cannot record host"
    sha256sum < "$CONFIG" > "$dest/config.sha256" || err "Cannot record configuration digest"
    [[ $(cat "$dest/config.sha256") == "$CONFIG_HASH" ]] || err "Configuration changed during scan"
    # No intermediate files in candidate/snapshot bundles.
    local raw
    for raw in "$dest"/*.raw; do [[ -f $raw ]] && rm -- "$raw"; done
    return 0
}
compare() {
    local old=$1 new=$2 name=$3 rc
    if [[ ! -f $old || ! -f $new ]]; then err "Missing manifest $name"; return; fi
    diff -u --label "approved/$name" --label "current/$name" "$old" "$new" > "$WORK/diff"
    rc=$?
    case $rc in
        0) note "$name unchanged";;
        1) warn "$name differs (added +, removed -)"; cat "$WORK/diff";;
        *) err "Comparison failed: $name";;
    esac
}
candidate_digest() {
    local d=$1 f
    (
        cd -- "$d" || exit 1
        for f in host config.sha256 quick.tsv ports.tsv accounts.tsv full.tsv privileged.tsv; do
            [[ -f $f && ! -L $f ]] || exit 1
            sha256sum -- "$f" || exit 1
        done
    ) | sha256sum | awk '{print $1}'
}
valid_id() { [[ $1 =~ ^[0-9]{8}T[0-9]{6}Z-[a-zA-Z0-9]+$ ]]; }
get_baseline() {
    BASELINE=
    [[ -e $STATE/current || -L $STATE/current ]] || return 0
    [[ -f $STATE/current && ! -L $STATE/current ]] || return 1
    local id approved extra
    read -r id approved extra < "$STATE/current" || return 1
    valid_id "$id" && [[ $approved =~ ^[a-f0-9]{64}$ && -z $extra ]] || return 1
    BASELINE=$STATE/candidates/$id
    private_dir "$BASELINE" || return 1
    [[ $(cat "$BASELINE/host") == "$HOST_ID" ]] || return 1
    local digest
    digest=$(candidate_digest "$BASELINE") || return 1
    [[ $digest == "$approved" ]]
}

# ---------------------------------------------------------------------------
# Live host and log heuristics
#
# These checks produce leads, not proof of compromise. A warning can be caused
# by legitimate administration or traffic; absence of warnings proves nothing.
# ---------------------------------------------------------------------------

processes() {
    local p exe
    for p in /proc/[0-9]*/exe; do
        exe=$(readlink -- "$p" 2>/dev/null) || continue
        case "$exe" in
            /tmp/*|/var/tmp/*|/dev/shm/*|/memfd:*|memfd:*)
                warn "Process ${p#/proc/}: unusual executable $(quote "$exe")";;
            *' (deleted)')
                warn "Process ${p#/proc/}: deleted executable $(quote "$exe") (also possible after updates)";;
        esac
    done
    if (( CHECK_TEMP )); then
        local r
        for r in /tmp /var/tmp /dev/shm; do
            [[ -d $r ]] || continue
            if ! timeout "$SCAN_TIMEOUT" find -P "$r" -xdev -type f -perm /111 -print0 > "$WORK/temp"; then err "Incomplete temporary-file scan: $r"; continue; fi
            while IFS= read -r -d '' p; do
                local ex skip=0
                for ex in "${EXCLUDE_PATHS[@]}"; do [[ $p == $ex ]] && skip=1; done
                (( skip )) || warn "Executable in temporary location: $(quote "$p")"
            done < "$WORK/temp"
        done
    fi
}
accounts() {
    local user
    while IFS= read -r user; do
        contains "$user" "${ALLOWED_UID0[@]}" || warn "Unexpected UID 0 account: $(quote "$user")"
    done < <(awk -F: '$3 == 0 {print $1}' /etc/passwd)
    if [[ -e /etc/ld.so.preload ]]; then warn "/etc/ld.so.preload exists; review legitimate preload configuration"; fi
}
ssh_logs() {
    local -a args=()
    local unit count ip user line
    for unit in "${SSH_UNITS[@]}"; do args+=(-u "$unit"); done
    (( ${#args[@]} )) || { note "SSH journal scan disabled"; return; }
    if ! journalctl --since "$SSH_LOOKBACK_MIN minutes ago" --no-pager -q -o cat "${args[@]}" > "$WORK/ssh"; then
        err "Cannot read SSH journal"; return
    fi
    [[ -s $WORK/ssh ]] || note "No SSH journal entries in lookback; verify logging if unexpected"
    count=$(grep -Eic 'Failed password|Invalid user|authentication failure|Failed publickey' "$WORK/ssh")
    note "SSH failure-related messages in last $SSH_LOOKBACK_MIN minutes: $count"
    if (( count >= SSH_FAIL_THRESHOLD )); then warn "SSH failure-message threshold reached: $count"; fi
    while IFS= read -r line; do
        if [[ $line =~ Accepted[[:space:]]+[^[:space:]]+[[:space:]]+for[[:space:]]+([^[:space:]]+)[[:space:]]+from[[:space:]]+([^[:space:]]+) ]]; then
            user=${BASH_REMATCH[1]}; ip=${BASH_REMATCH[2]}
            if [[ $user == root ]] || { (( ${#ALLOWED_SSH_IPS[@]} )) && ! contains "$ip" "${ALLOWED_SSH_IPS[@]}"; }; then
                warn "SSH accepted login: user=$(quote "$user") ip=$(quote "$ip")"
            else
                note "SSH accepted login: user=$(quote "$user") ip=$(quote "$ip")"
            fi
        fi
    done < "$WORK/ssh"
}
# Socket inventory is a momentary observation, not an actual flow direction.
# A local port also listening is conservatively considered likely inbound.
outbound() {
    (( CHECK_OUTBOUND )) || return 0
    local peer ip local_ep local_port process row
    local -a listeners=()
    if [[ $OUTBOUND_MODE == likely-outbound ]]; then
        [[ -f $WORK/current/ports.tsv ]] || { err "No listening inventory for outbound classification"; return; }
        mapfile -t listeners < <(awk '$1 == "tcp" { sub(/^.*:/,"",$2); print $2 }' "$WORK/current/ports.tsv" | sort -u)
    fi
    if ! ss -H -ntp state established > "$WORK/out"; then err "Established TCP inventory failed"; return; fi
    # state filter usually omits the State field; accept optional ESTAB prefix.
    while IFS= read -r row; do
        [[ -n $row ]] || continue
        if [[ $row == ESTAB* ]]; then row=${row#ESTAB}; fi
        read -r _ _ local_ep peer process <<< "$row"
        if [[ ! ${local_ep:-} =~ :[0-9]+$ || ! ${peer:-} =~ :[0-9]+$ ]]; then
            err "Unrecognized established TCP socket output"; continue
        fi
        local_port=${local_ep##*:}
        if [[ $OUTBOUND_MODE == likely-outbound ]] && contains "$local_port" "${listeners[@]}"; then continue; fi
        ip=${peer%:*}; ip=${ip#\[}; ip=${ip%\]}
        case "$ip" in 127.*|::1|::ffff:127.*) continue;; esac
        contains "$ip" "${ALLOWED_REMOTE_IPS[@]}" || warn "Established TCP peer outside allowlist ($OUTBOUND_MODE; direction heuristic): $(quote "$peer") local=$(quote "$local_ep") process=$(quote "${process:-unknown}")"
    done < "$WORK/out"
}
# Log scanners inspect bounded tails and report counts only. Raw, potentially
# attacker-controlled log lines are neither printed nor evaluated as shell.
# Counts are heuristic.
log_matches() {
    local file=$1 label=$2 regex=$3 n rc
    if [[ ! -f $file ]]; then err "$label log unavailable: $(quote "$file")"; return; fi
    if ! tail -n "$LOG_TAIL_LINES" -- "$file" > "$WORK/logtail"; then err "Cannot read $label log: $(quote "$file")"; return; fi
    n=$(grep -Eic -- "$regex" "$WORK/logtail"); rc=$?
    (( rc <= 1 )) || { err "$label pattern scan failed"; return; }
    if (( n )); then warn "$label: $n matching lines in last $LOG_TAIL_LINES lines of $(quote "$file")"; else note "$label: no pattern matches in $(quote "$file")"; fi
}
# Static coverage advisory for explicitly declared vhost log directives.
# No Apache config is executed or loaded; arbitrary log paths are not
# opened on the basis of config text alone.
apache_vhost_coverage() {
    local r p cfg line declared
    local -a dirs=("${APACHE_VHOST_DIRS[@]}") monitored=("$@") reviewed=()
    local directive='^[[:space:]]*([Cc][Uu][Ss][Tt][Oo][Mm][Ll][Oo][Gg]|[Ee][Rr][Rr][Oo][Rr][Ll][Oo][Gg]|[Tt][Rr][Aa][Nn][Ss][Ff][Ee][Rr][Ll][Oo][Gg])[[:space:]]+("([^"]*)"|([^[:space:]]+))'
    if (( APACHE_AUTO_LOGS )) && [[ -d /etc/apache2/sites-enabled ]]; then dirs+=(/etc/apache2/sites-enabled); fi
    for r in "${dirs[@]}"; do
        [[ -d $r && ! -L $r ]] || { err "Apache vhost config directory unavailable or symlink: $(quote "$r")"; continue; }
        if ! timeout "$SCAN_TIMEOUT" find -P "$r" -maxdepth 1 \( -type f -o -type l \) -name '*.conf' -print0 > "$WORK/vhosts"; then
            err "Incomplete Apache vhost config discovery: $(quote "$r")"; continue
        fi
        while IFS= read -r -d '' p; do
            cfg=$(readlink -f -- "$p") || { err "Unresolved Apache vhost config: $(quote "$p")"; continue; }
            contains "$cfg" "${reviewed[@]}" && continue
            reviewed+=("$cfg")
            trusted "$cfg" || { err "Untrusted/unreadable Apache vhost config: $(quote "$p")"; continue; }
            while IFS= read -r line || [[ -n $line ]]; do
                [[ $line =~ $directive ]] || continue
                declared=${BASH_REMATCH[3]:-${BASH_REMATCH[4]}}
                case "$declared" in
                    '${APACHE_LOG_DIR}'/*) declared="$APACHE_DEFAULT_LOG_DIR/${declared#*/}";;
                esac
                if [[ $declared == /* && $declared != *'$'* ]]; then
                    contains "$declared" "${monitored[@]}" || warn "Apache vhost log not in current scan: $(quote "$declared") config=$(quote "$p")"
                else
                    # Piped log commands or variable expansions might contain
                    # secrets; do not print their arguments.
                    note "Apache vhost log directive requires manual coverage check (relative/piped/variable/syslog): $(quote "$p")"
                fi
            done < "$cfg"
        done < "$WORK/vhosts"
    done
}

apache_logs() {
    local p r n rc hit metrics
    local -a dirs=("${APACHE_LOG_DIRS[@]}") logs=("${APACHE_LOGS[@]}") seen=() scanned=()
    local pattern='(/\.env|/\.git/|/wp-admin/|/wp-login\.php|/vendor/phpunit/|/etc/passwd|%2e%2e|\.\./|%252e%252e|/cgi-bin/|/shell\.php|/cmd\.php|%00|/\.htaccess|/\.user\.ini)'
    if (( APACHE_AUTO_LOGS )) && [[ -d /var/log/apache2 ]]; then dirs+=(/var/log/apache2); fi
    for r in "${dirs[@]}"; do
        [[ -d $r && ! -L $r ]] || { err "Apache log directory unavailable or symlink: $(quote "$r")"; continue; }
        if ! timeout "$SCAN_TIMEOUT" find -P "$r" -xdev -type f \( -name '*.log' -o -name '*_log' -o -name '*access*' -o -name '*error*' \) ! -name '*.gz' ! -name '*.xz' ! -name '*.zst' ! -name '*.bz2' ! -name '*.[0-9]*' -print0 > "$WORK/apache-files"; then
            err "Incomplete Apache log discovery: $(quote "$r")"; continue
        fi
        while IFS= read -r -d '' p; do logs+=("$p"); done < "$WORK/apache-files"
    done
    for p in "${logs[@]}"; do
        contains "$p" "${seen[@]}" && continue
        seen+=("$p")
        [[ -f $p && ! -L $p ]] || { err "Apache log unavailable or symlink: $(quote "$p")"; continue; }
        if ! timeout "$SCAN_TIMEOUT" tail -n "$LOG_TAIL_LINES" -- "$p" > "$WORK/apache-tail"; then err "Cannot read Apache log: $(quote "$p")"; continue; fi
        n=$(grep -Eic -- "$pattern" "$WORK/apache-tail"); rc=$?
        if (( rc > 1 )); then err "Apache pattern scan failed: $(quote "$p")"; elif (( n )); then warn "Apache: $n probe-pattern lines in $(quote "$p")"; fi
        # Apache common/combined format only. Match on the request field
        # and the response status immediately after its closing quote.
        if ! metrics=$(awk -F '"' -v pat="$pattern" '
            NF >= 3 && $1 ~ /\[[^]]+\][[:space:]]*$/ && $2 ~ /^[A-Z]+[[:space:]]/ {
                x=$3; sub(/^[[:space:]]+/,"",x); split(x,a,/[[:space:]]+/)
                if (a[1] ~ /^5[0-9][0-9]$/) failures++
                if (a[1] ~ /^2[0-9][0-9]$/ && tolower($2) ~ pat) successes++
            } END {print failures+0,successes+0}' "$WORK/apache-tail"); then err "Apache status scan failed: $(quote "$p")"; continue; fi
        read -r n hit <<< "$metrics"
        if (( hit )); then warn "Apache: $hit suspicious request(s) with 2xx status (not proof of exploitation): $(quote "$p")"; fi
        if (( n >= APACHE_5XX_THRESHOLD )); then warn "Apache: $n HTTP 5xx responses in log tail: $(quote "$p")"; fi
        scanned+=("$p")
        note "Apache log checked: $(quote "$p")"
    done
    (( ${#seen[@]} )) || note "No Apache logs configured/discovered"
    apache_vhost_coverage "${scanned[@]}"
}
application_logs() {
    local p u n rc
    local gitea_pattern='(authentication fail|invalid credentials|failed login|invalid token|unauthorized|permission denied|new administrator|admin.*(creat|delet|chang)|hook.*(error|fail))'
    apache_logs
    for p in "${GITEA_LOGS[@]}"; do log_matches "$p" Gitea "$gitea_pattern"; done
    for u in "${GITEA_UNITS[@]}"; do
        if ! journalctl -q --no-pager --since "$SSH_LOOKBACK_MIN minutes ago" -o cat -u "$u" > "$WORK/gitea"; then err "Cannot read $u journal"; continue; fi
        n=$(grep -Eic -- "$gitea_pattern" "$WORK/gitea"); rc=$?
        if (( rc > 1 )); then err "Cannot scan $u journal"; elif (( n )); then warn "$u: $n suspicious/authentication-related journal messages"; fi
    done
}
webshells() {
    local r p size rc skipped=0
    local re='(eval|assert)[[:space:]]*\([[:space:]]*(base64_decode|gzinflate|gzuncompress|str_rot13)[[:space:]]*\(|(system|shell_exec|passthru|exec|popen|proc_open|eval|assert)[[:space:]]*\([[:space:]]*\$_(GET|POST|REQUEST|COOKIE)|\$_(GET|POST|REQUEST|COOKIE)[[:space:]]*\[[^]]+\][[:space:]]*\('
    for r in "${WEB_ROOTS[@]}"; do
        [[ -d $r && ! -L $r ]] || { err "Web root unavailable or symlink: $(quote "$r")"; continue; }
        if ! walk "$r" "$WORK/webpaths"; then err "Incomplete web scan: $(quote "$r")"; continue; fi
        while IFS= read -r -d '' p; do
            [[ -f $p && ! -L $p ]] || continue
            case "${p,,}" in *.php|*.php[0-9]|*.phtml|*.phar|*.inc|*.php.*|*.pht) ;; *) continue;; esac
            size=$(stat -c %s -- "$p") || { err "Cannot stat web file: $(quote "$p")"; continue; }
            if (( size > WEB_MAX_BYTES )); then skipped=$((skipped+1)); continue; fi
            grep -Eaiq -- "$re" "$p"; rc=$?
            case $rc in 0) warn "Possible PHP webshell pattern: $(quote "$p")";; 1) ;; *) err "Cannot scan web file: $(quote "$p")";; esac
        done < "$WORK/webpaths"
    done
    (( skipped == 0 )) || note "PHP scan skipped $skipped files exceeding WEB_MAX_BYTES"
    (( ${#WEB_ROOTS[@]} )) || note "No PHP web roots configured"
}
# Dedicated upload scan, independent of manifest/web-root exclusions.
# A regular upload is never executed; only a bounded prefix is inspected.
upload_scan() {
    local type=$1 r p mode mtime ctime rc now
    local -a EXCLUDE_PATHS=("${UPLOAD_EXCLUDE_PATHS[@]}")
    if [[ $type == quick ]] && (( ! UPLOAD_QUICK )); then return 0; fi
    for r in "${UPLOAD_ROOTS[@]}"; do
        [[ -d $r && ! -L $r ]] || { err "Upload root unavailable or symlink: $(quote "$r")"; continue; }
        if ! walk "$r" "$WORK/uploadpaths"; then err "Incomplete upload scan: $(quote "$r")"; continue; fi
        now=$(date +%s)
        while IFS= read -r -d '' p; do
            if [[ -L $p ]]; then
                warn "Symlink in upload tree: $(quote "$p")"
                continue
            fi
            [[ -f $p ]] || continue
            if ! read -r mode mtime ctime < <(stat -c '%a %Y %Z' -- "$p"); then err "Cannot stat upload: $(quote "$p")"; continue; fi
            if [[ $type == quick ]] && (( now - mtime > UPLOAD_LOOKBACK_MIN * 60 && now - ctime > UPLOAD_LOOKBACK_MIN * 60 )); then continue; fi
            case "${p,,}" in
                *.php|*.php[0-9]*|*.php.*|*.phtml|*.phar|*.pht|*.cgi|*.pl|*.py|*.sh|*.jsp|*.aspx|*.asp|*.shtml|*.fcgi)
                    warn "Script-like filename in upload tree: $(quote "$p")";;
                */.htaccess|*/.user.ini|*/php.ini|*/web.config)
                    warn "Server/runtime control file in upload tree: $(quote "$p")";;
            esac
            if (( 8#$mode & 0111 )); then warn "Executable permission in upload tree: $(quote "$p")"; fi
            if ! timeout "$SCAN_TIMEOUT" head -c "$UPLOAD_SAMPLE_BYTES" -- "$p" > "$WORK/upload-prefix"; then err "Cannot inspect upload prefix: $(quote "$p")"; continue; fi
            grep -Eaiq '<[?](php([[:space:]]|$)|=)' "$WORK/upload-prefix"; rc=$?
            case $rc in
                0) warn "PHP opening tag in upload content (any extension): $(quote "$p")";;
                1) ;;
                *) err "Upload content scan failed: $(quote "$p")";;
            esac
        done < "$WORK/uploadpaths"
        note "Upload tree checked ($type): $(quote "$r")"
    done
    (( ${#UPLOAD_ROOTS[@]} )) || note "No upload roots configured"
}
# Immutable production code should not be writable by the web/PHP worker.
# Evaluate ordinary Unix mode bits, not ACL or effective container privileges.
web_code_permissions() {
    local r p mode uid gid user ids id writable
    local -a uids=() gids=() group_ids=()
    (( ${#WEB_CODE_ROOTS[@]} )) || return 0
    for user in "${WEB_SERVICE_USERS[@]}"; do
        if ! id=$(id -u -- "$user") || ! ids=$(id -G -- "$user"); then err "Unknown web service account: $(quote "$user")"; continue; fi
        uids+=("$id")
        read -r -a group_ids <<< "$ids"
        gids+=("${group_ids[@]}")
    done
    for r in "${WEB_CODE_ROOTS[@]}"; do
        [[ -d $r && ! -L $r ]] || { err "Immutable code root unavailable or symlink: $(quote "$r")"; continue; }
        if ! walk "$r" "$WORK/codepaths"; then err "Incomplete code permissions scan: $(quote "$r")"; continue; fi
        while IFS= read -r -d '' p; do
            [[ ! -L $p && ( -f $p || -d $p ) ]] || continue
            if ! read -r mode uid gid < <(stat -c '%a %u %g' -- "$p"); then err "Cannot inspect code permissions: $(quote "$p")"; continue; fi
            writable=0
            if (( 8#$mode & 0002 )); then writable=1
            elif (( 8#$mode & 0200 )) && contains "$uid" "${uids[@]}"; then writable=1
            elif (( 8#$mode & 0020 )) && contains "$gid" "${gids[@]}"; then writable=1
            fi
            (( ! writable )) || warn "Immutable code writable by web account or everyone: $(quote "$p")"
        done < "$WORK/codepaths"
    done
}

package_check() {
    (( CHECK_DPKG )) || return 0
    local rc
    timeout "$SCAN_TIMEOUT" dpkg -V > "$WORK/dpkg" 2> "$WORK/dpkg.err"; rc=$?
    if (( rc != 0 )); then err "dpkg -V failed (exit $rc)"; fi
    [[ ! -s $WORK/dpkg.err ]] || err "dpkg -V emitted diagnostics; inspect manually"
    if [[ -s $WORK/dpkg ]]; then warn "dpkg -V reported changed/missing package files (including legitimate configuration changes)"; sed -n l "$WORK/dpkg"; fi
}

# Report pending APT actions using the existing local package indexes. The scan
# never refreshes indexes or installs packages; stale indexes are called out so
# an empty result cannot be mistaken for current security status.
package_update_check() {
    (( CHECK_UPDATES )) || return 0
    local newest now age rc total security regular removals shown action_total
    command -v apt-get >/dev/null 2>&1 || { err "Package update check enabled but apt-get is not installed"; return; }
    if [[ ! -d /var/lib/apt/lists ]]; then
        err "APT package indexes are unavailable"
        return
    fi
    newest=$(find -P /var/lib/apt/lists -maxdepth 1 -type f -printf '%T@\n' 2>/dev/null | sort -nr | head -n 1)
    if [[ -z $newest ]]; then
        err "APT package indexes are empty; run apt update through normal maintenance"
    else
        newest=${newest%%.*}; now=$(date +%s); age=$(( (now - newest) / 3600 )); (( age < 0 )) && age=0
        if (( age > APT_MAX_INDEX_AGE_HOURS )); then
            warn "APT package indexes are approximately $age hours old (limit $APT_MAX_INDEX_AGE_HOURS); update results may be stale"
        else
            note "APT package indexes are approximately $age hours old"
        fi
    fi
    timeout "$SCAN_TIMEOUT" apt-get -s -o Debug::NoLocking=1 dist-upgrade > "$WORK/apt-upgrade" 2> "$WORK/apt-upgrade.err"; rc=$?
    if (( rc != 0 )); then
        err "APT upgrade simulation failed (exit $rc)"
        [[ ! -s $WORK/apt-upgrade.err ]] || sed -n "1,${UPDATE_MAX_LINES}{l}" "$WORK/apt-upgrade.err"
        return
    fi
    grep -E '^Inst ' "$WORK/apt-upgrade" > "$WORK/apt-installs" || true
    grep -E '^(Inst|Remv) ' "$WORK/apt-upgrade" > "$WORK/apt-actions" || true
    total=$(wc -l < "$WORK/apt-installs")
    security=$(grep -Eic '(security|Debian-Security|UbuntuESM)' "$WORK/apt-installs" || true)
    regular=$(( total - security ))
    removals=$(grep -Ec '^Remv ' "$WORK/apt-upgrade" || true)
    if (( security )); then warn "$security pending package action(s) appear to come from a security/ESM repository"; fi
    if (( regular )); then warn "$regular other pending package upgrade action(s)"; fi
    if (( removals )); then warn "$removals package removal action(s) proposed by dist-upgrade simulation; review manually"; fi
    if (( total == 0 && removals == 0 )); then
        note "APT simulation reports no pending package upgrade actions"
    else
        sed -n "1,${UPDATE_MAX_LINES}{l}" "$WORK/apt-actions"
        action_total=$(wc -l < "$WORK/apt-actions")
        shown=$(sed -n "1,${UPDATE_MAX_LINES}p" "$WORK/apt-actions" | wc -l)
        (( shown >= action_total )) || note "APT action report truncated at UPDATE_MAX_LINES=$UPDATE_MAX_LINES"
    fi
    if [[ -e /var/run/reboot-required ]]; then
        warn "System reboot is required to complete installed updates"
        if [[ -f /var/run/reboot-required.pkgs ]]; then
            sed -n "1,${UPDATE_MAX_LINES}{l}" /var/run/reboot-required.pkgs
        fi
    else
        note "No /var/run/reboot-required marker present"
    fi
}

# Distribution-aware package vulnerability status. Do not compare upstream
# versions ourselves: Debian and Ubuntu commonly backport security fixes while
# retaining an older-looking upstream version. Both backends are report-only.
os_release_value() {
    local key=$1 value
    value=$(sed -n "s/^${key}=//p" /etc/os-release | head -n 1) || return 1
    value=${value#\"}; value=${value%\"}
    value=${value#\'}; value=${value%\'}
    printf '%s\n' "$value"
}

vulnerability_check() {
    (( CHECK_CVE )) || return 0
    local os_id= codename= backend=$CVE_BACKEND rc count shown
    if [[ -r /etc/os-release ]]; then
        os_id=$(os_release_value ID)
        codename=$(os_release_value VERSION_CODENAME)
    fi
    if [[ $backend == auto ]]; then
        if [[ $os_id == debian ]]; then
            backend=debsecan
        elif [[ $os_id == ubuntu ]]; then
            backend=ubuntu-pro
        else
            err "No automatic CVE backend for derivative/unsupported OS id=$(quote "${os_id:-unknown}"); do not assume Debian/Ubuntu package status applies"
            return
        fi
    fi

    case $backend in
        debsecan)
            command -v debsecan >/dev/null 2>&1 || { err "CVE check enabled but debsecan is not installed"; return; }
            [[ -n $codename ]] || { err "Cannot determine Debian VERSION_CODENAME for debsecan"; return; }
            timeout "$CVE_TIMEOUT" debsecan --suite "$codename" --format summary > "$WORK/cve-report" 2> "$WORK/cve-error"; rc=$?
            if (( rc != 0 )); then
                err "debsecan failed (exit $rc); vulnerability data may be unavailable or stale"
                [[ ! -s $WORK/cve-error ]] || sed -n "1,${CVE_MAX_LINES}{l}" "$WORK/cve-error"
                return
            fi
            count=$(grep -Ec 'CVE-[0-9]{4}-[0-9]+' "$WORK/cve-report" || true)
            if (( count )); then
                warn "debsecan reports $count installed-package vulnerability entries; review urgency and fix availability"
                sed -n "1,${CVE_MAX_LINES}{l}" "$WORK/cve-report"
                shown=$(sed -n "1,${CVE_MAX_LINES}p" "$WORK/cve-report" | wc -l)
                (( shown >= count )) || note "CVE report truncated at CVE_MAX_LINES=$CVE_MAX_LINES"
            else
                note "debsecan reports no known installed-package vulnerabilities for suite $codename"
            fi;;
        ubuntu-pro)
            command -v pro >/dev/null 2>&1 || { err "CVE check enabled but Ubuntu Pro Client (pro) is not installed"; return; }
            timeout "$CVE_TIMEOUT" pro security-status --format text > "$WORK/cve-report" 2> "$WORK/cve-error"; rc=$?
            if (( rc != 0 )); then
                err "pro security-status failed (exit $rc); security metadata may be unavailable or stale"
                [[ ! -s $WORK/cve-error ]] || sed -n "1,${CVE_MAX_LINES}{l}" "$WORK/cve-error"
                return
            fi
            # Canonical output varies by client version. Flag non-zero security
            # update counts and always retain a bounded, escaped coverage report.
            if grep -Eiq '(^|[^0-9])[1-9][0-9]*.*security updates?' "$WORK/cve-report"; then
                warn "Ubuntu security status reports security updates requiring review"
            else
                note "Ubuntu security status returned no non-zero security-update count"
            fi
            sed -n "1,${CVE_MAX_LINES}{l}" "$WORK/cve-report";;
    esac
    note "CVE scope covers distribution packages only; review containers, vendored code and application dependencies separately"
}

# ---------------------------------------------------------------------------
# Check orchestration, reporting and command-line interface
# ---------------------------------------------------------------------------

run_check() {
    local type=$1 name
    note "security-check $VERSION host=$(hostname) mode=$type UTC=$(date -u +%FT%TZ)"
    snapshot "$WORK/current" "$type" || err "Current snapshot failed"
    if ! get_baseline; then err "Approved baseline invalid or altered; no comparison possible"
    elif [[ -z $BASELINE ]]; then err "No approved baseline; heuristic checks only"
    else
        if ! cmp -s "$BASELINE/config.sha256" "$WORK/current/config.sha256"; then warn "Configuration differs from approved baseline; review scope"; fi
        for name in quick.tsv ports.tsv accounts.tsv; do compare "$BASELINE/$name" "$WORK/current/$name" "$name"; done
        if [[ $type == full ]]; then for name in full.tsv privileged.tsv; do compare "$BASELINE/$name" "$WORK/current/$name" "$name"; done; fi
    fi
    accounts
    processes
    if [[ $type == full ]]; then SSH_LOOKBACK_MIN=$FULL_LOOKBACK_MIN; fi
    ssh_logs
    outbound
    application_logs
    upload_scan "$type"
    if [[ $type == full ]]; then webshells; web_code_permissions; package_check; package_update_check; vulnerability_check; fi
    say "SUMMARY warnings=$WARN errors=$ERROR"
    if (( ERROR )); then return 2; elif (( WARN )); then return 1; else return 0; fi
}
notify_mail() {
    local status=$1 type=$2 digest previous= file="$STATE/last-alert-$type"
    [[ -n $MAIL_TO ]] || return 0
    if (( status == 0 )); then printf 'clear\n' > "$file"; return; fi
    # Mail contains only hostname/status; details remain local root-only.
    digest=$(grep -E '^(WARN|ERROR|SUMMARY) |^[+-][^+-]' "$REPORT" | sha256sum) || return 1
    [[ ! -f $file ]] || read -r previous < "$file"
    [[ $MAIL_REPEAT == 1 || $digest != "$previous" ]] || return 0
    [[ -x /usr/sbin/sendmail ]] || { say "ERROR sendmail not installed" >&2; return 1; }
    if ! printf 'To: %s\nSubject: security-check %s %s status=%s\nContent-Type: text/plain; charset=UTF-8\n\nReview root-only report on host %s: %s\n' "$MAIL_TO" "$(hostname)" "$type" "$status" "$(hostname)" "$LOG/audit.log" | /usr/sbin/sendmail -t -oi; then return 1; fi
    printf '%s\n' "$digest" > "$file"
}
usage() {
    cat <<'HELP'
Usage: security-check.sh --quick | --full | --candidate | --review ID
       security-check.sh --approve ID SHA256 | --status | --help
Exit: 0 no warnings/success; 1 findings; 2 incomplete/error; 75 lock busy.
Candidate is never automatically approved. Review and verify independently.
HELP
}
main() {
    # --help deliberately works without root or an installed configuration.
    case ${1:-} in --help|-h) usage; exit 0;; esac
    (( EUID == 0 )) || die "Must run as root"
    read_config
    [[ -r /etc/machine-id ]] || die "Missing machine-id"
    read -r HOST_ID < /etc/machine-id || die "Cannot read machine-id"
    [[ -n $HOST_ID ]] || die "Empty machine-id"
    for d in "$STATE" "$STATE/candidates" "$LOG"; do private_dir "$d" || die "Missing or insecure directory: $d"; done
    exec 9>"$STATE/lock" || die "Cannot open lock"
    if [[ ${1:-} == --full ]]; then
        flock -w 900 9 || { say "Another check is running; full scan not started"; exit 75; }
    else
        flock -n 9 || { say "Another check is running"; exit 75; }
    fi
    WORK=$(mktemp -d "$STATE/work.XXXXXXXX") || die "Cannot create working directory"
    # WORK always lives below private state. Signal handling uses the EXIT trap
    # for cleanup and turns an interrupted/incomplete run into exit status 2.
    trap '[[ -n $WORK && -d $WORK ]] && rm -rf -- "$WORK"' EXIT
    trap 'exit 2' HUP INT TERM
    local id digest rc type dest name
    case ${1:-} in
        --quick|--full)
            (( $# == 1 )) || die "Unexpected arguments"
            type=${1#--}
            REPORT=$WORK/report
            run_check "$type" > "$REPORT" 2>&1; rc=$?
            cat "$REPORT"
            cat "$REPORT" >> "$LOG/audit.log" || { say "ERROR Cannot append audit.log" >&2; rc=2; }
            notify_mail "$rc" "$type" || { say "ERROR Mail notification failed" >&2; rc=2; }
            exit "$rc";;
        --candidate)
            (( $# == 1 )) || die "Unexpected arguments"
            id="$(date -u +%Y%m%dT%H%M%SZ)-${WORK##*.}"
            dest=$WORK/candidate
            snapshot "$dest" full || err "Candidate snapshot failed"
            (( ERROR == 0 )) || die "Incomplete candidate; not retained"
            digest=$(candidate_digest "$dest") || die "Cannot seal candidate"
            mv -T -- "$dest" "$STATE/candidates/$id" || die "Cannot retain candidate"
            say "Candidate: $id"
            say "SHA256:    $digest"
            say "Not approved. Review with --review $id";;
        --review)
            (( $# == 2 )) && valid_id "$2" || die "Provide valid candidate ID"
            dest=$STATE/candidates/$2
            private_dir "$dest" || die "No candidate"
            digest=$(candidate_digest "$dest") || die "Invalid candidate"
            say "Candidate: $2  SHA256: $digest"
            if ! get_baseline; then die "Current baseline invalid"; fi
            for name in quick.tsv ports.tsv accounts.tsv full.tsv privileged.tsv; do
                if [[ -n $BASELINE ]]; then compare "$BASELINE/$name" "$dest/$name" "$name"; else say "--- $name ---"; cat "$dest/$name"; fi
            done
            (( ERROR == 0 )) || exit 2;;
        --approve)
            (( $# == 3 )) && valid_id "$2" && [[ $3 =~ ^[a-f0-9]{64}$ ]] || die "Provide candidate ID and reviewed SHA256"
            dest=$STATE/candidates/$2
            private_dir "$dest" || die "No candidate"
            [[ $(cat "$dest/host") == "$HOST_ID" ]] || die "Host mismatch"
            sha256sum < "$CONFIG" > "$WORK/config.sha256" || die "Cannot hash configuration"
            cmp -s "$WORK/config.sha256" "$dest/config.sha256" || die "Configuration changed since candidate"
            digest=$(candidate_digest "$dest") || die "Invalid candidate"
            [[ $digest == "$3" ]] || die "Digest mismatch"
            # Single atomic pointer includes candidate ID and its reviewed hash.
            printf '%s %s\n' "$2" "$digest" > "$WORK/approved" || die "Cannot write approval"
            mv -T -- "$WORK/approved" "$STATE/current" || die "Cannot commit approval"
            printf 'INFO  approved candidate %s digest=%s UTC=%s\n' "$2" "$digest" "$(date -u +%FT%TZ)" >> "$LOG/audit.log" || die "Approval committed but logging failed"
            say "Approved $2";;
        --status)
            (( $# == 1 )) || die "Unexpected arguments"
            get_baseline || die "Invalid baseline"
            if [[ -n $BASELINE ]]; then say "Approved: ${BASELINE##*/}"; else say "No approved baseline"; fi
            say "Candidates:"; ls -1 -- "$STATE/candidates";;
        *) usage; exit 2;;
    esac
}
# Keep the file sourceable by the isolated test harness without executing main.
if [[ ${BASH_SOURCE[0]} == "$0" ]]; then main "$@"; fi
