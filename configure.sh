#!/bin/bash
# Generate a new security-check configuration without modifying an existing one.
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C

OUTPUT=
USE_DEFAULTS=0
DISCOVER=auto

usage() {
    cat <<'HELP'
Usage: configure.sh --output FILE [--discover | --no-discover] [--defaults]

Create a new security-check configuration with private mode 0600.

Options:
  --output FILE  Required destination for the new configuration.
  --discover     Inventory local paths and use them as suggestions (default
                 for the interactive wizard).
  --no-discover  Skip local discovery and configure manually.
  --defaults     Create a template without asking questions. Combine with
                 --discover to include automatically discovered paths.
  --help, -h     Show this help text.

Safety:
  Existing files are never overwritten. The active configuration is not changed.
  Review the generated Bash file before installing it as root-owned mode 0600.

Example:
  ./configure.sh --discover --output /tmp/security.conf.new
HELP
}

die() { printf 'ERROR %s\n' "$*" >&2; exit 2; }

parse_args() {
    while (( $# )); do
        case $1 in
            --output)
                (( $# >= 2 )) || die "--output requires a path"
                OUTPUT=$2
                shift 2;;
            --defaults)
                USE_DEFAULTS=1
                shift;;
            --discover)
                DISCOVER=1
                shift;;
            --no-discover)
                DISCOVER=0
                shift;;
            --help|-h)
                usage
                exit 0;;
            *)
                die "Unknown argument: $1";;
        esac
    done
    if [[ $DISCOVER == auto ]]; then
        DISCOVER=$(( ! USE_DEFAULTS ))
    fi
    [[ -n $OUTPUT ]] || die "Provide --output FILE"
    [[ $OUTPUT != */ ]] || die "Output must be a file path"
    [[ ! -e $OUTPUT && ! -L $OUTPUT ]] || die "Refusing to overwrite: $OUTPUT"
    output_dir=.
    if [[ $OUTPUT == */* ]]; then
        output_dir=${OUTPUT%/*}
        [[ -n $output_dir ]] || output_dir=/
    fi
    [[ -d $output_dir ]] || die "Output directory does not exist: $output_dir"
}

APP_PATHS=()
QUICK_APP_PATHS=()
WEB_ROOTS=()
CONFIG_WEB_ROOTS=()
COMMON_WEB_ROOTS=()
WEB_CODE_ROOTS=()
UPLOAD_ROOTS=()
EXCLUDE_PATHS=()
UPLOAD_EXCLUDE_PATHS=()
APACHE_LOG_DIRS=()
APACHE_VHOST_DIRS=()
APACHE_LOGS=()
GITEA_LOGS=()
GITEA_UNITS=(gitea.service)
WEB_SERVICE_USERS=(www-data)
ALLOWED_SSH_IPS=()
ALLOWED_REMOTE_IPS=()
MAIL_TO=
CHECK_OUTBOUND=0
OUTBOUND_MODE=likely-outbound
CHECK_DPKG=1
CHECK_UPDATES=1
CHECK_CVE=0
CHECK_TEMP=1
APACHE_AUTO_LOGS=1
UPLOAD_QUICK=1

add_unique() {
    local name=$1 value=$2 item
    local -n values=$name
    for item in "${values[@]}"; do [[ $item == "$value" ]] && return 0; done
    values+=("$value")
}

add_web_root() {
    local path=$1 candidate
    [[ $path == /* && $path != / && $path != *'$'* && -d $path ]] || return 0
    path=$(realpath -e -- "$path") || return 0
    [[ $path != / ]] || return 0
    add_unique WEB_ROOTS "$path"
    for candidate in uploads upload files media; do
        [[ -d $path/$candidate && ! -L $path/$candidate ]] && add_unique UPLOAD_ROOTS "$path/$candidate"
    done
    return 0
}

add_common_web_root() {
    local path=$1 existing
    [[ -d $path && ! -L $path && $path != *'$'* ]] || return 0
    path=$(realpath -e -- "$path") || return 0
    [[ $path != / ]] || return 0
    # A configured document root takes priority over overlapping guesses.
    for existing in "${WEB_ROOTS[@]}"; do
        if [[ $path == "$existing" || $path == "$existing/"* || $existing == "$path/"* ]]; then
            return 0
        fi
    done
    add_web_root "$path"
    add_unique COMMON_WEB_ROOTS "$path"
}

discover_web_config() {
    # The optional filesystem prefix is used only by the isolated test harness.
    local root=${1:-} cfg line path parent base
    local document_root_re="^[[:space:]]*([Dd][Oo][Cc][Uu][Mm][Ee][Nn][Tt][Rr][Oo][Oo][Tt]|root)[[:space:]]+(\"([^\"]+)\"|'([^']+)'|([^\"';[:space:]]+))"
    local apache_log_re='^[[:space:]]*(CustomLog|ErrorLog|TransferLog)[[:space:]]+("([^"]+)"|([^"[:space:]]+))'
    local -a apache_dirs=("$root/etc/apache2" "$root/etc/apache")
    local -a configs=()

    for base in "${apache_dirs[@]}"; do
        for cfg in "$base/apache2.conf" "$base/apache.conf" "$base/httpd.conf" \
            "$base/sites-enabled/"* "$base/sites_enabled/"* \
            "$base/conf-enabled/"*.conf; do
            [[ -f $cfg && -r $cfg ]] && configs+=("$cfg")
        done
    done
    for cfg in "$root/etc/nginx/nginx.conf" "$root/etc/nginx/sites-enabled/"* \
        "$root/etc/nginx/sites_enabled/"* "$root/etc/nginx/conf.d/"*.conf; do
        [[ -f $cfg && -r $cfg ]] && configs+=("$cfg")
    done
    for cfg in "${configs[@]}"; do
        while IFS= read -r line || [[ -n $line ]]; do
            if [[ $line =~ $document_root_re ]]; then
                path=${BASH_REMATCH[3]:-${BASH_REMATCH[4]:-${BASH_REMATCH[5]}}}
                add_web_root "$path"
            fi
            if [[ ( $cfg == "$root/etc/apache2/"* || $cfg == "$root/etc/apache/"* ) && $line =~ $apache_log_re ]]; then
                path=${BASH_REMATCH[3]:-${BASH_REMATCH[4]}}
                case $path in '${APACHE_LOG_DIR}'/*) path="/var/log/apache2/${path#*/}";; esac
                if [[ $path == /* && $path != *'$'* ]]; then
                    parent=${path%/*}; [[ -n $parent && $parent != / && -d $parent && ! -L $parent ]] && add_unique APACHE_LOG_DIRS "$parent"
                    [[ -f $path && ! -L $path ]] && add_unique APACHE_LOGS "$path"
                fi
            fi
        done < "$cfg"
    done
    CONFIG_WEB_ROOTS=("${WEB_ROOTS[@]}")
    # Supplement configured roots with conventional locations. Avoid guessing
    # a parent directory for a site whose precise public directory is known.
    for path in "$root/var/www/html" "$root/usr/share/nginx/html"; do
        add_common_web_root "$path"
    done
    for base in "$root/var/www" "$root/srv/www" "$root/opt/www" "$root/data/www"; do
        [[ -d $base && ! -L $base ]] || continue
        if [[ -f $base/index.html || -f $base/index.htm || -f $base/index.php ]]; then
            add_common_web_root "$base"
        fi
        for path in "$base/"*; do
            add_common_web_root "$path"
        done
    done
    [[ -d $root/etc/nginx && ! -L $root/etc/nginx ]] && add_unique QUICK_APP_PATHS "$root/etc/nginx"
    [[ -d $root/etc/apache && ! -L $root/etc/apache ]] && add_unique QUICK_APP_PATHS "$root/etc/apache"
    [[ -d $root/var/log/apache2 && ! -L $root/var/log/apache2 ]] && add_unique APACHE_LOG_DIRS "$root/var/log/apache2"
    return 0
}

discover_gitea() {
    local path binary
    binary=$(command -v gitea 2>/dev/null || true)
    [[ $binary == /usr/local/* && -f $binary && ! -L $binary ]] && add_unique APP_PATHS "$binary"
    for path in /etc/gitea /var/lib/gitea/custom/conf; do
        [[ -d $path && ! -L $path ]] && add_unique APP_PATHS "$path"
    done
    for path in /var/log/gitea/gitea.log /var/lib/gitea/log/gitea.log; do
        [[ -f $path && ! -L $path ]] && add_unique GITEA_LOGS "$path"
    done
    GITEA_UNITS=()
    for path in /etc/systemd/system/gitea.service /usr/lib/systemd/system/gitea.service /lib/systemd/system/gitea.service; do
        if [[ -f $path ]]; then add_unique GITEA_UNITS gitea.service; break; fi
    done
    return 0
}

discover_service_accounts() {
    local cfg line account
    WEB_SERVICE_USERS=()
    getent passwd www-data >/dev/null 2>&1 && add_unique WEB_SERVICE_USERS www-data
    for cfg in /etc/php/*/fpm/pool.d/*.conf; do
        [[ -f $cfg && -r $cfg ]] || continue
        while IFS= read -r line || [[ -n $line ]]; do
            if [[ $line =~ ^[[:space:]]*user[[:space:]]*=[[:space:]]*([a-zA-Z0-9._-]+) ]]; then
                account=${BASH_REMATCH[1]}
                getent passwd "$account" >/dev/null 2>&1 && add_unique WEB_SERVICE_USERS "$account"
            fi
        done < "$cfg"
    done
    return 0
}

show_suggestions() {
    local label=$1 name=$2 item
    local -n values=$name
    printf '  %s:' "$label" >&2
    if (( ${#values[@]} )); then
        for item in "${values[@]}"; do printf ' %q' "$item" >&2; done
    else
        printf ' (none found)' >&2
    fi
    printf '\n' >&2
}

show_discovery() {
    printf '\nDiscovery summary (suggestions only):\n' >&2
    show_suggestions 'Extra application files' APP_PATHS
    show_suggestions 'Extra quick-check paths' QUICK_APP_PATHS
    show_suggestions 'Document roots from web server configuration' CONFIG_WEB_ROOTS
    show_suggestions 'Additional website directories from common locations' COMMON_WEB_ROOTS
    show_suggestions 'Upload directories' UPLOAD_ROOTS
    show_suggestions 'Apache log directories' APACHE_LOG_DIRS
    show_suggestions 'Apache log files' APACHE_LOGS
    show_suggestions 'Gitea log files' GITEA_LOGS
    show_suggestions 'Gitea services' GITEA_UNITS
    show_suggestions 'Web service accounts' WEB_SERVICE_USERS
    printf 'Allow-lists, exclusions and immutable-code roots are not inferred.\n' >&2
}

# Allow the discovery functions to be sourced by the isolated test harness.
if [[ ${BASH_SOURCE[0]} != "$0" ]]; then return 0; fi
parse_args "$@"

if (( DISCOVER )); then
    printf 'Running read-only local discovery...\n' >&2
    discover_web_config
    discover_gitea
    discover_service_accounts
    show_discovery
fi

ask_yes() {
    local result=$1 prompt=$2 default=$3 answer suffix
    [[ $default == 1 ]] && suffix='Y/n' || suffix='y/N'
    while true; do
        printf '%s [%s]: ' "$prompt" "$suffix" >&2
        IFS= read -r answer || die "Input ended before configuration was complete"
        case ${answer,,} in
            '') printf -v "$result" '%s' "$default"; return;;
            y|yes) printf -v "$result" '%s' 1; return;;
            n|no) printf -v "$result" '%s' 0; return;;
            *) printf 'Please answer yes or no.\n' >&2;;
        esac
    done
}

ask_value() {
    local result=$1 prompt=$2 default=$3 answer
    printf '%s [%s]: ' "$prompt" "${default:-empty}" >&2
    IFS= read -r answer || die "Input ended before configuration was complete"
    printf -v "$result" '%s' "${answer:-$default}"
}

ask_list() {
    local result=$1 label=$2 kind=$3 answer
    local -n values=$result
    printf '\n%s\n' "$label" >&2
    if (( ${#values[@]} )); then
        printf 'Current suggestions:' >&2
        for answer in "${values[@]}"; do printf ' %q' "$answer" >&2; done
        printf '\n' >&2
        local keep
        ask_yes keep 'Keep these suggestions?' 1
        (( keep )) || values=()
    fi
    printf 'Enter one additional value per line, or press Enter to continue.\n' >&2
    while true; do
        printf '> ' >&2
        IFS= read -r answer || die "Input ended before configuration was complete"
        [[ -n $answer ]] || return 0
        case $kind in
            path)
                [[ $answer == /* && $answer != / ]] || { printf 'Enter an absolute path other than /.\n' >&2; continue; };;
            token)
                [[ $answer != *[[:space:]]* ]] || { printf 'This value must not contain whitespace.\n' >&2; continue; };;
        esac
        add_unique "$result" "$answer"
    done
}

section() {
    printf '\n=== %s ===\n%s\n' "$1" "$2" >&2
}

if (( ! USE_DEFAULTS )); then
    printf 'security-check configuration wizard\n'
    printf 'This wizard creates a new file and never changes an existing configuration.\n'
    printf 'Standard checks already cover system configuration (/etc), SSH, accounts,\n'
    printf 'systemd, /usr/local, /boot, listening ports and package updates.\n'
    printf 'Extra application paths are optional. Review discovered web roots and upload directories.\n'
    printf 'Recommended settings enable the standard checks and discovered paths.\n'
    printf 'CVE checks, network allowlists and additional exclusions remain optional.\n'
    printf 'Press Enter at the following question to accept the suggested settings.\n'
    ask_yes CUSTOMIZE 'Customize paths and advanced checks first?' 0
    if (( CUSTOMIZE )); then

        section 'Integrity scan scope' 'Full scans hash application paths. Quick paths are checked every quick run.'
        printf 'A baseline is a saved list of file hashes used to detect later changes.\n' >&2
        ask_list APP_PATHS 'Extra application code/configuration outside the standard paths (e.g. /opt/my-app or /srv/my-app/config). Skip if unsure.' path
        ask_list QUICK_APP_PATHS 'Extra critical files to check every 15 minutes (e.g. /opt/my-app/config.ini). Skip if unsure.' path

        section 'Web application scope' 'Web roots receive PHP pattern checks. Immutable code is also checked for unsafe write permissions.'
        ask_list WEB_ROOTS 'Directories containing website files (e.g. /var/www/html).' path
        ask_list WEB_CODE_ROOTS 'Code directories intended to be read-only for the web service account (e.g. /var/www/html/src). Skip if unsure.' path
        ask_list UPLOAD_ROOTS 'Directories for user-uploaded files (e.g. /var/www/html/uploads). These receive separate suspicious-file checks.' path
        ask_list EXCLUDE_PATHS 'Paths or GNU find -path patterns to exclude from baselines and web scans. Exclusions reduce coverage.' path
        ask_list UPLOAD_EXCLUDE_PATHS 'Paths to exclude only from the dedicated upload scan.' path

        section 'Apache logging' 'Log scans inspect bounded tails. Vhost directories are checked for log files not covered by the scan.'
        ask_yes APACHE_AUTO_LOGS 'Automatically discover Apache logs under /var/log/apache2?' 1
        ask_list APACHE_LOG_DIRS 'Additional directories containing Apache logs.' path
        ask_list APACHE_VHOST_DIRS 'Additional directories containing Apache virtual-host configuration files.' path
        ask_list APACHE_LOGS 'Specific Apache log files not covered by directory discovery.' path

        section 'Gitea logging' 'Configure only the logs and systemd units that exist on this system.'
        ask_list GITEA_LOGS 'Specific Gitea log files.' path
        (( DISCOVER )) || GITEA_UNITS=()
        ask_list GITEA_UNITS 'Gitea systemd unit names, for example gitea.service.' token

        section 'Accounts and SSH' 'Service accounts are used for permission checks. A non-empty SSH allowlist flags successful logins from other addresses.'
        (( DISCOVER )) || WEB_SERVICE_USERS=()
        ask_list WEB_SERVICE_USERS 'Web or PHP service account names, for example www-data.' token
        ask_list ALLOWED_SSH_IPS 'Allowed source IP addresses for successful SSH logins. Exact addresses only.' token

        section 'Network peers' 'This is a point-in-time socket heuristic, not a firewall or complete network-flow monitor.'
        ask_yes CHECK_OUTBOUND 'Compare established TCP peers with an allowlist?' 0
        if (( CHECK_OUTBOUND )); then
            printf 'likely-outbound ignores connections whose local port is also listening; all includes incoming connections.\n' >&2
            ask_value OUTBOUND_MODE 'Network mode: likely-outbound or all' likely-outbound
            [[ $OUTBOUND_MODE == likely-outbound || $OUTBOUND_MODE == all ]] || die "Invalid network mode"
            ask_list ALLOWED_REMOTE_IPS 'Allowed remote IP addresses. Use exact numeric addresses; CIDR and DNS names are not supported.' token
        fi

        section 'Additional checks and notifications' 'These checks only report findings; they do not modify files, packages or processes.'
        ask_yes CHECK_DPKG 'Run local dpkg verification during full scans?' 1
        printf 'The APT update check simulates dist-upgrade with existing indexes; it does not refresh or install anything.\n' >&2
        ask_yes CHECK_UPDATES 'Report pending package upgrades, stale indexes and required reboots?' 1
        printf 'The optional CVE check uses vendor-aware tools and may fetch current security metadata.\n' >&2
        printf 'Exact Debian requires debsecan; exact Ubuntu requires the Ubuntu Pro Client (pro). Derivatives are not auto-classified.\n' >&2
        ask_yes CHECK_CVE 'Check installed distribution packages for open vulnerabilities during full scans?' 0
        ask_yes CHECK_TEMP 'Report executable files in temporary directories?' 1
        ask_yes UPLOAD_QUICK 'Traverse configured upload directories during quick scans?' 1
    fi
    printf 'Email is optional and requires a working local sendmail-compatible mail transfer agent.\n' >&2
    ask_value MAIL_TO 'Single notification email address' ''
    [[ -z $MAIL_TO || $MAIL_TO =~ ^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+$ ]] || die "Invalid email address"
fi

write_array() {
    local name=$1 item
    shift
    printf '%s=(' "$name"
    for item; do printf ' %q' "$item"; done
    printf ' )\n'
}

tmp=$(mktemp "$output_dir/.security-check.conf.XXXXXXXX") || die "Cannot create temporary file"
trap 'rm -f -- "$tmp"' EXIT
chmod 0600 "$tmp"
{
    printf '%s\n' '# Generated by security-check configure.sh; review before use.'
    printf '%s\n' '# This file is sourced as trusted root-owned Bash and must remain mode 0600.'
    if (( DISCOVER )); then
        printf '%s\n' '# Some values were discovered locally. They are suggestions, not trust decisions.'
    fi
    printf '%s\n' '# Empty arrays disable the corresponding optional scan scope.' ''
    printf '%s\n' '# Application integrity scope.'
    write_array APP_PATHS "${APP_PATHS[@]}"
    write_array QUICK_APP_PATHS "${QUICK_APP_PATHS[@]}"
    printf '%s\n' '' '# Web, immutable-code and upload scope.'
    write_array WEB_ROOTS "${WEB_ROOTS[@]}"
    write_array WEB_CODE_ROOTS "${WEB_CODE_ROOTS[@]}"
    write_array WEB_SERVICE_USERS "${WEB_SERVICE_USERS[@]}"
    write_array UPLOAD_ROOTS "${UPLOAD_ROOTS[@]}"
    write_array UPLOAD_EXCLUDE_PATHS "${UPLOAD_EXCLUDE_PATHS[@]}"
    printf '%s\n' '' '# GNU find -path exclusions. Exclusions reduce monitoring coverage.'
    write_array EXCLUDE_PATHS "${EXCLUDE_PATHS[@]}"
    printf '%s\n' '' '# Apache and Gitea log coverage.'
    write_array APACHE_LOG_DIRS "${APACHE_LOG_DIRS[@]}"
    write_array APACHE_VHOST_DIRS "${APACHE_VHOST_DIRS[@]}"
    write_array APACHE_LOGS "${APACHE_LOGS[@]}"
    write_array GITEA_LOGS "${GITEA_LOGS[@]}"
    write_array GITEA_UNITS "${GITEA_UNITS[@]}"
    printf '%s\n' '' '# Successful SSH login and established TCP peer allowlists.'
    write_array ALLOWED_SSH_IPS "${ALLOWED_SSH_IPS[@]}"
    write_array ALLOWED_REMOTE_IPS "${ALLOWED_REMOTE_IPS[@]}"
    printf '%s\n' '' '# Feature switches: 1 enables a check; 0 disables it.'
    printf 'APACHE_AUTO_LOGS=%d\n' "$APACHE_AUTO_LOGS"
    printf 'CHECK_OUTBOUND=%d\n' "$CHECK_OUTBOUND"
    printf 'OUTBOUND_MODE=%q\n' "$OUTBOUND_MODE"
    printf 'CHECK_DPKG=%d\n' "$CHECK_DPKG"
    printf 'CHECK_UPDATES=%d\n' "$CHECK_UPDATES"
    printf '%s\n' 'APT_MAX_INDEX_AGE_HOURS=48' 'UPDATE_MAX_LINES=200'
    printf 'CHECK_CVE=%d\n' "$CHECK_CVE"
    printf '%s\n' 'CVE_BACKEND=auto' 'CVE_TIMEOUT=300' 'CVE_MAX_LINES=500'
    printf 'CHECK_TEMP=%d\n' "$CHECK_TEMP"
    printf 'UPLOAD_QUICK=%d\n' "$UPLOAD_QUICK"
    printf '%s\n' '' '# Optional email destination. MAIL_REPEAT=0 suppresses unchanged repeat alerts.'
    printf 'MAIL_TO=%q\n' "$MAIL_TO"
    printf '%s\n' 'MAIL_REPEAT=0'
    printf '%s\n' '' '# Only these account names may legitimately have numeric UID 0.'
    printf '%s\n' 'ALLOWED_UID0=(root)'
    printf '%s\n' '' '# Journal lookback windows and SSH failure threshold. Times are in minutes.'
    printf '%s\n' 'SSH_LOOKBACK_MIN=20' 'FULL_LOOKBACK_MIN=1500' 'SSH_FAIL_THRESHOLD=20'
    printf '%s\n' '' '# Resource limits: log lines, maximum PHP file bytes and per-command timeout seconds.'
    printf '%s\n' 'LOG_TAIL_LINES=2000' 'WEB_MAX_BYTES=2097152' 'SCAN_TIMEOUT=1800'
    printf '%s\n' '' '# Configuration paths included in every quick integrity snapshot.'
    printf '%s\n' 'WEB_CONFIG_PATHS=(/etc/apache2 /etc/php)'
    printf '%s\n' '' '# Apache log base directory and 5xx warning threshold per scanned log tail.'
    printf '%s\n' 'APACHE_DEFAULT_LOG_DIR=/var/log/apache2' 'APACHE_5XX_THRESHOLD=50'
    printf '%s\n' '' '# Quick upload lookback in minutes and content prefix inspected in bytes.'
    printf '%s\n' 'UPLOAD_LOOKBACK_MIN=30' 'UPLOAD_SAMPLE_BYTES=65536'
} > "$tmp"

bash -n "$tmp" || die "Generated configuration has invalid Bash syntax"
ln -T -- "$tmp" "$OUTPUT" || die "Destination already exists or cannot be created safely: $OUTPUT"
rm -- "$tmp"
trap - EXIT
printf 'Configuration written to: %s\n' "$OUTPUT"
printf 'Review it, then install it as a root-owned file with mode 0600.\n'
