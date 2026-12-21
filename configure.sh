#!/bin/bash
# Generate a new security-check configuration without modifying an existing one.
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C

OUTPUT=
USE_DEFAULTS=0

usage() {
    cat <<'HELP'
Usage: configure.sh --output FILE [--defaults]

Interactively creates a new, mode-0600 security-check configuration.
--defaults creates a conservative template without prompting. Existing files
are never overwritten. Review the result before installing or using it.
HELP
}

die() { printf 'ERROR %s\n' "$*" >&2; exit 2; }

while (( $# )); do
    case $1 in
        --output)
            (( $# >= 2 )) || die "--output requires a path"
            OUTPUT=$2
            shift 2;;
        --defaults)
            USE_DEFAULTS=1
            shift;;
        --help|-h)
            usage
            exit 0;;
        *)
            die "Unknown argument: $1";;
    esac
done

[[ -n $OUTPUT ]] || die "Provide --output FILE"
[[ $OUTPUT != */ ]] || die "Output must be a file path"
[[ ! -e $OUTPUT && ! -L $OUTPUT ]] || die "Refusing to overwrite: $OUTPUT"
output_dir=.
if [[ $OUTPUT == */* ]]; then
    output_dir=${OUTPUT%/*}
    [[ -n $output_dir ]] || output_dir=/
fi
[[ -d $output_dir ]] || die "Output directory does not exist: $output_dir"

APP_PATHS=()
QUICK_APP_PATHS=()
WEB_ROOTS=()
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
CHECK_TEMP=1
APACHE_AUTO_LOGS=1
UPLOAD_QUICK=1

ask_yes() {
    local result=$1 prompt=$2 default=$3 answer suffix
    [[ $default == 1 ]] && suffix='Y/n' || suffix='y/N'
    while true; do
        printf '%s [%s]: ' "$prompt" "$suffix" >&2
        IFS= read -r answer || die "Input ended before configuration was complete"
        case ${answer,,} in
            '') printf -v "$result" '%s' "$default"; return;;
            y|yes|j|ja) printf -v "$result" '%s' 1; return;;
            n|no|nee) printf -v "$result" '%s' 0; return;;
            *) printf 'Antwoord met ja of nee.\n' >&2;;
        esac
    done
}

ask_value() {
    local result=$1 prompt=$2 default=$3 answer
    printf '%s [%s]: ' "$prompt" "${default:-leeg}" >&2
    IFS= read -r answer || die "Input ended before configuration was complete"
    printf -v "$result" '%s' "${answer:-$default}"
}

ask_list() {
    local result=$1 label=$2 kind=$3 answer
    local -n values=$result
    printf '\n%s (één per regel; lege regel sluit de lijst af):\n' "$label" >&2
    while true; do
        printf '> ' >&2
        IFS= read -r answer || die "Input ended before configuration was complete"
        [[ -n $answer ]] || return 0
        case $kind in
            path)
                [[ $answer == /* && $answer != / ]] || { printf 'Gebruik een absoluut pad, niet /.\n' >&2; continue; };;
            token)
                [[ $answer != *[[:space:]]* ]] || { printf 'Deze waarde mag geen witruimte bevatten.\n' >&2; continue; };;
        esac
        values+=("$answer")
    done
}

if (( ! USE_DEFAULTS )); then
    printf 'security-check configurator\n'
    printf 'Er wordt een nieuw bestand gemaakt; bestaande configuratie blijft intact.\n'
    ask_list APP_PATHS 'Applicatiecode en -configuratie voor de volledige baseline' path
    ask_list QUICK_APP_PATHS 'Kritieke applicatiepaden voor de snelle baseline' path
    ask_list WEB_ROOTS 'Webroots voor integriteit- en PHP-patrooncontrole' path
    ask_list WEB_CODE_ROOTS 'Runtime-immutable webcodedirectories' path
    ask_list UPLOAD_ROOTS 'Upload-directories voor afzonderlijke controle' path
    ask_list EXCLUDE_PATHS 'Baseline-/webscan-exclusions (GNU find -path patronen)' path
    ask_list UPLOAD_EXCLUDE_PATHS 'Exclusions die alleen voor uploadcontrole gelden' path
    ask_yes APACHE_AUTO_LOGS 'Apache-logs onder /var/log/apache2 automatisch zoeken?' 1
    ask_list APACHE_LOG_DIRS 'Aanvullende Apache-logdirectories' path
    ask_list APACHE_VHOST_DIRS 'Aanvullende Apache-vhostconfiguratiedirectories' path
    ask_list APACHE_LOGS 'Specifieke Apache-logbestanden' path
    ask_list GITEA_LOGS 'Specifieke Gitea-logbestanden' path
    GITEA_UNITS=()
    ask_list GITEA_UNITS 'Gitea systemd-units (bijvoorbeeld gitea.service)' token
    WEB_SERVICE_USERS=()
    ask_list WEB_SERVICE_USERS 'Web/PHP-serviceaccounts (bijvoorbeeld www-data)' token
    ask_list ALLOWED_SSH_IPS 'Toegestane bron-IP-adressen voor SSH' token
    ask_yes CHECK_OUTBOUND 'Established TCP-peers met een allowlist controleren?' 0
    if (( CHECK_OUTBOUND )); then
        ask_value OUTBOUND_MODE 'Netwerkmodus: likely-outbound of all' likely-outbound
        [[ $OUTBOUND_MODE == likely-outbound || $OUTBOUND_MODE == all ]] || die "Ongeldige netwerkmodus"
        ask_list ALLOWED_REMOTE_IPS 'Toegestane remote IP-adressen (exact, geen CIDR/DNS)' token
    fi
    ask_yes CHECK_DPKG 'Lokale dpkg-verificatie tijdens full scan uitvoeren?' 1
    ask_yes CHECK_TEMP 'Uitvoerbare bestanden in tijdelijke directories melden?' 1
    ask_yes UPLOAD_QUICK 'Uploaddirectories ook tijdens quick scan doorlopen?' 1
    ask_value MAIL_TO 'E-mailadres voor meldingen (lokaal sendmail vereist)' ''
    [[ -z $MAIL_TO || $MAIL_TO =~ ^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+$ ]] || die "Ongeldig e-mailadres"
fi

write_array() {
    local name=$1 item
    shift
    printf '%s=(' "$name"
    for item; do printf ' %q' "$item"; done
    printf ' )\n'
}

tmp=$(mktemp "$output_dir/.security-check.conf.XXXXXXXX") || die "Kan tijdelijk bestand niet maken"
trap 'rm -f -- "$tmp"' EXIT
chmod 0600 "$tmp"
{
    printf '%s\n' '# Generated by security-check configure.sh; review before use.'
    printf '%s\n' '# This file is sourced as trusted root-owned Bash and must remain mode 0600.'
    write_array APP_PATHS "${APP_PATHS[@]}"
    write_array QUICK_APP_PATHS "${QUICK_APP_PATHS[@]}"
    write_array WEB_ROOTS "${WEB_ROOTS[@]}"
    write_array WEB_CODE_ROOTS "${WEB_CODE_ROOTS[@]}"
    write_array WEB_SERVICE_USERS "${WEB_SERVICE_USERS[@]}"
    write_array UPLOAD_ROOTS "${UPLOAD_ROOTS[@]}"
    write_array UPLOAD_EXCLUDE_PATHS "${UPLOAD_EXCLUDE_PATHS[@]}"
    write_array EXCLUDE_PATHS "${EXCLUDE_PATHS[@]}"
    write_array APACHE_LOG_DIRS "${APACHE_LOG_DIRS[@]}"
    write_array APACHE_VHOST_DIRS "${APACHE_VHOST_DIRS[@]}"
    write_array APACHE_LOGS "${APACHE_LOGS[@]}"
    write_array GITEA_LOGS "${GITEA_LOGS[@]}"
    write_array GITEA_UNITS "${GITEA_UNITS[@]}"
    write_array ALLOWED_SSH_IPS "${ALLOWED_SSH_IPS[@]}"
    write_array ALLOWED_REMOTE_IPS "${ALLOWED_REMOTE_IPS[@]}"
    printf 'APACHE_AUTO_LOGS=%d\n' "$APACHE_AUTO_LOGS"
    printf 'CHECK_OUTBOUND=%d\n' "$CHECK_OUTBOUND"
    printf 'OUTBOUND_MODE=%q\n' "$OUTBOUND_MODE"
    printf 'CHECK_DPKG=%d\n' "$CHECK_DPKG"
    printf 'CHECK_TEMP=%d\n' "$CHECK_TEMP"
    printf 'UPLOAD_QUICK=%d\n' "$UPLOAD_QUICK"
    printf 'MAIL_TO=%q\n' "$MAIL_TO"
    printf '%s\n' 'MAIL_REPEAT=0'
    printf '%s\n' 'ALLOWED_UID0=(root)'
    printf '%s\n' 'SSH_LOOKBACK_MIN=20' 'FULL_LOOKBACK_MIN=1500' 'SSH_FAIL_THRESHOLD=20'
    printf '%s\n' 'LOG_TAIL_LINES=2000' 'WEB_MAX_BYTES=2097152' 'SCAN_TIMEOUT=1800'
    printf '%s\n' 'WEB_CONFIG_PATHS=(/etc/apache2 /etc/php)'
    printf '%s\n' 'APACHE_DEFAULT_LOG_DIR=/var/log/apache2' 'APACHE_5XX_THRESHOLD=50'
    printf '%s\n' 'UPLOAD_LOOKBACK_MIN=30' 'UPLOAD_SAMPLE_BYTES=65536'
} > "$tmp"

bash -n "$tmp" || die "Gegenereerde configuratie heeft ongeldige Bash-syntax"
ln -- "$tmp" "$OUTPUT" || die "Doel bestaat al of kan niet veilig worden aangemaakt: $OUTPUT"
rm -- "$tmp"
trap - EXIT
printf 'Configuratie geschreven: %s\n' "$OUTPUT"
printf 'Review het bestand en installeer het daarna als root-owned mode 0600.\n'
