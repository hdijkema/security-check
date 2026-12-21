#!/bin/bash
# Safely update an existing security-check installation from this source tree.
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C

FORCE=0
DRY_RUN=0
LEAVE_STOPPED=0
UPDATING=0
COMMITTED=0
BACKUP=
QUICK_WAS_ACTIVE=0
FULL_WAS_ACTIVE=0

usage() {
    cat <<'HELP'
Usage: update.sh [--dry-run] [--force] [--leave-stopped]

Update an existing security-check installation from the files in the same
source directory as this script.

Options:
  --dry-run        Validate and show the planned update without changing files
                   or stopping timers.
  --force          Reinstall identical files or allow installing an older
                   version. Use only after reviewing the release carefully.
  --leave-stopped  Do not restart timers that were active before the update.
  --help, -h       Show this help text.

The host-specific configuration, candidates, approved baseline and audit logs
are never replaced. A private rollback backup is retained under
/var/lib/security-check/update-backups/.
At the same version, changed release files are installed and identical files
produce a successful "already up to date" result.
HELP
}

say() { printf '%s\n' "$*"; }
die() { printf 'ERROR %s\n' "$*" >&2; exit 2; }

version_from() {
    local file=$1 version
    version=$(sed -n 's/^VERSION=\([0-9][0-9A-Za-z._-]*\)$/\1/p' "$file")
    [[ -n $version && $version != *$'\n'* ]] || return 1
    printf '%s\n' "$version"
}

version_is_older() {
    local proposed=$1 installed=$2 first
    [[ $proposed != "$installed" ]] || return 1
    first=$(printf '%s\n%s\n' "$proposed" "$installed" | sort -V | head -n 1)
    [[ $first == "$proposed" ]]
}

declare -a SOURCES=(
    security-check.sh
    configure.sh
    security-check.logrotate
    systemd/security-check-quick.service
    systemd/security-check-full.service
    systemd/security-check-quick.timer
    systemd/security-check-full.timer
)
declare -a TARGETS=(
    /usr/local/sbin/security-check.sh
    /usr/local/sbin/security-check-configure
    /etc/logrotate.d/security-check
    /etc/systemd/system/security-check-quick.service
    /etc/systemd/system/security-check-full.service
    /etc/systemd/system/security-check-quick.timer
    /etc/systemd/system/security-check-full.timer
)
declare -a MODES=(0755 0755 0644 0644 0644 0644 0644)

release_differs() {
    local i
    for i in "${!TARGETS[@]}"; do
        if ! cmp -s -- "${SOURCES[$i]}" "${TARGETS[$i]}"; then
            return 0
        fi
    done
    return 1
}

cleanup_staging() {
    local target
    for target in "${TARGETS[@]}"; do
        [[ -e $target.security-check-update.$$ || -L $target.security-check-update.$$ ]] &&
            rm -f -- "$target.security-check-update.$$"
    done
    return 0
}

restore_backup() {
    local i target saved
    (( UPDATING && ! COMMITTED )) || return 0
    printf 'ERROR Update failed; restoring files from %s\n' "$BACKUP" >&2
    for i in "${!TARGETS[@]}"; do
        target=${TARGETS[$i]}
        saved=$BACKUP/root$target
        if [[ -f $saved && ! -L $saved ]]; then
            cp -a -- "$saved" "$target.security-check-update.$$"
            mv -T -- "$target.security-check-update.$$" "$target"
        elif [[ -f $BACKUP/absent/${i} ]]; then
            rm -f -- "$target"
        fi
    done
    systemctl daemon-reload || true
    (( QUICK_WAS_ACTIVE )) && systemctl start security-check-quick.timer || true
    (( FULL_WAS_ACTIVE )) && systemctl start security-check-full.timer || true
}

on_exit() {
    local rc=$?
    cleanup_staging
    (( rc == 0 )) || restore_backup
    exit "$rc"
}

validate_source() {
    local source
    for source in "${SOURCES[@]}"; do
        [[ -f $source && ! -L $source ]] || die "Missing or unsafe release file: $source"
    done
    for source in security-check.sh configure.sh install.sh update.sh test.sh security.conf; do
        bash -n "$source" || die "Bash syntax check failed: $source"
    done
    [[ -x configure.sh ]] || die "configure.sh is not executable"
    if command -v systemd-analyze >/dev/null 2>&1; then
        systemd-analyze verify systemd/*.service systemd/*.timer >/dev/null ||
            die "systemd unit verification failed"
    fi
}

validate_installation() {
    local target uid mode
    [[ -f /usr/local/sbin/security-check.sh && ! -L /usr/local/sbin/security-check.sh ]] ||
        die "No safe existing installation found"
    [[ -f /etc/security-check/security.conf && ! -L /etc/security-check/security.conf ]] ||
        die "Missing or unsafe active configuration"
    read -r uid mode < <(stat -c '%u %a' /etc/security-check/security.conf)
    [[ $uid == 0 ]] && (( (8#$mode & 022) == 0 )) ||
        die "Active configuration must be root-owned and not group/world-writable"
    for target in "${TARGETS[@]}"; do
        [[ ! -L $target ]] || die "Refusing symlink target: $target"
    done
    # Load the new scanner and validate the existing trusted configuration with
    # its new defaults and validation rules. This does not run a scan.
    (
        # shellcheck source=/dev/null
        source ./security-check.sh
        CONFIG=/etc/security-check/security.conf
        read_config
    ) || die "Existing configuration is incompatible with the new scanner"
}

make_backup() {
    local i target destination
    BACKUP=/var/lib/security-check/update-backups/$(date -u +%Y%m%dT%H%M%SZ)-$$
    install -d -o root -g root -m 0700 "$BACKUP/root" "$BACKUP/absent"
    for i in "${!TARGETS[@]}"; do
        target=${TARGETS[$i]}
        if [[ -f $target && ! -L $target ]]; then
            destination=$BACKUP/root$target
            install -d -o root -g root -m 0700 "${destination%/*}"
            cp -a -- "$target" "$destination"
        else
            : > "$BACKUP/absent/${i}"
        fi
    done
    install -d -o root -g root -m 0700 "$BACKUP/root/etc/security-check"
    cp -a -- /etc/security-check/security.conf "$BACKUP/root/etc/security-check/security.conf"
}

install_release() {
    local i source target mode staged
    for i in "${!TARGETS[@]}"; do
        source=${SOURCES[$i]}
        target=${TARGETS[$i]}
        mode=${MODES[$i]}
        staged=$target.security-check-update.$$
        install -o root -g root -m "$mode" "$source" "$staged"
        mv -T -- "$staged" "$target"
    done
}

main() {
    local installed_version proposed_version target source i
    while (( $# )); do
        case $1 in
            --dry-run) DRY_RUN=1;;
            --force) FORCE=1;;
            --leave-stopped) LEAVE_STOPPED=1;;
            --help|-h) usage; return 0;;
            *) die "Unknown argument: $1";;
        esac
        shift
    done

    (( EUID == 0 )) || die "Run as root"
    cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
    validate_source
    validate_installation
    proposed_version=$(version_from security-check.sh) || die "Cannot read release version"
    installed_version=$(version_from /usr/local/sbin/security-check.sh) || die "Cannot read installed version"

    if (( ! FORCE )); then
        version_is_older "$proposed_version" "$installed_version" &&
            die "Refusing downgrade from $installed_version to $proposed_version; use --force"
        if [[ $proposed_version == "$installed_version" ]]; then
            if release_differs; then
                say "Version $proposed_version is installed, but release files differ; updating."
            else
                say "Version $proposed_version is already up to date."
                return 0
            fi
        fi
    fi

    say "Installed version: $installed_version"
    say "Release version:   $proposed_version"
    say 'Files to update:'
    for i in "${!TARGETS[@]}"; do
        source=${SOURCES[$i]}; target=${TARGETS[$i]}
        printf '  %s -> %s\n' "$source" "$target"
    done
    say 'Preserved: /etc/security-check/security.conf, state, candidates, baseline and logs'
    (( ! DRY_RUN )) || { say 'Dry run complete; no files or services changed.'; return 0; }

    make_backup
    UPDATING=1
    systemctl is-active --quiet security-check-quick.timer && QUICK_WAS_ACTIVE=1 || true
    systemctl is-active --quiet security-check-full.timer && FULL_WAS_ACTIVE=1 || true
    systemctl stop security-check-quick.timer security-check-full.timer
    if systemctl is-active --quiet security-check-quick.service security-check-full.service; then
        die "A security check is still running; wait for it to finish and retry"
    fi

    install_release
    systemctl daemon-reload
    if (( ! LEAVE_STOPPED )); then
        (( QUICK_WAS_ACTIVE )) && systemctl start security-check-quick.timer || true
        (( FULL_WAS_ACTIVE )) && systemctl start security-check-full.timer || true
    fi
    printf 'INFO  updated security-check %s -> %s UTC=%s backup=%s\n' \
        "$installed_version" "$proposed_version" "$(date -u +%FT%TZ)" "$BACKUP" >> /var/log/security-check/audit.log
    COMMITTED=1
    say "Updated security-check $installed_version -> $proposed_version"
    say "Rollback backup retained at: $BACKUP"
    if (( LEAVE_STOPPED )); then
        say 'Timers were left stopped as requested.'
    fi
    return 0
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    trap on_exit EXIT
    main "$@"
fi
