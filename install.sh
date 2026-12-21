#!/bin/bash
# First-time install only. Does not enable timers or approve a baseline.
set -euo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
(( EUID == 0 )) || { echo "Run as root" >&2; exit 2; }
for c in bash find sort stat sha256sum readlink timeout flock ss journalctl dpkg apt-get grep diff cmp awk sed systemctl; do
    command -v "$c" >/dev/null || { echo "Missing dependency: $c" >&2; exit 2; }
done
targets=(/usr/local/sbin/security-check.sh /usr/local/sbin/security-check-configure /etc/security-check/security.conf /etc/logrotate.d/security-check)
for f in systemd/*; do targets+=("/etc/systemd/system/${f##*/}"); done
for f in "${targets[@]}" /var/lib/security-check /var/log/security-check /etc/security-check; do
    if [[ -e $f || -L $f ]]; then echo "Refusing to overwrite existing $f. See README for update." >&2; exit 2; fi
done
install -d -o root -g root -m 0700 /etc/security-check /var/lib/security-check /var/lib/security-check/candidates /var/log/security-check
install -o root -g root -m 0755 security-check.sh /usr/local/sbin/security-check.sh
install -o root -g root -m 0755 configure.sh /usr/local/sbin/security-check-configure
install -o root -g root -m 0600 security.conf /etc/security-check/security.conf
install -o root -g root -m 0644 security-check.logrotate /etc/logrotate.d/security-check
for f in systemd/*; do install -o root -g root -m 0644 "$f" "/etc/systemd/system/${f##*/}"; done
systemctl daemon-reload
echo 'Installed. Edit security.conf or generate a reviewed replacement with security-check-configure; timers are NOT enabled.'
