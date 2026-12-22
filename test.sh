#!/bin/bash
# Isolated functional tests. No production config, system services or mail.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
if (( EUID != 0 )); then
    # Map current user to namespace root; no host root privileges.
    exec unshare -Ur bash "$PWD/test.sh"
fi
SCRIPT=$PWD/security-check.sh
"$PWD/update.pl" --help >/dev/null
umask 077
perl -c "$SCRIPT"
perl -c ./configure.sh
FIXTURE=$(mktemp -d)
trap 'rm -rf -- "$FIXTURE"' EXIT
./install.pl --help >/dev/null
mkdir -p "$FIXTURE/bin" "$FIXTURE/host"/{etc/logrotate.d,usr/local/sbin,var/lib,var/log}
perl - "$FIXTURE" > "$FIXTURE/install-output" <<'PERL'
package Installer;
require './install.pl';
package Updater;
require './update.pl';
use strict;
use warnings;
my $dir = shift;
my $root = "$dir/host";
use Fcntl qw(:flock);
sub write_test {
    open my $fh, '>', $_[0] or die $!;
    print $fh $_[1] or die $!;
    close $fh or die $!;
}
sub read_test {
    open my $fh, '<', $_[0] or die $!;
    local $/;
    return <$fh>;
}
my @files = release_files($root);
validate_release(@files);
Installer::install_release($root);
die "Install differs" if release_differs(@files);
eval { Installer::install_release($root) };
die "Reinstallation allowed" unless $@ =~ /Refusing to overwrite/;
my $config = "$root/etc/security-check/security.ini";
die unless ((stat $config)[2] & 0777) == 0600;
my $local = read_test($config) . "\n# local settings\n";
write_test($config, $local);
my $scanner = $files[0][1];
die unless version_from($scanner) =~ /^\d+\.\d+\.\d+$/;
die unless version_is_older('1.2', '1.2.1') && !version_is_older('1.2.1', '1.2');
update_release($root, {});
write_test($scanner, "VERSION=999.0\n");
eval { update_release($root, {}) };
die "Downgrade allowed" unless $@ =~ /Refusing downgrade/;
write_test($scanner, read_test('security-check.sh') . "# changed\n");
my $changed = read_test($scanner);
my $missing = $files[2][1];
rename $missing, "$dir/logrotate" or die $!;
die unless release_differs(@files);
update_release($root, {'--dry-run' => 1});
die if -e "$root/var/lib/security-check/update-backups" || -e $missing;
{
    open my $lock, '>', "$root/var/lib/security-check/lock" or die $!;
    flock($lock, LOCK_EX) or die $!;
    eval { update_release($root, {}) };
    die "Update ignored lock" unless $@ =~ /retry later/;
}
# Force an audit failure after replacement, then verify rollback.
my $audit = "$root/var/log/security-check/audit.log";
mkdir $audit or die $!;
{
    local $SIG{__WARN__} = sub { print @_ };
    eval { update_release($root, {}) };
    die "Expected audit failure" unless $@ =~ /Cannot open audit log/;
}
rmdir $audit or die $!;
die "Rollback failed" if -e $missing || read_test($scanner) ne $changed;
update_release($root, {});
die if release_differs(@files) || read_test($config) ne $local;
die unless read_test($audit) =~ /updated security-check/;
update_release($root, {'--force' => 1});
my @updates = read_test($audit) =~ /updated security-check/g;
die "Force did not reinstall" unless @updates == 2;
PERL
echo 'PASS: installation, update, dry run, downgrade protection, scan lock and rollback'
GENERATED=$FIXTURE/generated.ini
"$PWD/configure.sh" --defaults --output "$GENERATED" >/dev/null
[[ $(stat -c %a "$GENERATED") == 600 ]]
"$SCRIPT" --check-config security.ini
"$SCRIPT" --check-config "$GENERATED"
perl - <<'PERL'
require './security-check.sh';
my %values = parse_ini(<<'INI');
[security-check]
; Keep standard quick paths
QUICK_PATHS += /extra # literal
APP_PATHS = /one
APP_PATHS = /two with spaces
SSH_UNITS =
INI
die unless grep { $_ eq '/etc/passwd' } @{$values{QUICK_PATHS}};
die unless $values{QUICK_PATHS}[-1] eq '/extra # literal';
die unless join('|', @{$values{APP_PATHS}}) eq '/one|/two with spaces';
die if @{$values{SSH_UNITS}};
for my $bad ('UNKNOWN=1', 'CHECK_TEMP+=1', "CHECK_TEMP=0\nCHECK_TEMP=1",
             "APP_PATHS=/a\nAPP_PATHS+=/b", 'APP_PATHS="/bad\x00"', 'APP_PATHS="/open',
             '[unexpected]', 'source ./settings') {
    eval { parse_ini("[security-check]\n$bad\n") };
    die "Invalid INI accepted: $bad" unless $@;
}
PERL
printf '[security-check]\nSCAN_TIMEOUT=0\n' > "$FIXTURE/invalid.ini"
rc=0
"$SCRIPT" --check-config "$FIXTURE/invalid.ini" >/dev/null 2>&1 || rc=$?
[[ $rc == 2 ]]
if "$PWD/configure.sh" --defaults --output "$GENERATED" > /dev/null 2>&1; then
    echo 'FAIL: configurator overwrote an existing file'
    exit 1
fi
# A literal path must survive the wizard and INI loading without expansion.
literal="$FIXTURE/a'b "'$(printf expanded)'
{
    printf 'y\n%s\n' "$literal"
    printf '\n%.0s' {1..35}
} | ./configure.sh --no-discover --output "$FIXTURE/custom.ini" >/dev/null 2>&1
perl - "$FIXTURE/custom.ini" "$literal" <<'PERL'
require './security-check.sh';
load_config($ARGV[0]);
my @paths = list('APP_PATHS');
die unless @paths == 1 && $paths[0] eq $ARGV[1];
PERL
perl -e 'require "./configure.sh"; print "[security-check]\nAPP_PATHS=", ini_value($ARGV[0]), "\n"' \
    $'/file"\\name\nCHECK_TEMP=0 ' > "$FIXTURE/escaped.ini"
perl - "$FIXTURE/escaped.ini" <<'PERL'
require './security-check.sh';
my %settings = parse_ini(contents($ARGV[0]));
die unless $settings{CHECK_TEMP} == 1 && $settings{APP_PATHS}[0] eq "/file\"\\name\nCHECK_TEMP=0 ";
PERL
DISCOVERED=$FIXTURE/discovered.ini
"$PWD/configure.sh" --discover --defaults --output "$DISCOVERED" >/dev/null 2>&1
"$SCRIPT" --check-config "$DISCOVERED"
INTERACTIVE=$FIXTURE/interactive.ini
# Default interactive workflow: accept discovery and leave email empty.
printf '\n\n' | "$PWD/configure.sh" --output "$INTERACTIVE" > "$FIXTURE/wizard-output" 2>&1
cmp "$DISCOVERED" "$INTERACTIVE"
grep -Fq 'Discovery summary' "$FIXTURE/wizard-output"
grep -Fq 'Customize paths and advanced checks first?' "$FIXTURE/wizard-output"
printf '\nadmin@example.org\ny\n' | "$PWD/configure.sh" --output "$FIXTURE/mail.ini" > "$FIXTURE/mail-output" 2>&1
grep -qx 'MAIL_ATTACH=1' "$FIXTURE/mail.ini"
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
    perl - "$WEB_FIXTURE" <<'PERL'
require './configure.sh';
my $root = shift;
discover_web_config($root);
sub contains {
    my ($key, $path) = @_;
    die "Missing $path in $key" unless grep { $_ eq "$root/$path" } @{$settings{$key}};
}
contains('CONFIG_WEB_ROOTS', $_) for ('data/www/site/public', 'opt/site root', 'custom/site');
die unless @{$settings{CONFIG_WEB_ROOTS}} == 3;
contains('UPLOAD_ROOTS', 'data/www/site/public/uploads');
contains('COMMON_WEB_ROOTS', $_) for ('data/www/other-site', 'opt/www/another-site');
die unless @{$settings{WEB_ROOTS}} == 5;
contains('QUICK_APP_PATHS', 'etc/nginx');
PERL
)
perl - "$DISCOVERED" <<'PERL'
require './security-check.sh';
load_config($ARGV[0]);
die if list(qw(ALLOWED_SSH_IPS ALLOWED_REMOTE_IPS EXCLUDE_PATHS));
PERL
CONFIG=$FIXTURE/security.ini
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
printf 'comma\n' > "$FIXTURE/full/a,b"
printf 'special\n' > "$FIXTURE/full/"$'line\nbreak'
ln -s /nonexistent "$FIXTURE/full/link"
printf 'tcp LISTEN 0 128 127.0.0.1:22 0.0.0.0:*\n' > "$FIXTURE/ss"
cat > "$CONFIG" <<CONF
[security-check]
QUICK_PATHS=$FIXTURE/quick
FULL_PATHS=$FIXTURE/full
SUID_ROOTS=$FIXTURE/full
APP_PATHS=
WEB_ROOTS=$FIXTURE/web
WEB_CONFIG_PATHS=
APACHE_AUTO_LOGS=0
EXCLUDE_PATHS=$FIXTURE/web/cache
EXCLUDE_PATHS=$FIXTURE/web/uploads
UPLOAD_ROOTS=$FIXTURE/web/uploads
WEB_CODE_ROOTS=$FIXTURE/code
WEB_SERVICE_USERS=
APACHE_LOG_DIRS=$FIXTURE/apache
APACHE_VHOST_DIRS=$FIXTURE/vhosts
APACHE_DEFAULT_LOG_DIR=$FIXTURE/apache
APACHE_LOGS=$FIXTURE/apache/access.log
APACHE_5XX_THRESHOLD=2
CHECK_OUTBOUND=1
OUTBOUND_MODE=likely-outbound
ALLOWED_REMOTE_IPS=192.0.2.10
ALLOWED_REMOTE_IPS=2001:db8::10

SSH_UNITS=
GITEA_UNITS=
CHECK_TEMP=0
CHECK_DPKG=0
CHECK_UPDATES=0
CHECK_CVE=0
CONF
chmod 600 "$CONFIG"
# Mock unstable host-dependent inventory, keep real manifest hashing,
# filesystem traversal, config, baseline, log, lock and scanning code.
cat > "$FIXTURE/run.pl" <<'PERL'
require './security-check.sh';
my $fixture = shift;
$CONFIG = "$fixture/security.ini";
$STATE = "$fixture/state";
$LOG = "$fixture/log";
*open_mail = sub {
    open my $mail, '>', "$fixture/mail" or die $!;
    return $mail;
};
*home_paths = sub { () };
*accounts = *processes = sub {};
$ENV{PATH} = "$fixture/bin:$ENV{PATH}";
exit execute(@ARGV);
PERL
cat > "$FIXTURE/bin/ss" <<'MOCK'
#!/bin/bash
name=ss
[[ $* == *established* ]] && name=established
cat -- "${0%/*}/../$name"
MOCK
chmod 700 "$FIXTURE/bin/ss"
run() {
    local expected=$1 actual=0
    shift
    perl "$FIXTURE/run.pl" "$FIXTURE" "$@" > "$FIXTURE/result" 2>&1 || actual=$?
    if [[ $actual != "$expected" ]]; then
        cat "$FIXTURE/result"; echo "FAIL: $* expected=$expected actual=$actual"; exit 1
    fi
}
has() { grep -Fq -- "$1" "$FIXTURE/result" || { cat "$FIXTURE/result"; echo "FAIL: expected $1"; exit 1; }; }
(
    flock -n 9
    run 75 --quick
) 9>"$STATE/lock"
run 2 --quick
has 'No approved baseline'
cp "$CONFIG" "$FIXTURE/no-mail.ini"
printf '\nMAIL_TO=admin@example.org\nMAIL_REPEAT=1\n' >> "$CONFIG"
run 2 --quick
grep -q '^Subject:' "$FIXTURE/mail"
if grep -q 'attachment' "$FIXTURE/mail"; then exit 1; fi
printf 'MAIL_ATTACH=1\n' >> "$CONFIG"
run 2 --quick
grep -q '^Content-Disposition: attachment; filename="security-check-quick.txt"' "$FIXTURE/mail"
awk '/^Content-Transfer-Encoding: base64/{body=1; next} /^--/{body=0} body' "$FIXTURE/mail" |
    base64 -d | cmp - "$FIXTURE/result"
mv "$FIXTURE/no-mail.ini" "$CONFIG"
run 0 --candidate
has 'Not approved'
id=$(awk '/^Candidate:/ {print $2}' "$FIXTURE/result")
digest=$(awk '/^SHA256:/ {print $2}' "$FIXTURE/result")
[[ ! -e $STATE/current ]]
run 0 --review "$id"
has 'quick.tsv'
has 'a\,b'
has "line\n"
run 2 --approve "$id" "$(printf '%064d' 0)"
has 'Digest mismatch'
run 0 --approve "$id" "$digest"
run 0 --status
has "Approved: $id"
run 0 --quick
run 0 --full
# Exercise the notifier on the same clean report twice without changing baseline scope.
perl - "$FIXTURE" <<'PERL'
require './security-check.sh';
my $dir = shift;
$STATE = "$dir/state";
my @mail;
*open_mail = sub { push @mail, ''; open my $fh, '>', \$mail[-1] or die; return $fh };
for my $mode (qw(summary findings full)) {
    write_file("$dir/mail-config", "[security-check]\nMAIL_TO=test\@example.org\nMAIL_MODE=$mode\nMAIL_DAILY=1\n");
    load_config("$dir/mail-config");
    write_file("$dir/mail-report", "WARN  repeated: one\nWARN  repeated: two\nINFO  private\nSUMMARY warnings=2 errors=0\n");
    notify_mail(1, 'full', "$dir/mail-report");
    notify_mail(1, 'full', "$dir/mail-report");
    die unless @mail == 1 && $mail[0] =~ /SUMMARY/;
    die if ($mail[0] =~ /2 occurrences/ ? 1 : 0) != ($mode eq 'findings');
    die if ($mail[0] =~ /attachment/ ? 1 : 0) != ($mode eq 'full');
    write_file("$dir/mail-report", "SUMMARY warnings=0 errors=0\n");
    notify_mail(0, 'full', "$dir/mail-report") for 1..2;
    die unless @mail == ($mode eq 'summary' ? 2 : 1);
    @mail = ();
}
PERL
cp "$CONFIG" "$FIXTURE/base.ini"
sed -i 's/^SSH_UNITS=$/SSH_UNITS=ssh.service/' "$CONFIG"
printf 'ALLOWED_SSH_IPS=192.0.2.128/25\nALLOWED_SSH_IPS=2001:db8:0:1::/64\n' >> "$CONFIG"
cat > "$FIXTURE/bin/journalctl" <<'MOCK'
#!/bin/bash
echo 'Accepted publickey for root from 192.0.2.129 port 22 ssh2'
echo 'Accepted publickey for user from 2001:db8:0:1::2 port 22 ssh2'
echo 'Accepted publickey for user from 192.0.2.127 port 22 ssh2'
echo 'Accepted publickey for user from 192.0.2.127 port 23 ssh2'
MOCK
chmod 700 "$FIXTURE/bin/journalctl"
run 1 --quick
has 'INFO  SSH accepted login: user=root ip=192.0.2.129 count=1'
has 'INFO  SSH accepted login: user=user ip=2001:db8:0:1::2 count=1'
has 'WARN  SSH accepted login: user=user ip=192.0.2.127 count=2'
echo 'ALLOWED_SSH_IPS=::1/129' >> "$CONFIG"
run 2 --quick
has 'Invalid ALLOWED_SSH_IPS'
cp "$FIXTURE/base.ini" "$CONFIG"

# Synthetic Debian metadata, no network or access to the host package inventory.
sed -i 's/CHECK_CVE=0/CHECK_CVE=1/' "$CONFIG"
printf 'CVE_BACKEND=debsecan\nCVE_KEV_FILE=%s/kev\nCVE_MAX_LINES=1\n' "$FIXTURE" >> "$CONFIG"
echo '{"vulnerabilities":[{"cveID":"CVE-2025-1111"}]}' > "$FIXTURE/kev"
cat > "$FIXTURE/bin/debsecan" <<'MOCK'
#!/bin/bash
cat "${0%/*}/../details"
MOCK
cat > "$FIXTURE/bin/dpkg-query" <<'MOCK'
#!/bin/bash
cat "${0%/*}/../installed"
MOCK
cat > "$FIXTURE/bin/apt-cache" <<'MOCK'
#!/bin/bash
suite=$(sed -n 's/^VERSION_CODENAME=//p' /etc/os-release)
if [[ ${!#} == policy ]]; then
    echo " 500 https://mirror.example $suite/main amd64 Packages"
    echo "     release o=Debian,n=$suite,l=Debian"
    echo " 500 https://packages.example $suite/main amd64 Packages"
    echo "     release o=Other,n=$suite"
else
    while read -r status package source version srcver; do
        repo=mirror
        [[ $package == external ]] && repo=packages
        echo "$package:"
        echo "  Installed: $version"
        echo "  Candidate: 2"
        echo " *** $version 500"
        echo "        500 https://$repo.example $suite/main amd64 Packages"
        echo "     2 500"
        echo "        500 https://mirror.example $suite/main amd64 Packages"
    done < "${0%/*}/../installed"
fi
MOCK
chmod 700 "$FIXTURE/bin/"{debsecan,dpkg-query,apt-cache}
cat > "$FIXTURE/installed" <<'PKG'
installed liba shared 1 1
installed libb shared 1 1
installed php8.2-cli php8.2 8.2+0~sury.org+1 8.2
installed mariadb-server mariadb 1:11.4+maria~deb12 11
installed external other 9 9
installed libx x 1 1
PKG
while read -r status name source version srcver; do
    echo "CVE-2025-1111 (high urgency)"
    echo "  installed: $name $version"
    echo "             (built from $source $srcver)"
    if [[ $source == shared ]]; then
        echo '  fixed on branch:   shared 2 (source package)'
        echo '  fix is available for the selected suite (bookworm)'
    fi
done < "$FIXTURE/installed" > "$FIXTURE/details"
run 1 --full
has 'UPDATE=1 VULNERABLE=1 UNVERIFIED=3 new=5'
has 'UPDATE CVE-2025-1111 source=shared urgency=high KEV=yes'
for vendor in Sury MariaDB third-party; do
    grep -Fq "origin=$vendor" "$LOG/audit.log"
done
if grep -Fq 'INFO  CVE detail:' "$FIXTURE/result"; then exit 1; fi
has 'Additional CVE details in local report: 4'
sed -i 's/high urgency/low urgency/g' "$FIXTURE/details"
run 1 --full
has 'new=0 changed=5'
cp "$FIXTURE/details" "$FIXTURE/valid"
echo 'bad response' > "$FIXTURE/details"
run 2 --full
has 'Unrecognized debsecan'
sed -i 's/shared 1 1/shared 2 2/g' "$FIXTURE/installed"
tail -n +11 "$FIXTURE/valid" > "$FIXTURE/details"
run 1 --full
has 'CVE resolved: FIXED CVE-2025-1111 source=shared'
has 'resolved=1 unchanged=4'
: > "$FIXTURE/details"
run 1 --full
has 'UNVERIFIED=4'
has 'absent-from-feed'
printf 'MAIL_TO=admin@example.org\nMAIL_MODE=findings\n' >> "$CONFIG"
cp "$FIXTURE/valid" "$FIXTURE/details"
run 1 --full
grep -q 'Debian CVEs:' "$FIXTURE/mail"
echo preserved > "$FIXTURE/mail"
run 1 --full
grep -qx preserved "$FIXTURE/mail"
echo '{}' > "$FIXTURE/kev"
run 2 --full
has 'Cannot read trusted CISA KEV catalog'
mv "$FIXTURE/base.ini" "$CONFIG"
echo 'PASS: mail modes, daily suppression, SSH CIDR and Debian CVE transitions'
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
perl - "$FIXTURE/web/uploads" <<'PERL'
use IO::Compress::Zip qw(zip);
use IO::Compress::Gzip qw(gzip);
my $dir = shift;
sub save { open my $fh, '>', "$dir/$_[0]" or die; print $fh $_[1] }
sub packed {
    my ($name, $body) = @_;
    zip \$body => \my $out, Name => $name or die;
    return $out;
}
save('espocrm-id', packed('word/document.xml', '<doc/>'));
save('odf-id', packed('mimetype', 'application/vnd.oasis.opendocument.text'));
save('image-id', "GIF89a\0\1<?=\x80");
save('pdf-id', "%PDF-1.6\n\0<?php \x80\0");
save('exe-id', "\x7fELF\0");
save('poly-id', "GIF89a\0<?php echo 1; ?>");
save('nest-id', packed('one', packed('two', '<?php /* fixture */')));
save('deep-id', packed('one', packed('two', packed('three', 'x'))));
save('unsupported-id', "7z\xbc\xaf\x27\x1c");
save('broken-id', "PK\x03\x04bad");
save('large-id', packed('large', 'x' x (16*1024*1024+1)));
gzip \"#!/bin/sh\n" => "$dir/gzip-id" or die;
my $z = IO::Compress::Zip->new("$dir/zip-id", Name => 'readme') or die;
$z->print('plain');
$z->newStream(Name => '../hidden.php') or die;
$z->print('fixture');
$z->close;
PERL
chmod 666 "$FIXTURE/code/app.php"
cat > "$FIXTURE/apache/access.log" <<'LOGS'
192.0.2.2 - - [21/Dec/2026:12:00:00 +0000] "GET /.env HTTP/1.1" 200 44 "-" "-"
192.0.2.2 - - [21/Dec/2026:12:00:01 +0000] "GET /abc HTTP/1.1" 500 44 "-" "-"
192.0.2.2 - - [21/Dec/2026:12:00:02 +0000] "GET /abc HTTP/1.1" 503 44 "-" "-"
192.0.2.2 - - [now] "GET /.git/config?token=SECRET HTTP/1.1" 403 0
192.0.2.2 - - [now] "GET /Xenv HTTP/1.1" 200 0 "-" "/.env"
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
has '1 probe-pattern requests without 2xx'
has 'GET /.git/ (403)'
has '1 suspicious request(s) with 2xx'
has 'GET /.env (200)'
has 'OOXML=1'
has 'ODF=1'
has 'PDF=1'
has 'Suspicious image polyglot'
has 'Executable content in upload: '
has 'uploads/exe-id'
has 'uploads/gzip-id!'
has 'nest-id!one!two'
has 'depth limit'
has 'unsupported format'
has 'size limit'
has 'invalid, encrypted or unsupported'
has 'Unsafe archive path'
has 'zip-id!../hidden.php'
if grep -Eq 'SECRET|uploads/(image-id|pdf-id|espocrm-id|odf-id)' "$FIXTURE/result"; then exit 1; fi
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
mv "$FIXTURE/ss" "$FIXTURE/ss.off"
run 2 --candidate
has 'Incomplete candidate'
# Insecure config rejected.
chmod 666 "$CONFIG"
run 2 --quick
has 'Missing or insecure configuration'
echo 'PASS: baseline, socket allowlist, Apache vhost discovery/status, upload content/name/control/symlink, immutable code permissions, SUID, exclusion, tamper and failure tests'
