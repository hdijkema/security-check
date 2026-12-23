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
FIXTURE=$(mktemp -d /tmp/security-check.XXXXXXXX)
trap 'rm -rf -- "$FIXTURE"' EXIT
# Exercise binary collisions and verified uploads independently of host services.
perl - "$FIXTURE" <<'PERL'
use strict;
use warnings;
require './security-check.sh';
die unless php_support('7.4', '2026-12-22') eq 'EOL';
die unless php_support('8.2', '2026-12-31') eq 'supported-through-2026-12-31';
die unless php_support('8.2', '2027-01-01') eq 'EOL';
die unless php_support('9.0', '2027-01-01') eq 'unknown';
my $dir = shift;
my $file = "$dir/test.php";
my $php = '<?php echo "installer"; ?>';
my $config = "$dir/verify.ini";
write_file($config, "[security-check]\nUPLOAD_VERIFIED=" . Digest::SHA::sha256_hex($php) . " $file\n");
load_config($config);
sub inspect {
    my ($path, $data) = @_;
    write_file($path, $data);
    my $output = '';
    open my $log, '>', \$output or die;
    local *STDOUT = $log;
    my $type = inspect_upload($path);
    return "$type $output";
}
my $ok = inspect($file, $php);
die $ok unless $ok =~ /Verified upload/ && $ok !~ /WARN/;
die unless inspect("$dir/other.php", $php) =~ /WARN  Script-like/;
die unless inspect($file, "$php ") =~ /hash mismatch/;
my $shell = '<?php eval($input); ?>';
write_file($config, "[security-check]\nUPLOAD_VERIFIED=" . Digest::SHA::sha256_hex($shell) . " $file\n");
load_config($config);
die unless inspect($file, $shell) =~ /WARN  Possible PHP webshell/;
my $blob = "$dir/binary";
for my $tag ("<?=\0\x81", "<?=xyz;", "<?=\x80; ?>", "<?php \x01", "<?=;") {
    for my $example (["OLE/CFB", "\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "\0"],
                     ["JPEG", "\xff\xd8\xff\xe0", "\xff\xd9"],
                     ["PNG", "\x89PNG\r\n\x1a\n", "IEND\xaeB\x60\x82"],
                     ["PDF", "%PDF-1.6\nstream\n", "\nendstream\n%%EOF"]) {
        my ($type, $start, $end) = @$example;
        my $got = inspect($blob, "$start\0\x91$tag\x8a$end");
        die $got unless $got eq "$type ";
    }
}
die unless inspect($blob, "GIF89a\0<?=\$item ?>") =~ /polyglot/;
die unless inspect($blob, "%PDF-1.6\n%%EOF\n" . $shell) =~ /polyglot/;
die unless inspect($blob, "\xff\xd8\xff\xe0" . ('x' x 150000) . "\xff\xd9\x7fELF\2\1\1") =~ /Embedded executable/;
die unless inspect($blob, "%PDF-1.6\nno end") =~ /Structural anomaly/;
write_file($config, "[security-check]\nUPLOAD_VERIFIED=invalid $file\n");
eval { load_config($config) };
die unless $@ =~ /Invalid UPLOAD_VERIFIED/;
my $pe = "MZ" . ("\0" x 58) . pack('V', 64) . "PE\0\0";
die unless inspect($blob, "GIF89a\x00MZ" . ("x" x 64) . $pe) =~ /Embedded executable/;
die unless inspect($blob, "\x90\x91<?=random;\x8a") eq 'binary ';
my $pkg = { sample => { binary => { '1' => '1' } } };
my $policy = { binary => { candidates => { '2' => 1 },
    origins => { '1' => { Debian => 1 }, '2' => { Debian => 1 } } } };
my $entry = "CVE-2025-1234\n  installed: binary 1\n             (built from sample 1)\n" .
    "  fixed on branch:   sample 2 (source package)\n" .
    "  fix is available for the selected suite (other)\n";
my $group = debsecan_entries($entry, 'bookworm')->{'CVE-2025-1234 sample'};
die unless classify_cve($group, $pkg, $policy, undef, 0) eq 'UNVERIFIED';
my $vector = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H';
die unless cvss3_critical($vector);
die unless preventive_priority({severity=>'critical',vector=>$vector},'possible-public',0,0.2,'none') eq 'URGENT';
die unless preventive_priority({severity=>'critical',vector=>$vector},'public',0,0.2,'required') eq 'HIGH';
die if preventive_priority({severity=>'critical',vector=> 'CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'},'public',0,0.2,'none') eq 'URGENT';
die unless advisory_range('2.3.4','>= 2.0.0, < 2.4.0');
die if advisory_range('2.4.0','>= 2.0.0, < 2.4.0');
die if defined advisory_range('2.3.4','~2.3');
my $component = component_spec("nextcloud|$dir|auto|upstream|auto|required|auto");
write_file("$dir/version.php", '<?php $OC_VersionString = "30.0.4";');
die unless component_version($component) eq '30.0.4';
die unless exposure_evidence($component,['0.0.0.0:443'],[$dir]) eq 'possible-public';
die unless exposure_evidence($component,[],[$dir]) eq 'unknown';
write_file("$dir/site.conf", "<VirtualHost *:9443>\nDocumentRoot \"$dir\"\n</VirtualHost>\n");
my ($webroots,$webports)=web_exposure_config("$dir/site.conf");
die unless grep { $_ == 9443 } @$webports;
die unless exposure_evidence($component,['0.0.0.0:9443'],$webroots,$webports) eq 'possible-public';
{
    no warnings qw(redefine once);
    my $followed = 0;
    local *advisory_json = sub {
        my ($url,$query,$link) = @_;
        return {vulns=>[{id=>'GHSA-abcd-efgh-ijkl',aliases=>['CVE-2025-1234'],
            severity=>[{score=>$vector}], database_specific=>{severity=>'CRITICAL'}}]} if $query;
        if ($url =~ m{/repos/nextcloud/server/security-advisories\?}) {
            $$link = 'https://api.github.com/repositories/123/security-advisories?after=abc';
        } elsif ($url =~ m{/repositories/123/security-advisories\?}) { ++$followed }
        return [{ghsa_id=>'GHSA-abcd-efgh-ijkl',cve_id=>'CVE-2025-1234',severity=>'critical',
            cvss=>{vector_string=>$vector},vulnerabilities=>[{package=>{name=>'nextcloud/server'},
            vulnerable_version_range=>'>= 30.0.0, < 30.0.5',patched_versions=>'30.0.5'}]}];
    };
    my @advisories = component_advisories('nextcloud/server','v','nextcloud/server','30.0.4','fixture','nextcloud');
    die unless @advisories == 1 && $advisories[0]{fix} eq '30.0.5' && $followed == 1;
}
$entry =~ s/\(other\)/(bookworm)/;
$group = debsecan_entries($entry, 'bookworm')->{'CVE-2025-1234 sample'};
$policy->{binary}{origins}{2} = { 'other-release' => 1 };
die unless classify_cve($group, $pkg, $policy, undef, 0) eq 'VULNERABLE' && $group->{line} =~ /patch=unconfirmed/;
$policy->{binary}{origins}{1} = { 'other-release' => 1 };
die unless classify_cve($group, $pkg, $policy, undef, 0) eq 'UNVERIFIED';
my $raw = "$dir/repetitive";
write_file($raw, "INFO  Upload root: /crm/upload\n" .
    join('', map { "WARN  Script-like filename in upload tree: /crm/upload/pkg!src/$_.php\n" } 1..300) .
    join('', map { "WARN  Archive inspection incomplete (size limit): /crm/upload/$_\n" } 1..40) .
    "WARN  Possible PHP webshell pattern: /crm/upload/suspect\nSUMMARY warnings=341 errors=0\n");
my $brief = concise_report($raw);
die $brief unless $brief =~ /300 occurrences/ && $brief =~ /size limit=40/ && $brief =~ /suspect/ && length($brief) < 800;
write_file($raw, "INFO  SSH accepted login: user=www-data ip=192.0.2.1 count=2\n" .
    "INFO  Upload root: /crm/upload\n" .
    "WARN  Script-like filename in upload tree: /crm/upload/extensions/pkg/a.php\n" .
    "WARN  PHP opening tag in upload content (any extension): /crm/upload/extensions/pkg/a.php\n" .
    "WARN  Executable content in upload: /crm/upload/private-id\n" .
    "WARN  Debian CVEs: VULNERABLE=7 UNVERIFIED=1 UPDATE=0\n" .
    "INFO  CVE detail: UNVERIFIED CVE-2026-1234 source=example\nSUMMARY warnings=4 errors=0\n");
my $overview = concise_report($raw, 1);
die $overview unless $overview =~ /www-data.*logins: 2/ && $overview =~ /no matching update confirmed/
    && $overview !~ /private-id|192\.0\.2/;
my $report = concise_report($raw);
die $report unless $report =~ /directories: 1, files: 1, signals: 2/ && $report =~ /example \(1\)/ && $report =~ /private-id/;
PERL
echo 'PASS: binary collisions, upload exceptions, polyglots and report grouping'
# Full preventive reporting uses mocked sources only.
perl - "$FIXTURE" <<'PERL'
use strict;
use warnings;
no warnings qw(redefine once);
require './security-check.sh';
my $dir = shift;
$main::STATE = "$dir/preventive-state";
mkdir $main::STATE or die $!;
my $config = "$dir/preventive.ini";
write_file($config, "[security-check]\nCHECK_PREVENTIVE=auto\nMAIL_TO=admin\@example.org\n" .
    "VULNERABILITY_COMPONENTS=nextcloud|$dir|30.0.4|upstream|auto|none|2099-12-31\n");
load_config($config);
my $remote = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H';
my $local = 'CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H';
my $outage = 0;
my %saved;
local *exposure_inventory = sub { (['0.0.0.0:443'],[$dir],[]) };
local *capture = sub { '' };
local *preventive_kev = sub { {'CVE-2025-1111'=>1} };
local *preventive_epss = sub { {'CVE-2025-1111'=>0.9,'CVE-2025-2222'=>0.01} };
local *review_state = sub { $saved{$_[0]} // {} };
local *save_review_state = sub { $saved{$_[0]} = $_[1] };
local *component_advisories = sub {
    if ($outage) { my $complete = $_[6]; $$complete=0; return () }
    return ({id=>'CVE-2025-1111',cve=>'CVE-2025-1111',severity=>'critical',vector=>$remote,fix=>'30.0.5',source=>'https://example.org/advisory1'},
            {id=>'CVE-2025-2222',cve=>'CVE-2025-2222',severity=>'critical',vector=>$local,fix=>'30.0.5',source=>'https://example.org/advisory2'});
};
my $raw = "$dir/preventive-report";
for my $pass (0,1) {
    $outage = $pass;
    open my $fh, '>', $raw or die;
    { local *STDOUT = $fh; preventive_check(); }
    close $fh or die;
    my $report=contents($raw);
    die $report unless $report =~ /WARN  PREVENTIVE URGENT .*CVE-2025-1111/ &&
        $report =~ /Preventive urgent unresolved/;
    die $report if $report =~ /WARN  PREVENTIVE (?:URGENT|HIGH) .*CVE-2025-2222/;
    die $report if !$outage && $report !~ /Preventive detail: HIGH .*CVE-2025-2222/;
    die $report if $outage && $report !~ /previous urgent finding/;
    my $brief = concise_report($raw,1);
    die $brief unless $brief =~ /CVE-2025-1111/ && $brief !~ /CVE-2025-2222/;
}
my @mail;
local *open_mail=sub { push @mail,''; open my $fh,'>',\$mail[-1] or die; return $fh };
notify_mail(1,'full',$raw) for 1..2;
die unless @mail == 2;
PERL
echo 'PASS: preventive exposure, remote CVE filtering, source outage and repeated urgent email'
./install.pl --help >/dev/null
mkdir -p "$FIXTURE/bin" "$FIXTURE/host"/{etc/logrotate.d,usr/local/sbin,var/lib,var/log}
perl - "$FIXTURE" > "$FIXTURE/install-output" <<'PERL'
package Installer;
require './install.pl';
{
    my @calls;
    local *SecurityCheckRelease::run = sub { push @calls, [@_] };
    local *SecurityCheckRelease::html_available = sub { 1 };
    install_html_dependency();
    die if @calls;
    local *SecurityCheckRelease::html_available = sub { 0 };
    install_html_dependency(1);
    die if @calls;
    install_html_dependency();
    die unless @calls == 2 && $calls[0][0] eq '/usr/bin/apt-get' && $calls[0][-1] eq 'libhtml-parser-perl'
        && $calls[1][1] eq '-MHTML::Entities';
    local *SecurityCheckRelease::run = sub { die "APT failed" };
    eval { install_html_dependency() };
    die unless $@ =~ /APT failed/ && umask() == 0077;
}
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
# No package manager calls in the fixture, including when a module is missing.
local *SecurityCheckRelease::html_available = sub { 1 };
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
{
    no warnings 'once';
    my @checks;
    local *install_html_dependency = sub { push @checks, $_[0]; die "Mock package failure" unless $_[0] };
    update_release($root, {'--dry-run' => 1});
    eval { update_release($root, {}) };
    die unless $@ =~ /Mock package failure/ && @checks == 2 && $checks[0] && !$checks[1];
    die unless read_test($scanner) eq $changed && read_test($config) eq $local;
}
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
printf '\n\n\n' | "$PWD/configure.sh" --output "$INTERACTIVE" > "$FIXTURE/wizard-output" 2>&1
cmp "$DISCOVERED" "$INTERACTIVE"
grep -Fq 'Discovery summary' "$FIXTURE/wizard-output"
grep -Fq 'Customize paths and advanced checks first?' "$FIXTURE/wizard-output"
printf '\nadmin@example.org\ny\ny\ny\ny\ny\n%s/reports\n7\n' "$FIXTURE" | "$PWD/configure.sh" --output "$FIXTURE/mail.ini" > "$FIXTURE/mail-output" 2>&1
for setting in MAIL_ATTACH=1 MAIL_FORMAT=html MAIL_MODE=findings MAIL_DAILY=1 HTML_REPORT=1 HTML_RETENTION_DAYS=7; do
    grep -qx "$setting" "$FIXTURE/mail.ini"
done
"$SCRIPT" --check-config "$FIXTURE/mail.ini"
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
volatile="$FIXTURE/full/sysadm/data/cache"
crmcache="$FIXTURE/full/crm/data/cache/application"
mkdir -p "$volatile" "$volatile-other" "$crmcache"
mkdir -p "$FIXTURE/full/data/cache/application" "$FIXTURE/full/tmp/assets" "$FIXTURE/full/data/logs"
printf 'original\n' > "$FIXTURE/full/data/logs/site.log"
chmod 755 "$FIXTURE/code"
printf "code fixture\n" > "$FIXTURE/code/app.php"
chmod 644 "$FIXTURE/code/app.php"
: > "$FIXTURE/established"
: > "$FIXTURE/apache/access.log"
: > "$FIXTURE/apache/error.log"
printf 'original\n' > "$FIXTURE/quick/authorized keys"
printf 'old\n' > "$FIXTURE/quick/obsolete.ini"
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
VOLATILE_PATHS=$volatile/
VOLATILE_PATHS=$crmcache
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
CHECK_PREVENTIVE=0
CONF
chmod 600 "$CONFIG"
# Mock unstable host-dependent inventory, keep real manifest hashing,
# filesystem traversal, config, baseline, log, lock and scanning code.
cat > "$FIXTURE/run.pl" <<'PERL'
require './security-check.sh';
# Namespace root sees the host-owned sticky /tmp as uid 65534.
my $parent_check = \&safe_report_parent;
*safe_report_parent = sub { $_[0] eq '/tmp' && -k '/tmp' || $parent_check->(@_) };
my $fixture = shift;
*php_changelog = sub { contents("$fixture/php-$_[0]") };
*mountinfo_handle = sub { -f "$fixture/mountinfo" ? input("$fixture/mountinfo") : undef };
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
# Only stable desktop mount denials may be tolerated during -xdev SUID scans.
mounts=$FIXTURE/mountinfo
desktop=$FIXTURE/full/home/hans/.cache
cat > "$mounts" <<MOUNTS
71 40 0:80 / $desktop/doc rw,nosuid - fuse.portal portal rw
72 40 0:81 / $desktop/gvfs rw,nosuid - fuse.gvfsd-fuse gvfsd-fuse rw
MOUNTS
cat > "$FIXTURE/bin/find" <<'MOCK'
#!/bin/bash
/usr/bin/find "$@" || exit $?
if [[ $* == *'-perm /6000'* ]]; then
    printf "find: '%s/home/hans/.cache/%s': Permission denied\n" "$2" doc "$2" gvfs >&2
    exit 1
fi
MOCK
chmod 700 "$FIXTURE/bin/find"
touch "$FIXTURE/full/privileged"
chmod 4755 "$FIXTURE/full/privileged"
run 0 --candidate
has 'separate desktop mount denied access'
has 'fuse.portal'
has 'fuse.gvfsd-fuse'
fuseid=$(awk '/^Candidate:/ {print $2}' "$FIXTURE/result")
grep -Fq "$FIXTURE/full/privileged" "$STATE/candidates/$fuseid/privileged.tsv"
sed -i 's/fuse.portal/ext4/' "$mounts"
run 2 --candidate
has 'Incomplete SUID/SGID search'
has 'Permission denied'
has 'exit 1'
has 'Incomplete candidate'
mv "$FIXTURE/bin/find" "$FIXTURE/find.off"
mv "$FIXTURE/full/privileged" "$FIXTURE/privileged"
mv "$mounts" "$FIXTURE/mountinfo.off"
echo 'PASS: desktop FUSE denials, preserved privileged files and mixed errors'
run 2 --quick
has 'No approved baseline'
cp "$CONFIG" "$FIXTURE/no-mail.ini"
printf '\nMAIL_TO=admin@example.org\nMAIL_REPEAT=1\n' >> "$CONFIG"
run 2 --quick
grep -q '^Subject:' "$FIXTURE/mail"
if grep -q 'attachment' "$FIXTURE/mail"; then exit 1; fi
offset=$(stat -c %s "$LOG/audit.log")
printf 'MAIL_ATTACH=1\n' >> "$CONFIG"
run 2 --quick
grep -q '^Content-Disposition: attachment; filename="security-check-quick.txt"' "$FIXTURE/mail"
awk '/^Content-Transfer-Encoding: base64/{body=1; next} /^--/{body=0} body' "$FIXTURE/mail" |
    base64 -d | cmp - <(tail -c "+$((offset + 1))" "$LOG/audit.log")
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
# Per-file integrity review must leave the baseline intact.
cp "$STATE/current" "$FIXTURE/old-pointer"
run 2 --make-baseline <<< 'no'
cmp "$STATE/current" "$FIXTURE/old-pointer"
run 0 --make-baseline --yes
read -r id digest < "$STATE/current"
read -r oldid olddigest < "$FIXTURE/old-pointer"
[[ $id != "$oldid" && -d $STATE/candidates/$oldid ]]
cmp "$STATE/previous" "$FIXTURE/old-pointer"
run 0 --full
cp "$STATE/current" "$FIXTURE/approved-pointer"
printf 'reviewed\n' > "$FIXTURE/quick/authorized keys"
run 1 --full
has '1 pending'
run 0 --review-findings <<< $'1\nd\na\nACCEPT'
has 'previous='
has 'Accepted batch'
run 0 --quick
has '0 pending, 1 accepted'
grep -q 'authorized' "$STATE/latest-quick.diff"
printf 'changed again\n' > "$FIXTURE/quick/authorized keys"
run 1 --full
has '1 pending'
printf 'original\n' > "$FIXTURE/quick/authorized keys"
run 2 --review-findings <<< $'1\na\nACCEPT'
has 'File changed'
mv "$FIXTURE/full/config" "$FIXTURE/removed-config"
run 1 --full
run 0 --review-findings <<< $'1\na\nACCEPT'
run 0 --full
has '0 pending, 1 accepted'
mv "$FIXTURE/removed-config" "$FIXTURE/full/config"

# A volatile profile covers only data-only cache expressions.
cache="$FIXTURE/full/data/cache/application"
echo '<?php return 123;' > "$cache/cronLastRunTime.php"
run 1 --full
run 0 --review-findings <<< $'1\nv\nACCEPT'
has 'literal PHP cache'
profile_id=$(sed -n 's/.*Accepted batch \([0-9a-f]*\).*/\1/p' "$FIXTURE/result")
echo '<?php return 456;' > "$cache/cronLastRunTime.php"
echo '<?php return [1,2,true];' > "$cache/1234567890ab.php"
run 0 --full
has '0 pending, 2 accepted'
echo '<?php return 456; eval($input);' > "$cache/cronLastRunTime.php"
chmod 755 "$cache/1234567890ab.php"
run 1 --full
has '2 pending, 0 accepted'
echo '<?php return 456;' > "$cache/cronLastRunTime.php"
run 0 --revoke "$profile_id"
run 1 --full
has '2 pending, 0 accepted'
mv "$cache/"*.php "$FIXTURE/"
mkdir "$FIXTURE/full/tmp/assets/5fb3e479"
run 1 --full
run 0 --review-findings <<< $'1\nv\nACCEPT'
has 'generated asset directories'
mkdir "$FIXTURE/full/tmp/assets/abcdef01"
run 0 --full
has '0 pending, 2 accepted'
mv "$FIXTURE/full/tmp/assets/"* "$FIXTURE/"

# Mock dpkg verification, including a missing file and a path with spaces.
cp "$CONFIG" "$FIXTURE/no-dpkg.ini"
sed -i 's/^CHECK_DPKG=0/CHECK_DPKG=1/' "$CONFIG"
cat > "$FIXTURE/bin/dpkg" <<'MOCK'
#!/bin/bash
cat "${0%/*}/../verify"
MOCK
chmod 700 "$FIXTURE/bin/dpkg"
printf '??5?????? c %s/pkg file\nmissing     %s/missing\n' "$FIXTURE" "$FIXTURE" > "$FIXTURE/verify"
echo 'content' > "$FIXTURE/pkg file"
run 1 --full
has 'dpkg -V: 2 changed'
has '3 pending'
run 0 --review-findings <<< $'1\na\nACCEPT\n1\na\nACCEPT'
has 'scanner settings'
run 0 --full
has '0 pending, 3 accepted'
echo 'other' > "$FIXTURE/pkg file"
run 1 --full
has 'dpkg -V: 1 changed'
echo 'unknown format' > "$FIXTURE/verify"
run 1 --full
has 'Unrecognized dpkg verification output'
mv "$FIXTURE/no-dpkg.ini" "$CONFIG"
cmp "$STATE/current" "$FIXTURE/approved-pointer"
mv "$STATE/accepted.json" "$FIXTURE/integrity-decisions"
echo 'PASS: central integrity review, stale data, runtime profiles and dpkg findings'
# Volatile roots change severity without pruning the manifest or its descendants.
repo=204aeb21cb7143b73c04cd26234446cf.repo
mkdir "$volatile/2"
printf 'cached data\n' > "$volatile/2/$repo"
echo '<?php return 123;' > "$crmcache/cronLastRunTime.php"
run 0 --full
has "INFO  Integrity: runtime data in $volatile/2 - 1 added ($repo)"
has "INFO  Integrity: runtime data in $crmcache"
grep -Fq "$repo" "$STATE/latest-full.diff"
printf 'changed\n' > "$volatile/2/$repo"
echo '<?php return 1; eval($fixture);' > "$crmcache/cronLastRunTime.php"
perl -e 'print "x" x 65534, "<?php echo 1;"' > "$volatile/2/content.repo"
printf '\x7fELF' > "$volatile/2/program.repo"
touch "$volatile/2/unsafe.repo" "$volatile/2/exec.repo" "$volatile-other/$repo"
chmod 666 "$volatile/2/unsafe.repo"
chmod 755 "$volatile/2/exec.repo"
ln -s /nonexistent "$volatile/2/link.repo"
run 1 --full
has "WARN  Integrity: runtime data in $crmcache"
has "WARN  Integrity: files in $volatile-other"
has "CRITICAL Integrity: runtime data in $volatile/2"
for file in content.repo program.repo unsafe.repo link.repo; do
    grep '^+' "$STATE/latest-full.diff" | grep -F "$file" >/dev/null
done
has "WARN  Integrity: runtime data in $volatile/2 - 4 added"
has "INFO  Integrity: runtime data in $volatile/2 - 1 added ($repo)"
mv "$volatile/2" "$volatile-other/$repo" "$crmcache/cronLastRunTime.php" "$FIXTURE/"
echo 'PASS: volatile cache data, directory boundaries, PHP, permissions, executables and symlinks'
# Benign log and cache changes remain in the full diff and return success.
printf 'ordinary data\n' > "$FIXTURE/full/data/cache/item"
printf 'rotation\n' > "$FIXTURE/full/data/logs/site.log"
cat > "$FIXTURE/apache/access.log" <<'LOGS'
192.0.2.2 - - [now] "GET /.env HTTP/1.1" 403 0
192.0.2.2 - - [now] "GET /.git/config HTTP/1.1" 404 0
192.0.2.2 - - [now] "GET /cgi-bin/ HTTP/1.1" 400 0
192.0.2.2 - - [now] "GET /wp-admin/ HTTP/1.1" 302 0
LOGS
run 0 --full
has "INFO  Integrity: runtime data in $FIXTURE/full/data/cache - 1 added (item)"
has "INFO  Integrity: runtime data in $FIXTURE/full/data/logs - 1 modified (site.log)"
has '4 matched (rejected=3, redirects=1, 2xx=0, 5xx=0'
grep -q 'site.log' "$STATE/latest-full.diff"
if grep -Fq 'full.tsv differs' "$FIXTURE/result"; then exit 1; fi
printf '192.0.2.2 - - [now] "GET /.env HTTP/1.1" 503 0\n' >> "$FIXTURE/apache/access.log"
run 1 --quick
has '1 suspicious request(s) with 5xx status'
for n in {1..60}; do echo '192.0.2.2 - - [now] "GET /.env HTTP/1.1" 404 0'; done > "$FIXTURE/apache/access.log"
run 1 --quick
has 'probe count rose from 5 to 60'
run 0 --quick
: > "$FIXTURE/apache/access.log"
chmod 755 "$FIXTURE/full/data/cache/item"
chmod 666 "$FIXTURE/full/data/logs/site.log"
printf '<?php /* fixture */' > "$FIXTURE/full/data/cache/other"
run 1 --full
has "CRITICAL Integrity: runtime data in $FIXTURE/full/data/cache - 1 added (item)"
has "WARN  Integrity: runtime data in $FIXTURE/full/data/logs"
has "WARN  Integrity: runtime data in $FIXTURE/full/data/cache - 1 added (other)"
mv "$FIXTURE/full/data/cache/"{item,other} "$FIXTURE/"
chmod 600 "$FIXTURE/full/data/logs/site.log"
printf 'original\n' > "$FIXTURE/full/data/logs/site.log"
echo 'PASS: routine runtime changes, executable and metadata alerts, Apache status groups and probe spikes'
# Accept one application group without approving any integrity changes.
cp "$STATE/current" "$FIXTURE/pointer"
ext="$FIXTURE/web/uploads/extensions"
mkdir -p "$ext/Alpha" "$ext/Beta"
echo '<?php echo "installer";' > "$ext/Alpha/install.php"
echo '<?php eval($fixture);' > "$ext/Beta/install.php"
run 1 --full
has '4 pending'
run 0 --review-findings <<< "$(printf 'r\n%s\na\nno\nq' "$ext")"
has '4 findings in selected directory tree'
has 'Type ACCEPT to accept 4 findings'
run 0 --review-findings <<< "$(printf 'r\n%s\nf\n1\na\nno\nq' "$ext")"
has 'Type ACCEPT to accept 2 findings'
run 0 --review-findings <<< $'1\nl\n\nd\na\nno\nq'
has 'Alpha (2)'
has 'Beta (2)'
has 'SHA256='
run 0 --list-accepted
has 'No accepted findings'
echo 'changed' >> "$ext/Beta/install.php"
run 2 --review-findings <<< $'1\na\nACCEPT'
has 'Upload changed'
run 0 --list-accepted
has 'No accepted findings'
run 1 --full
run 0 --review-findings <<< "$(printf 'r\n%s\na\nACCEPT' "$ext")"
has 'Accepted batch'
run 0 --list-accepted
has 'count=4'
batch=$(awk 'NR==1 {print $1}' "$FIXTURE/result")
run 0 --list-accepted "$batch"
has 'Alpha/install.php'
run 0 --quick
has '4 accepted'
run 0 --full
has '0 pending, 4 accepted'
grep -q 'Accepted finding .*Possible PHP webshell' "$LOG/audit.log"
chmod 700 "$ext/Alpha/install.php"
run 1 --quick
has 'Executable permission'
has '3 pending, 2 accepted'
echo '<?php echo "new";' > "$ext/Beta/new.php"
run 1 --full
has '5 pending, 2 accepted'
run 0 --revoke "$batch"
run 1 --full
has '7 pending, 0 accepted'
run 0 --review-findings <<< $'2\nl\n1\nt\n2\nACCEPT\nq'
run 0 --list-accepted
has 'count=2'
perl -MJSON::PP -0777 -i -pe 'my $a=decode_json($_); $_->{until}=1 for values %{$a->{entries}}; $_=encode_json($a)' "$STATE/accepted.json"
run 1 --quick
has '2 expired'
cmp "$STATE/current" "$FIXTURE/pointer"
mv "$ext" "$FIXTURE/reviewed-extensions"
echo 'PASS: finding batches, stale files, confirmation, revocation, expiry and baseline isolation'
# Exercise the notifier on the same clean report twice without changing baseline scope.
perl - "$FIXTURE" <<'PERL'
require './security-check.sh';
# Namespace root sees the host-owned sticky /tmp as uid 65534.
my $parent_check = \&safe_report_parent;
*safe_report_parent = sub { $_[0] eq '/tmp' && -k '/tmp' || $parent_check->(@_) };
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
load_config("$dir/mail.ini");
my $sample = "INFO  security-check 1 host=<server> mode=full UTC=now\nWARN  Possible PHP webshell pattern: <img src=x>&\"'\nSUMMARY warnings=1 errors=0\n";
write_file("$dir/mail-report", $sample);
notify_mail(1, 'full', "$dir/mail-report");
my $msg = $mail[0];
die unless $msg =~ /multipart\/mixed/ && $msg =~ /multipart\/alternative/ && $msg =~ /text\/plain/;
my ($html64) = $msg =~ m{text/html; charset=UTF-8\nContent-Transfer-Encoding: base64\n\n([a-zA-Z0-9+/=\n]+)};
my $html = MIME::Base64::decode_base64($html64);
die unless $html =~ /&lt;img src=x&gt;&amp;/ && $html =~ /&lt;server&gt;/ && $html !~ /<img|<server>/;
my $cve = 'CVE-2026-120664';
my $url = "https://security-tracker.debian.org/tracker/$cve";
my $entry = with_tracker("WARN  VULNERABLE $cve source=openssl");
my $page = html_report("host\nSUMMARY warnings=2 errors=0\n$entry\nWARN  UNVERIFIED TEMP-123\nWARN  VULNERABLE $cve\"><img>\n", 'full', 1);
die unless $page =~ /href="\Q$url\E"[^>]*>\Q$cve\E<\/a>/ && $page !~ /<img>/;
die unless (() = $page =~ /href=/g) == 1;
my ($txt64) = $msg =~ m{filename="security-check-full.txt"\nContent-Transfer-Encoding: base64\n\n([a-zA-Z0-9+/=\n]+)};
die unless MIME::Base64::decode_base64($txt64) eq $sample;
my $reports = "$dir/reports";
save_html('full', $html);
die unless private_dir($reports) && contents("$reports/latest-full.html") eq $html;
die unless ((stat "$reports/latest-full.html")[2] & 0777) == 0600;
my ($old) = glob "$reports/security-check-full-*.html";
my $foreign = "$reports/security-check-full-20000101T000000Z-" . ('a' x 64) . '.html';
write_file($foreign, 'unrelated');
utime 1, 1, $foreign, $old;
save_html('quick', $html);
die if -e $old || !-f $foreign || !-f "$reports/latest-full.html" || !-f "$reports/latest-quick.html";
save_html('quick', $html);
unlink "$reports/latest-quick.html" or die;
write_file("$reports/latest-quick.html", 'unrelated');
eval { save_html('quick', $html) };
die unless $@ =~ /Unsafe HTML report destination/ && contents("$reports/latest-quick.html") eq 'unrelated';
symlink $reports, "$dir/link-reports" or die;
write_file("$dir/mail-config", "[security-check]\nHTML_REPORT=1\nHTML_REPORT_DIR=$dir/link-reports\n");
load_config("$dir/mail-config");
eval { save_html('quick', $html) };
die unless $@ =~ /private and root-owned/;
for my $bad ('VOLATILE_PATHS=/', 'VOLATILE_PATHS=/app/*', 'VOLATILE_PATHS=/app/../etc', 'HTML_REPORT_DIR=/tmp/../etc', 'MAIL_FORMAT=xml', 'HTML_RETENTION_DAYS=0', 'HTML_REPORT=2') {
    write_file("$dir/mail-config", "[security-check]\n$bad\n");
    eval { load_config("$dir/mail-config") };
    die "Invalid setting accepted: $bad" unless $@;
}
print "PASS: HTML escaping, multipart email, attachment, report permissions and retention\n";
PERL
cp "$CONFIG" "$FIXTURE/base.ini"
printf 'HTML_REPORT=1\nHTML_REPORT_DIR=%s/local\n' "$FIXTURE" >> "$CONFIG"
run 1 --quick
grep -q 'Review required' "$FIXTURE/local/latest-quick.html"
cp "$FIXTURE/base.ini" "$CONFIG"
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
run 1 --full
run 0 --review-findings <<< $'1\na\nACCEPT'
has 'Accepted batch'
run 1 --quick
has '1 pending, 1 accepted'
sed -i 's/192.0.2.127/192.0.2.123/g' "$FIXTURE/bin/journalctl"
run 1 --quick
has 'WARN  SSH accepted login: user=user ip=192.0.2.123 count=2'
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
        if [[ $source == php8.2 && -f ${0%/*}/../php-8 ]]; then
            echo "  Candidate: 8.2.10-1+0~sury.org+1"
        else
            echo "  Candidate: 2"
        fi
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
installed php8.2-cli php8.2 8.2.9-1+0~sury.org+1 8.2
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
        echo "  fix is available for the selected suite ($(sed -n 's/^VERSION_CODENAME=//p' /etc/os-release))"
    fi
done < "$FIXTURE/installed" > "$FIXTURE/details"
run 1 --full
has 'Sury PHP 8.2: installed=8.2.9-1+0~sury.org+1 candidate=2 APT=other-origin(Debian)'
has 'VULNERABLE=2 UNVERIFIED=3 UPDATE=1 high=5 KEV=5 initial=5 new=0'
has 'VULNERABLE CVE-2025-1111 source=shared urgency=high KEV=yes patch=UPDATE'
has 'https://security-tracker.debian.org/tracker/CVE-2025-1111'
for vendor in Sury MariaDB third-party; do
    grep -Fq "origin=$vendor" "$LOG/audit.log"
done
if grep -Fq 'INFO  CVE detail:' "$FIXTURE/result"; then exit 1; fi
has 'Additional CVE details in local report: 4'
has 'Additional KEV findings by source:'
[[ $(grep -c 'CVE-2025-1111' "$FIXTURE/result") == 1 ]]
# Unchanged CVEs can be accepted together. KEV changes reopen both.
run 0 --review-findings <<< $'1\na\nACCEPT\nq'
has 'Accepted batch'
cvebatch=$(sed -n 's/.*Accepted batch \([0-9a-f]*\).*/\1/p' "$FIXTURE/result")
run 0 --list-accepted "$cvebatch"
has 'expires=never'
run 1 --full
has 'VULNERABLE=0 UNVERIFIED=3'
has '2 accepted'
echo '{"vulnerabilities":[]}' > "$FIXTURE/kev"
run 1 --full
has 'VULNERABLE=2 UNVERIFIED=3'
has '0 accepted'
run 0 --revoke "$cvebatch"
echo '{"vulnerabilities":[{"cveID":"CVE-2025-1111"}]}' > "$FIXTURE/kev"
run 1 --full
cp "$FIXTURE/details" "$FIXTURE/initial"
printf 'CVE-2025-2222\n  installed: libx 1\n             (built from x 1)\n' >> "$FIXTURE/details"
run 1 --full
has 'initial=0 new=1 changed=0 resolved=0 unchanged=5'
mv "$FIXTURE/initial" "$FIXTURE/details"
sed -i 's/high urgency/low urgency/g' "$FIXTURE/details"
run 1 --full
# The missing sixth entry remains unverified because its package is installed.
has 'new=0 changed=6 resolved=0'
grep -Fq 'UNVERIFIED CVE-2025-2222 source=x' "$LOG/audit.log"
cp "$FIXTURE/details" "$FIXTURE/valid"
echo 'bad response' > "$FIXTURE/details"
run 2 --full
has 'Unrecognized debsecan'
sed -i 's/shared 1 1/shared 2 2/g' "$FIXTURE/installed"
tail -n +11 "$FIXTURE/valid" > "$FIXTURE/details"
run 1 --full
grep -Fq 'resolved FIXED CVE-2025-1111 source=shared' "$LOG/audit.log"
has 'resolved=1 unchanged=5'
: > "$FIXTURE/details"
run 1 --full
has 'UNVERIFIED=5'
grep -Fq 'absent-from-feed' "$LOG/audit.log"
printf 'MAIL_TO=admin@example.org\nMAIL_MODE=findings\n' >> "$CONFIG"
cp "$FIXTURE/valid" "$FIXTURE/details"
run 1 --full
grep -q 'Debian CVEs:' "$FIXTURE/mail"
echo preserved > "$FIXTURE/mail"
run 1 --full
grep -qx preserved "$FIXTURE/mail"
# A Sury candidate and an upstream CVE reference do not prove a vendor fix.
echo 'PHP_UPSTREAM_CHECK=1' >> "$CONFIG"
cat > "$FIXTURE/php-8" <<'HTML'
<section class="version" id="8.3.2">CVE-2025-1111</section>
<section class="version" id="8.2.10">CVE-2025-1111</section>
HTML
run 1 --full
has 'WARN  Sury PHP 8.2: installed=8.2.9-1+0~sury.org+1 candidate=8.2.10-1+0~sury.org+1 APT=update-available'
has 'unverified=1 accepted=0 php.net-matches=1'
grep -Eq 'UNVERIFIED CVE-2025-1111 source=php8.2 .*patch=unconfirmed php.net-releases=8.2.10 ' "$LOG/audit.log"
cp "$STATE"/cve-*.json "$FIXTURE/last-cve"
echo 'bad response' > "$FIXTURE/php-8"
run 2 --full
cmp "$STATE"/cve-*.json "$FIXTURE/last-cve"
has 'Cannot verify php.net changelog for PHP 8.2'
has 'unverified=1 accepted=0 php.net-matches=unknown'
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
save('pdf-id', "%PDF-1.6\n\0<?php \x80\0%%EOF");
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
has '2 matched (rejected=1, redirects=0, 2xx=1, 5xx=0'
grep -Fq 'GET /.git/ (403)' "$LOG/audit.log"
has '1 suspicious request(s) with 2xx'
has 'GET /.env (200)'
has 'OOXML=1'
has 'ODF=1'
has 'PDF=1'
has 'Suspicious GIF polyglot'
has 'Executable content in upload: '
has 'uploads/exe-id'
has 'uploads/gzip-id!'
has 'nest-id!one!two'
has 'depth limit'
has 'unsupported format'
has 'size limit'
has 'invalid, encrypted or unsupported'
has 'Unsafe archive path'
grep -Fq 'zip-id!../hidden.php' "$LOG/audit.log"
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
mv "$FIXTURE/quick/obsolete.ini" "$FIXTURE/quick/replacement.ini"
mkdir "$FIXTURE/quick/bin" "$FIXTURE/quick/cache"
touch "$FIXTURE/quick/bin/program" "$FIXTURE/quick/cache/item"
printf 'changed\n' > "$FIXTURE/web/cache/ignore.php"
printf 'tcp LISTEN 0 128 0.0.0.0:4444 0.0.0.0:*\n' >> "$FIXTURE/ss"
printf 'fixture only\n' > "$FIXTURE/full/setuid"
chmod 4755 "$FIXTURE/full/setuid"
# A string for regex testing only, not executed or made executable.
printf '%s\n' '<?php /* eval(base64_decode( */ ?>' > "$FIXTURE/web/suspect.php"
run 1 --quick
has 'Integrity: listening network ports changed'
has "configuration in $FIXTURE/quick - 1 added (replacement.ini); 1 removed (obsolete.ini)"
has "programs in $FIXTURE/quick/bin - 1 added (program)"
has "files in $FIXTURE/quick/cache - 1 added (item)"
has '1 modified (authorized'
grep -Fq 'obsolete.ini' "$STATE/latest-quick.diff"
if grep -Fq 'quick.tsv differs' "$FIXTURE/result"; then exit 1; fi
run 1 --full
has 'CRITICAL Integrity: privileged files'
has 'Possible PHP webshell pattern'
[[ $(wc -l < "$FIXTURE/result") -lt 65 ]]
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
cp "$STATE/current" "$FIXTURE/before-failed-baseline"
run 2 --make-baseline --yes
has 'Incomplete candidate'
cmp "$STATE/current" "$FIXTURE/before-failed-baseline"
# Insecure config rejected.
chmod 666 "$CONFIG"
run 2 --quick
has 'Missing or insecure configuration'
echo 'PASS: baseline, socket allowlist, Apache vhost discovery/status, upload content/name/control/symlink, immutable code permissions, SUID, exclusion, tamper and failure tests'
