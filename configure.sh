#!/usr/bin/perl
use strict;
use warnings;
use Cwd 'abs_path';
use File::Basename 'dirname';
use File::Temp;

umask 0077;
$ENV{PATH} = '/usr/sbin:/usr/bin:/sbin:/bin';
$ENV{LC_ALL} = 'C';

our %settings = (
    GITEA_UNITS => ['gitea.service'], WEB_SERVICE_USERS => ['www-data'],
    CHECK_OUTBOUND => 0, OUTBOUND_MODE => 'likely-outbound', MAIL_TO => '', MAIL_ATTACH => 0,
    MAIL_FORMAT => 'text', MAIL_MODE => 'summary', MAIL_DAILY => 0,
    HTML_REPORT => 0, HTML_REPORT_DIR => '/var/log/security-check/reports', HTML_RETENTION_DAYS => 30,
    CHECK_DPKG => 1, CHECK_UPDATES => 1, CHECK_CVE => 0, CHECK_TEMP => 1,
    APACHE_AUTO_LOGS => 1, UPLOAD_QUICK => 1,
);
my ($output, $defaults, $discover);

sub fail { print STDERR "ERROR @_\n"; exit 2 }

# Keep ordinary values readable. Encode control bytes and edge whitespace
# without allowing a discovered filename to introduce another INI setting.
sub ini_value {
    my ($s) = @_;
    return $s unless $s =~ /\A[\s"]|\s\z|[\x00-\x1f\x7f-\xff]/;
    $s =~ s/(["\\])/\\$1/g;
    $s =~ s/([\x00-\x1f\x7f-\xff])/sprintf('\\x%02X', ord $1)/ge;
    return qq{"$s"};
}

sub add {
    my ($key, $value) = @_;
    my $list = $settings{$key} //= [];
    push @$list, $value unless grep { $_ eq $value } @$list;
}

sub entries {
    my ($dir) = @_;
    opendir my $dh, $dir or return ();
    return map { "$dir/$_" } sort grep { !/^\./ } readdir $dh;
}

sub web_root {
    my ($path, $common) = @_;
    return unless $path =~ m{^/} && -d $path && !($common && -l $path);
    $path = abs_path($path);
    return if !defined $path || $path eq '/' || $path =~ /\$/;
    if ($common) {
        for (@{$settings{WEB_ROOTS} // []}) {
            return if index("$_/", "$path/") == 0 || index("$path/", "$_/") == 0;
        }
    }
    add($common ? 'COMMON_WEB_ROOTS' : 'CONFIG_WEB_ROOTS', $path);
    add('WEB_ROOTS', $path);
    for (qw(uploads upload files media)) {
        my $dir = "$path/$_";
        add('UPLOAD_ROOTS', $dir) if -d $dir && !-l $dir;
    }
}

sub discover_web_config {
    my ($root) = @_;
    for my $server (qw(apache2 apache nginx)) {
        my $base = "$root/etc/$server";
        my $nginx = $server eq 'nginx';
        my @configs = $nginx ? "$base/nginx.conf" : map { "$base/$_.conf" } qw(apache2 apache httpd);
        push @configs, entries("$base/sites-enabled"), entries("$base/sites_enabled");
        push @configs, grep { /\.conf\z/ } entries($base . ($nginx ? '/conf.d' : '/conf-enabled'));
        for my $cfg (@configs) {
            next unless -f $cfg;
            open my $fh, '<', $cfg or next;
            while (<$fh>) {
                if (/^\s*(?:(?i:DocumentRoot)|root)\s+(?:"([^"]+)"|'([^']+)'|([^"';\s]+))/) {
                    web_root($1 // $2 // $3, 0);
                }
                next if $nginx || !/^\s*(?:CustomLog|ErrorLog|TransferLog)\s+(?:"([^"]+)"|([^"\s]+))/;
                my $path = $1 // $2;
                $path =~ s!^\$\{APACHE_LOG_DIR\}/!/var/log/apache2/!;
                next unless $path =~ m{^/} && $path !~ /\$/;
                my $dir = dirname($path);
                add('APACHE_LOG_DIRS', $dir) if $dir ne '/' && -d $dir && !-l $dir;
                add('APACHE_LOGS', $path) if -f $path && !-l $path;
            }
        }
    }
    web_root("$root/$_", 1) for qw(var/www/html usr/share/nginx/html);
    for (qw(var/www srv/www opt/www data/www)) {
        my $base = "$root/$_";
        next unless -d $base && !-l $base;
        web_root($base, 1) if grep { -f "$base/index.$_" } qw(html htm php);
        web_root($_, 1) for entries($base);
    }
    for ("$root/etc/nginx", "$root/etc/apache") {
        add('QUICK_APP_PATHS', $_) if -d && !-l;
    }
    my $logs = "$root/var/log/apache2";
    add('APACHE_LOG_DIRS', $logs) if -d $logs && !-l $logs;
}

sub discover_services {
    for (qw(/etc/gitea /var/lib/gitea/custom/conf)) {
        add('APP_PATHS', $_) if -d && !-l;
    }
    for (qw(/var/log/gitea/gitea.log /var/lib/gitea/log/gitea.log)) {
        add('GITEA_LOGS', $_) if -f && !-l;
    }
    $settings{GITEA_UNITS} = [];
    for (qw(/etc /usr/lib /lib)) {
        add('GITEA_UNITS', 'gitea.service') if -f "$_/systemd/system/gitea.service";
    }
    $settings{WEB_SERVICE_USERS} = [];
    add('WEB_SERVICE_USERS', 'www-data') if defined getpwnam('www-data');
    for my $cfg (glob '/etc/php/*/fpm/pool.d/*.conf') {
        next unless -f $cfg;
        open my $fh, '<', $cfg or next;
        while (<$fh>) {
            add('WEB_SERVICE_USERS', $1) if /^\s*user\s*=\s*([\w.-]+)/a && defined getpwnam($1);
        }
    }
}

sub suggestions {
    my ($key) = @_;
    return join ', ', map { ini_value($_) } @{$settings{$key} // []};
}

sub prompt {
    print STDERR @_;
    my $line = <STDIN>;
    fail('Input ended before configuration was complete') unless defined $line;
    chomp $line;
    fail('Invalid NUL in input') if $line =~ /\0/;
    return $line;
}

sub yes {
    my ($label, $default) = @_;
    while (1) {
        my $answer = prompt($label, $default ? ' [Y/n]: ' : ' [y/N]: ');
        return $default unless length $answer;
        return 1 if $answer =~ /^y(es)?$/i;
        return 0 if $answer =~ /^n(o)?$/i;
        print STDERR "Please answer yes or no.\n";
    }
}

sub ask_list {
    my ($key, $label, $kind) = @_;
    print STDERR "\n$label\n";
    my $current = suggestions($key);
    if (length $current) {
        print STDERR "Current suggestions: $current\n";
        $settings{$key} = [] unless yes('Keep these suggestions?', 1);
    }
    print STDERR "Enter one additional value per line, or press Enter to continue.\n";
    while (1) {
        my $answer = prompt('> ');
        last unless length $answer;
        if ($kind eq 'path' && $answer !~ m{^/.}) {
            print STDERR "Enter an absolute path other than /.\n";
        } elsif ($kind eq 'token' && $answer =~ /\s/) {
            print STDERR "This value must not contain whitespace.\n";
        } else {
            add($key, $answer);
        }
    }
}


sub usage {
    print <<'HELP';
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
  Review the generated INI file before installing it as root-owned mode 0600.

Example:
  ./configure.sh --discover --output /tmp/security-new.ini
HELP
}

sub discovery {
    print STDERR "Running read-only local discovery...\n";
    discover_web_config('');
    discover_services();
    print STDERR "\nDiscovery summary (suggestions only):\n";
    print STDERR "  Extra application files: ", suggestions('APP_PATHS') || '(none found)', "\n";
    print STDERR "  Extra quick-check paths: ", suggestions('QUICK_APP_PATHS') || '(none found)', "\n";
    print STDERR "  Document roots from web server configuration: ", suggestions('CONFIG_WEB_ROOTS') || '(none found)', "\n";
    print STDERR "  Additional website directories from common locations: ", suggestions('COMMON_WEB_ROOTS') || '(none found)', "\n";
    print STDERR "  Upload directories: ", suggestions('UPLOAD_ROOTS') || '(none found)', "\n";
    print STDERR "  Apache log directories: ", suggestions('APACHE_LOG_DIRS') || '(none found)', "\n";
    print STDERR "  Apache log files: ", suggestions('APACHE_LOGS') || '(none found)', "\n";
    print STDERR "  Gitea log files: ", suggestions('GITEA_LOGS') || '(none found)', "\n";
    print STDERR "  Gitea services: ", suggestions('GITEA_UNITS') || '(none found)', "\n";
    print STDERR "  Web service accounts: ", suggestions('WEB_SERVICE_USERS') || '(none found)', "\n";
    print STDERR "Allow-lists, exclusions and immutable-code roots are not inferred.\n";
}

sub wizard {
    print "security-check configuration wizard\n";
    print "This wizard creates a new file and never changes an existing configuration.\n";
    print "Standard checks already cover system configuration (/etc), SSH, accounts,\n";
    print "systemd, /usr/local, /boot, listening ports and package updates.\n";
    print "Extra application paths are optional. Review discovered web roots and upload directories.\n";
    print "Recommended settings enable the standard checks and discovered paths.\n";
    print "CVE checks, network allowlists and additional exclusions remain optional.\n";
    print "Press Enter at the following question to accept the suggested settings.\n";
    if (yes('Customize paths and advanced checks first?', 0)) {
        print STDERR "\n=== Integrity scan scope ===\nFull scans hash application paths. Quick paths are checked every quick run.\n";
        print STDERR "A baseline is a saved list of file hashes used to detect later changes.\n";
        ask_list('APP_PATHS', 'Extra application code/configuration outside the standard paths (e.g. /opt/my-app or /srv/my-app/config). Skip if unsure.', 'path');
        ask_list('QUICK_APP_PATHS', 'Extra critical files to check every 15 minutes (e.g. /opt/my-app/config.ini). Skip if unsure.', 'path');
        print STDERR "\n=== Web application scope ===\nWeb roots receive PHP pattern checks. Immutable code is also checked for unsafe write permissions.\n";
        ask_list('WEB_ROOTS', 'Directories containing website files (e.g. /var/www/html).', 'path');
        ask_list('WEB_CODE_ROOTS', 'Code directories intended to be read-only for the web service account (e.g. /var/www/html/src). Skip if unsure.', 'path');
        ask_list('UPLOAD_ROOTS', 'Directories for user-uploaded files (e.g. /var/www/html/uploads). These receive separate suspicious-file checks.', 'path');
        ask_list('VOLATILE_PATHS', 'Monitored cache or asset directories where ordinary data changes are informational. Use literal absolute paths.', 'path');
        ask_list('EXCLUDE_PATHS', 'Paths or GNU find -path patterns to exclude from baselines and web scans. Exclusions reduce coverage.', 'path');
        ask_list('UPLOAD_EXCLUDE_PATHS', 'Paths to exclude only from the dedicated upload scan.', 'path');
        print STDERR "\n=== Apache logging ===\nLog scans inspect bounded tails. Vhost directories are checked for log files not covered by the scan.\n";
        $settings{APACHE_AUTO_LOGS} = yes('Automatically discover Apache logs under /var/log/apache2?', 1);
        ask_list('APACHE_LOG_DIRS', 'Additional directories containing Apache logs.', 'path');
        ask_list('APACHE_VHOST_DIRS', 'Additional directories containing Apache virtual-host configuration files.', 'path');
        ask_list('APACHE_LOGS', 'Specific Apache log files not covered by directory discovery.', 'path');
        print STDERR "\n=== Gitea logging ===\nConfigure only the logs and systemd units that exist on this system.\n";
        ask_list('GITEA_LOGS', 'Specific Gitea log files.', 'path');
        $settings{GITEA_UNITS} = [] unless $discover;
        ask_list('GITEA_UNITS', 'Gitea systemd unit names, for example gitea.service.', 'token');
        print STDERR "\n=== Accounts and SSH ===\nService accounts are used for permission checks. All accepted SSH logins outside the allowlist produce warnings.\n";
        $settings{WEB_SERVICE_USERS} = [] unless $discover;
        ask_list('WEB_SERVICE_USERS', 'Web or PHP service account names, for example www-data.', 'token');
        ask_list('ALLOWED_SSH_IPS', 'Allowed source IP addresses for successful SSH logins. IPv4/IPv6 addresses or CIDR networks.', 'token');
        print STDERR "\n=== Network peers ===\nThis is a point-in-time socket heuristic, not a firewall or complete network-flow monitor.\n";
        $settings{CHECK_OUTBOUND} = yes('Compare established TCP peers with an allowlist?', 0);
        if ($settings{CHECK_OUTBOUND}) {
            print STDERR "likely-outbound ignores connections whose local port is also listening; all includes incoming connections.\n";
            $settings{OUTBOUND_MODE} = prompt('Network mode: likely-outbound or all [likely-outbound]: ');
            $settings{OUTBOUND_MODE} = 'likely-outbound' unless length $settings{OUTBOUND_MODE};
            fail('Invalid network mode') unless $settings{OUTBOUND_MODE} =~ /^(all|likely-outbound)$/;
            ask_list('ALLOWED_REMOTE_IPS', 'Allowed remote IP addresses. Use exact numeric addresses; CIDR and DNS names are not supported.', 'token');
        }
        print STDERR "\n=== Additional checks and notifications ===\nThese checks only report findings; they do not modify files, packages or processes.\n";
        $settings{CHECK_DPKG} = yes('Run local dpkg verification during full scans?', 1);
        print STDERR "The APT update check simulates dist-upgrade with existing indexes; it does not refresh or install anything.\n";
        $settings{CHECK_UPDATES} = yes('Report pending package upgrades, stale indexes and required reboots?', 1);
        print STDERR "The optional CVE check uses vendor-aware tools and may fetch current security metadata.\n";
        print STDERR "Exact Debian requires debsecan; exact Ubuntu requires the Ubuntu Pro Client (pro). Derivatives are not auto-classified.\n";
        $settings{CHECK_CVE} = yes('Check exposed applications and installed distribution packages for vulnerabilities during full scans?', 0);
        $settings{CHECK_TEMP} = yes('Report executable files in temporary directories?', 1);
        $settings{UPLOAD_QUICK} = yes('Traverse configured upload directories during quick scans?', 1);
    }
    print STDERR "Email is optional and requires a working local sendmail-compatible mail transfer agent.\n";
    $settings{MAIL_TO} = prompt('Single notification email address [empty]: ');
    fail('Invalid email address') unless $settings{MAIL_TO} =~ /^(?:[\w.%+-]+@[a-zA-Z0-9.-]+)?$/a;
    if (length $settings{MAIL_TO}) {
        $settings{MAIL_ATTACH} = yes('Attach the current scan report (may contain sensitive data)?', 0);
        if (yes('Send HTML email with a plain-text alternative?', 0)) {
            $settings{MAIL_FORMAT} = 'html';
            $settings{MAIL_MODE} = yes('Include grouped findings and file paths in the email?', 1) ? 'findings' : 'summary';
        }
        $settings{MAIL_DAILY} = yes('Also send the first clean full scan of each UTC day?', 0);
    }
    if (yes('Save private HTML reports locally?', 0)) {
        $settings{HTML_REPORT} = 1;
        my $dir = prompt("Private report directory [$settings{HTML_REPORT_DIR}]: ");
        $settings{HTML_REPORT_DIR} = $dir if length $dir;
        my $days = prompt('Keep archived HTML reports for how many days? [30]: ');
        fail('Invalid retention period') if length($days) && $days !~ /\A[1-9][0-9]{0,8}\z/;
        $settings{HTML_RETENTION_DAYS} = $days if length $days;
    }
}

sub main {
    while (@ARGV) {
        my $arg = shift @ARGV;
        if ($arg eq '--output') { $output = shift @ARGV // fail('--output requires a path') }
        elsif ($arg eq '--defaults') { $defaults = 1 }
        elsif ($arg eq '--discover') { $discover = 1 }
        elsif ($arg eq '--no-discover') { $discover = 0 }
        elsif ($arg eq '--help' || $arg eq '-h') { usage(); return }
        else { fail("Unknown argument: $arg") }
    }
    $discover //= !$defaults;
    fail('Provide --output FILE') unless length $output;
    fail('Output must be a file path') if $output =~ m{/\z};
    fail("Refusing to overwrite: $output") if -e $output || -l $output;
    my $dir = dirname($output);
    fail("Output directory does not exist: $dir") unless -d $dir;
    discovery() if $discover;
    wizard() unless $defaults;

    my $tmp = File::Temp->new(DIR => $dir, TEMPLATE => '.security-check.ini.XXXXXXXX');
    while (<DATA>) {
        next if /^# Some values/ && !$discover;
        if (/^([A-Z_]+)=ARRAY$/) {
            my $key = $1;
            my @items = @{$settings{$key} // []};
            @items = ('') unless @items;
            $_ = join '', map { "$key=" . ini_value($_) . "\n" } @items;
        }
        s/^([A-Z_]+)=VALUE$/"$1=" . ini_value($settings{$1})/e;
        print $tmp $_ or fail('Cannot write configuration');
    }
    close $tmp or fail('Cannot close configuration');
    link($tmp->filename, $output) or fail("Destination already exists or cannot be created safely: $output");
    print "Configuration written to: $output\nReview it, then install it as a root-owned file with mode 0600.\n";
}

unless (caller) {
    eval { main(); 1 } or fail($@);
}
1;
__DATA__
# Generated by security-check configure.sh; review before use.
# Keep root-owned with mode 0600. Repeat list keys for multiple values.
# Some values were discovered locally. They are suggestions, not trust decisions.
# An empty list setting clears its defaults.
[security-check]

# Application integrity scope.
APP_PATHS=ARRAY
QUICK_APP_PATHS=ARRAY

# Web, immutable-code and upload scope.
WEB_ROOTS=ARRAY
WEB_CODE_ROOTS=ARRAY
WEB_SERVICE_USERS=ARRAY
UPLOAD_ROOTS=ARRAY
UPLOAD_EXCLUDE_PATHS=ARRAY
# Optional exact installer exception. Replace the placeholder with a verified
# 64-digit lowercase SHA256. Script names and ordinary PHP tags only (max 8 MiB).
# UPLOAD_VERIFIED=REVIEWED_SHA256 /srv/crm/upload/installer.zip

# Literal monitored runtime directories. No wildcards or traversal exclusions.
VOLATILE_PATHS=ARRAY

# GNU find -path exclusions. Exclusions reduce monitoring coverage.
EXCLUDE_PATHS=ARRAY

# Apache and Gitea log coverage.
APACHE_LOG_DIRS=ARRAY
APACHE_VHOST_DIRS=ARRAY
APACHE_LOGS=ARRAY
GITEA_LOGS=ARRAY
GITEA_UNITS=ARRAY

# Successful SSH login and established TCP peer allowlists.
ALLOWED_SSH_IPS=ARRAY
ALLOWED_REMOTE_IPS=ARRAY

# Feature switches: 1 enables a check; 0 disables it.
APACHE_AUTO_LOGS=VALUE
CHECK_OUTBOUND=VALUE
OUTBOUND_MODE=VALUE
CHECK_DPKG=VALUE
CHECK_UPDATES=VALUE
APT_MAX_INDEX_AGE_HOURS=48
UPDATE_MAX_LINES=200
CHECK_CVE=VALUE
CVE_BACKEND=auto
CVE_TIMEOUT=300
# The concise report shows at most 12 priority rows. Set a lower limit here.
CVE_MAX_LINES=500
# Optional root-owned local CISA KEV JSON catalog.
# CVE_KEV_FILE=/etc/security-check/known_exploited_vulnerabilities.json
# Optional HTTPS lookup of php.net changelogs for Sury PHP on Debian.
PHP_UPSTREAM_CHECK=0
# Optional preventive Internet-facing vulnerability monitoring.
# Enable CHECK_CVE for distribution coverage and document explicit exposure.
CHECK_PREVENTIVE=auto
# product|path-or-dpkg-package|version-or-auto|origin|exposure|auth|support-date-or-auto
# VULNERABILITY_COMPONENTS=nextcloud|/srv/www/nextcloud|auto|upstream|auto|unknown|auto
# VULNERABILITY_COMPONENTS=apache|apache2|auto|distribution|auto|unknown|unknown
CHECK_TEMP=VALUE
UPLOAD_QUICK=VALUE

# Optional email destination. MAIL_REPEAT=0 suppresses unchanged repeat alerts.
MAIL_TO=VALUE
MAIL_ATTACH=VALUE
MAIL_REPEAT=0
# summary, findings or full (includes the current report as an attachment).
MAIL_MODE=VALUE
MAIL_FORMAT=VALUE
# Also send the first clean full scan of each UTC day.
MAIL_DAILY=VALUE

# Private local HTML reports are independent of email.
HTML_REPORT=VALUE
HTML_REPORT_DIR=VALUE
HTML_RETENTION_DAYS=VALUE

# Only these account names may legitimately have numeric UID 0.
ALLOWED_UID0=root

# Journal lookback windows and SSH failure threshold. Times are in minutes.
SSH_LOOKBACK_MIN=20
FULL_LOOKBACK_MIN=1500
SSH_FAIL_THRESHOLD=20

# Resource limits: log lines, maximum PHP file bytes and per-command timeout seconds.
LOG_TAIL_LINES=2000
WEB_MAX_BYTES=2097152
SCAN_TIMEOUT=1800

# Configuration paths included in every quick integrity snapshot.
WEB_CONFIG_PATHS=/etc/apache2
WEB_CONFIG_PATHS=/etc/php

# Apache log base directory and 5xx warning threshold per scanned log tail.
APACHE_DEFAULT_LOG_DIR=/var/log/apache2
APACHE_5XX_THRESHOLD=50

# Quick upload lookback in minutes and bytes sampled at each end of a file.
UPLOAD_LOOKBACK_MIN=30
UPLOAD_SAMPLE_BYTES=65536
