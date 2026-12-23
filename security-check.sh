#!/usr/bin/perl
# Local read-only intrusion checks. Only explicit approval changes the baseline.
use strict;
use warnings;
use feature 'say';
use Digest::SHA qw(sha256_hex);
use Fcntl qw(:flock :mode O_RDONLY O_NOFOLLOW O_NONBLOCK);
use File::Temp;
use MIME::Base64 qw(encode_base64);
use POSIX qw(strftime _exit);
use Sys::Hostname;
use Socket qw(AF_INET AF_INET6 inet_pton);
use JSON::PP qw(decode_json encode_json);
use IO::Uncompress::Unzip;
use IO::Uncompress::Gunzip;
use Cwd 'abs_path';

umask 0077;
$ENV{PATH} = '/usr/sbin:/usr/bin:/sbin:/bin';
$ENV{LC_ALL} = 'C';
our $VERSION = '1.6.4';
our $CONFIG = '/etc/security-check/security.ini';
our $STATE = '/var/lib/security-check';
our $LOG = '/var/log/security-check';
my ($work, $host, $config_hash, %cfg);
my ($warnings, $errors) = (0, 0);
my @quick = qw(quick.tsv ports.tsv accounts.tsv);
my @full = (@quick, qw(full.tsv privileged.tsv));
my $valid_id = qr/\A[0-9]{8}T[0-9]{6}Z-[a-zA-Z0-9]+\z/;
my $valid_hash = qr/\A[a-f0-9]{64}\z/;

sub note { say "INFO  @_" }
our $upload_messages;
sub finding {
    if ($upload_messages) { push @$upload_messages, "@_"; return }
    ++$warnings;
    say "WARN  @_";
}
sub error { ++$errors; say "ERROR @_"; return }
sub fail { die "@_\n" }
sub utc { strftime($_[0] // '%FT%TZ', gmtime) }
sub list { map { @{$cfg{$_}} } @_ }
sub allowed { my ($key, $value) = @_; return scalar grep { $_ eq $value } list($key) }

sub trusted {
    my @s = lstat $_[0];
    return @s && S_ISREG($s[2]) && !$s[4] && !($s[2] & 0022);
}

sub private_dir {
    my @s = lstat $_[0];
    return @s && S_ISDIR($s[2]) && !$s[4] && ($s[2] & 07777) == 0700;
}

sub input {
    open my $fh, '<', $_[0] or fail("Cannot read $_[0]: $!");
    return $fh;
}

sub contents {
    my $fh = input($_[0]);
    local $/;
    my $data = <$fh>;
    fail("Cannot read $_[0]") if $fh->error;
    return $data // '';
}

sub write_file {
    my ($path, $data, $mode) = @_;
    open my $fh, $mode // '>', $path or fail("Cannot open $path: $!");
    print $fh $data or fail("Cannot write $path: $!");
    close $fh or fail("Cannot close $path: $!");
}

sub file_hash {
    sysopen my $fh, $_[0], O_RDONLY | O_NOFOLLOW | O_NONBLOCK or return;
    return unless -f $fh;
    return eval { Digest::SHA->new(256)->addfile($fh)->hexdigest };
}

# List-form execution only. Keep command output on disk for large inventories.
sub run {
    my ($dest, @cmd) = @_;
    my $pid = fork // fail("Cannot fork: $!");
    if (!$pid) {
        open STDOUT, '>', $dest or _exit(126);
        open STDERR, '>', "$dest.err" or _exit(126);
        exec { $cmd[0] } @cmd or _exit(127);
    }
    waitpid($pid, 0) == $pid or fail("Cannot wait for $cmd[0]");
    return $? & 127 ? 128 + ($? & 127) : $? >> 8;
}

sub capture {
    my @cmd = @_;
    open my $fh, '-|', @cmd or fail("Cannot start $cmd[0]");
    local $/;
    my $data = <$fh>;
    close $fh or return undef;
    return $data // '';
}

# Keep paths on one line in reports and tab-separated manifests.
sub quoted {
    my ($value) = @_;
    return "''" unless length $value;
    if ($value =~ /[^ -~]/) {
        my %escape = ("\n" => 'n', "\r" => 'r', "\t" => 't', "\a" => 'a',
                      "\b" => 'b', "\f" => 'f', "\x0b" => 'v', "\e" => 'E');
        $value =~ s/(['\\])/\\$1/g;
        $value =~ s/([^ -~])/'\\' . ($escape{$1} \/\/ sprintf('%03o', ord $1))/ge;
        return "\$'$value'";
    }
    $value =~ s{([^a-zA-Z0-9_./:@%+=-])}{\\$1}g;
    return $value;
}

sub defaults {
    return (
        QUICK_PATHS => [qw(
            /etc/passwd /etc/group /etc/shadow /etc/gshadow /etc/sudoers /etc/sudoers.d /etc/ssh
            /etc/pam.d /etc/ld.so.preload /etc/ld.so.conf.d /etc/crontab /etc/cron.d
            /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /var/spool/cron
            /var/spool/at /etc/systemd/system /etc/systemd/user /run/systemd/system
            /etc/systemd/system-generators /etc/init.d /etc/rc.local /root/.ssh /etc/anacrontab
            /etc/profile /etc/profile.d /etc/bash.bashrc /etc/apt/apt.conf.d /etc/udev/rules.d
            /etc/systemd/user-generators
        )],
        FULL_PATHS => [qw(
            /etc /usr/local/bin /usr/local/sbin /usr/local/lib /usr/lib/systemd/system
            /usr/lib/systemd/system-generators /boot
        )],
        APP_PATHS => [],
        QUICK_APP_PATHS => [],
        WEB_CONFIG_PATHS => [qw(/etc/apache2 /etc/php)],
        WEB_CODE_ROOTS => [],
        WEB_SERVICE_USERS => [qw(www-data)],
        UPLOAD_ROOTS => [],
        UPLOAD_EXCLUDE_PATHS => [],
        UPLOAD_VERIFIED => [],
        UPLOAD_QUICK => 1,
        UPLOAD_LOOKBACK_MIN => 30,
        UPLOAD_SAMPLE_BYTES => 65536,
        SUID_ROOTS => [qw(/)],
        WEB_ROOTS => [],
        EXCLUDE_PATHS => [],
        VOLATILE_PATHS => [],
        ALLOWED_UID0 => [qw(root)],
        ALLOWED_SSH_IPS => [],
        ALLOWED_REMOTE_IPS => [],
        APACHE_LOGS => [],
        APACHE_LOG_DIRS => [],
        APACHE_VHOST_DIRS => [],
        APACHE_DEFAULT_LOG_DIR => '/var/log/apache2',
        APACHE_AUTO_LOGS => 1,
        APACHE_5XX_THRESHOLD => 50,
        GITEA_LOGS => [],
        GITEA_UNITS => [qw(gitea.service)],
        SSH_UNITS => [qw(ssh.service sshd.service)],
        SSH_LOOKBACK_MIN => 20,
        FULL_LOOKBACK_MIN => 1500,
        SSH_FAIL_THRESHOLD => 20,
        LOG_TAIL_LINES => 2000,
        WEB_MAX_BYTES => 2097152,
        SCAN_TIMEOUT => 1800,
        MAIL_TO => '',
        MAIL_REPEAT => 0,
        MAIL_ATTACH => 0,
        MAIL_MODE => 'summary',
        MAIL_FORMAT => 'text',
        HTML_REPORT => 0,
        HTML_REPORT_DIR => '/var/log/security-check/reports',
        HTML_RETENTION_DAYS => 30,
        MAIL_DAILY => 0,
        CVE_KEV_FILE => '',
        CHECK_DPKG => 1,
        CHECK_UPDATES => 1,
        APT_MAX_INDEX_AGE_HOURS => 48,
        UPDATE_MAX_LINES => 200,
        CHECK_CVE => 0,
        PHP_UPSTREAM_CHECK => 0,
        CVE_BACKEND => 'auto',
        CVE_TIMEOUT => 300,
        CVE_MAX_LINES => 500,
        CHECK_PREVENTIVE => 'auto',
        VULNERABILITY_COMPONENTS => [],
        CHECK_TEMP => 1,
        CHECK_OUTBOUND => 0,
        OUTBOUND_MODE => 'all',
    );
}

# Parse bytes once so the recorded digest covers exactly the settings used.
# Quoted values support escaped quotes, backslashes and arbitrary path bytes.
sub parse_ini {
    my ($data) = @_;
    my %values = defaults();
    my (%seen, $section, $number);
    for my $line (split /\n/, $data) {
        ++$number;
        my $where = "Configuration line $number";
        $line =~ s/\r\z//;
        fail("$where: invalid character") if $line =~ /[\0\r]/;
        next if $line =~ /^\s*(?:[#;]|$)/;
        if (!$section && $line =~ /^\s*\[security-check\]\s*$/) {
            $section = 1;
            next;
        }
        fail("$where: expected [security-check]") unless $section;
        my ($key, $op, $value) = $line =~ /^\s*([A-Z][A-Z0-9_]*)\s*(\+?=)\s*(.*?)\s*$/;
        fail("$where: expected KEY = value") unless defined $key;
        fail("$where: unknown setting $key") unless exists $values{$key};
        if ($value =~ /^"/) {
            fail("$where: invalid quoted value for $key")
                unless $value =~ /^"((?:[^"\\]|\\(?:["\\]|x[0-9a-fA-F]{2}))*)"$/;
            $value = $1;
            $value =~ s/\\(?:x([0-9a-fA-F]{2})|(["\\]))/defined $1 ? chr(hex $1) : $2/ge;
            fail("$where: NUL in $key") if $value =~ /\0/;
        }
        if (ref $values{$key}) {
            fail("$where: mixed = and += for $key") if $seen{$key} && $seen{$key} ne $op;
            $values{$key} = [] if !$seen{$key} && $op eq '=';
            if (length $value) {
                push @{$values{$key}}, $value;
            } elsif ($seen{$key} || $op eq '+=') {
                fail("$where: unexpected empty entry for $key");
            }
        } else {
            fail("$where: $key requires a single value") if $seen{$key} || $op ne '=';
            $values{$key} = $value;
        }
        $seen{$key} = $op;
    }
    fail('Missing [security-check] section') unless $section;
    return %values;
}

my @trusted_ssh;
my %verified_paths;
our $verified_upload;
sub ssh_network {
    my ($addr, $bits) = $_[0] =~ m{\A([^/]+)(?:/([0-9]{1,3}))?\z};
    my $family = defined($addr) && $addr =~ /:/ ? AF_INET6 : AF_INET;
    my $packed = defined($addr) && inet_pton($family, $addr);
    fail('Invalid ALLOWED_SSH_IPS address or prefix') unless defined $addr && defined $packed;
    $bits //= 8 * length $packed;
    fail('Invalid ALLOWED_SSH_IPS prefix') if $bits > 8 * length $packed;
    return [$family, $bits, substr(unpack('B*', $packed), 0, $bits)];
}

sub trusted_login {
    my ($ip) = @_;
    for my $net (@trusted_ssh) {
        my ($family, $bits, $prefix) = @$net;
        my $packed = inet_pton($family, $ip);
        return 1 if defined $packed && substr(unpack('B*', $packed), 0, $bits) eq $prefix;
    }
    return 0;
}

sub load_config {
    my ($file) = @_;
    fail('Expected a regular configuration file') unless -f $file && !-l $file;
    my $data = contents($file);
    $config_hash = sha256_hex($data);
    %cfg = parse_ini($data);
    if ($cfg{CHECK_PREVENTIVE} eq 'auto') {
        $cfg{CHECK_PREVENTIVE} = $cfg{CHECK_CVE} eq '1' || @{$cfg{VULNERABILITY_COMPONENTS}} ? 1 : 0;
    }
    for (qw(HTML_RETENTION_DAYS SSH_LOOKBACK_MIN FULL_LOOKBACK_MIN SSH_FAIL_THRESHOLD LOG_TAIL_LINES WEB_MAX_BYTES
            SCAN_TIMEOUT UPLOAD_LOOKBACK_MIN UPLOAD_SAMPLE_BYTES APACHE_5XX_THRESHOLD
            APT_MAX_INDEX_AGE_HOURS UPDATE_MAX_LINES CVE_TIMEOUT CVE_MAX_LINES)) {
        fail("Invalid numeric setting: $_") unless $cfg{$_} =~ /\A[1-9][0-9]{0,8}\z/;
    }
    for (qw(HTML_REPORT MAIL_REPEAT MAIL_DAILY MAIL_ATTACH CHECK_DPKG CHECK_UPDATES CHECK_CVE CHECK_PREVENTIVE PHP_UPSTREAM_CHECK CHECK_TEMP CHECK_OUTBOUND APACHE_AUTO_LOGS UPLOAD_QUICK)) {
        fail("Invalid switch: $_") unless $cfg{$_} =~ /\A[01]\z/;
    }
    fail('Invalid MAIL_FORMAT') unless $cfg{MAIL_FORMAT} =~ /\A(?:text|html)\z/;
    fail('Invalid HTML_REPORT_DIR') unless $cfg{HTML_REPORT_DIR} =~ m{\A(?:/(?!\.{1,2}(?:/|\z))[^/\x00-\x1f]+)+\z};
    fail('Invalid MAIL_MODE') unless $cfg{MAIL_MODE} =~ /\A(summary|findings|full)\z/;
    fail('Invalid CVE_KEV_FILE') if length($cfg{CVE_KEV_FILE}) && $cfg{CVE_KEV_FILE} !~ m{\A/.};
    %verified_paths = ();
    for (list('UPLOAD_VERIFIED')) {
        my ($hash, $path) = /\A([a-f0-9]{64})[ ]+(\/.+)\z/;
        fail('Invalid UPLOAD_VERIFIED: expected SHA256 and absolute file path')
            unless defined $path && $path !~ /[\r\n*?\[\]]/ && !exists $verified_paths{$path};
        $verified_paths{$path} = $hash;
    }
    @trusted_ssh = map { ssh_network($_) } list('ALLOWED_SSH_IPS');
    fail('Invalid OUTBOUND_MODE') unless $cfg{OUTBOUND_MODE} =~ /\A(all|likely-outbound)\z/;
    fail('Invalid CVE_BACKEND') unless $cfg{CVE_BACKEND} =~ /\A(auto|debsecan|ubuntu-pro)\z/;
    component_spec($_) for list('VULNERABILITY_COMPONENTS');
    for (list(qw(QUICK_PATHS FULL_PATHS APP_PATHS WEB_ROOTS APACHE_LOGS GITEA_LOGS QUICK_APP_PATHS
                 WEB_CONFIG_PATHS WEB_CODE_ROOTS UPLOAD_ROOTS APACHE_LOG_DIRS APACHE_VHOST_DIRS)),
         $cfg{APACHE_DEFAULT_LOG_DIR}) {
        fail("Path must be absolute and not /: $_") unless m{\A/.}s;
    }
    for my $dir (@{$cfg{VOLATILE_PATHS}}) {
        $dir =~ s{/+\z}{};
        fail('VOLATILE_PATHS requires a literal absolute directory other than /')
            unless $dir =~ m{\A(?:/(?!\.{1,2}(?:/|\z))[^/\x00-\x1f*?\[\]]+)+\z};
    }
    for (list('SUID_ROOTS')) { fail("Invalid SUID root: $_") unless m{\A/} }
    fail('MAIL_TO must be one email address') unless $cfg{MAIL_TO} =~ /\A(?:[\w.%+-]+@[a-zA-Z0-9.-]+)?\z/a;
}

sub read_config {
    fail("Missing or insecure configuration: $CONFIG") unless trusted($CONFIG);
    load_config($CONFIG);
}

# A desktop FUSE mount can deny stat even to root. With -xdev its
# contents are outside the parent filesystem's privileged-file inventory.
sub mountinfo_handle {
    open my $fh, '<', '/proc/self/mountinfo' or return;
    return $fh;
}

sub desktop_mounts {
    my $fh = mountinfo_handle() or return {};
    my (%seen, %mounts);
    while (<$fh>) {
        my ($id, $path, $type) = /^([0-9]+) \S+ \S+ \S+ (\S+) .*? - (\S+) /;
        next unless defined $type;
        $path =~ s/\\(040|011|012|134)/chr(oct($1))/ge;
        # Reject stacked mounts and paths requiring complex diagnostic quoting.
        next unless $path =~ m{\A/[a-zA-Z0-9_./ +@-]+/\.cache/(?:doc|gvfs)\z};
        if ($seen{$path}++) { delete $mounts{$path}; next }
        next unless ($type eq 'fuse.portal' && $path =~ m{/doc\z})
                 || ($type eq 'fuse.gvfsd-fuse' && $path =~ m{/gvfs\z});
        $mounts{$path} = "$id $type";
    }
    return $fh->error ? {} : \%mounts;
}

sub desktop_denials {
    my ($root, $before, $diagnostics) = @_;
    my $after = desktop_mounts();
    my %expected;
    my $prefix = $root eq '/' ? '/' : "$root/";
    for my $path (keys %$before) {
        next unless index($path, $prefix) == 0 && ($after->{$path} // '') eq $before->{$path};
        $expected{"find: '$path': Permission denied"} = $path;
    }
    my @lines = split /\n/, $diagnostics, -1;
    return 0 unless @lines && pop(@lines) eq '' && @lines;
    for (@lines) { return 0 unless exists $expected{$_} }
    for (@lines) {
        my $path = $expected{$_};
        note("SUID/SGID: separate desktop mount denied access (-xdev): " . quoted($path) . " mount=$before->{$path}");
    }
    return 1;
}

sub traverse {
    my ($root, $label, $callback, @filters) = @_;
    my $out = "$work/paths";
    my $before = $label eq 'SUID/SGID search' ? desktop_mounts() : undef;
    my $rc = run($out, 'timeout', $cfg{SCAN_TIMEOUT}, 'find', '-P', $root, '-xdev', @filters, '-print0');
    if ($rc) {
        my $diagnostics = -f "$out.err" ? contents("$out.err") : '';
        unless ($rc == 1 && $before && desktop_denials($root, $before, $diagnostics)) {
            my $detail = length($diagnostics) ? ' ' . quoted(substr($diagnostics, 0, 2048)) : '';
            return error("Incomplete $label: " . quoted($root) . " (exit $rc)$detail");
        }
    }
    my $fh = input($out);
    while (1) {
        my $path = do { local $/ = "\0"; <$fh> };
        last unless defined $path;
        chop $path;
        $callback->($path);
    }
    fail('Cannot read inventory') if $fh->error;
}

sub exclusions {
    my @args;
    for (list($_[0] // 'EXCLUDE_PATHS')) {
        push @args, '-path', $_, '-prune', '-o';
    }
    return @args;
}

sub record {
    my ($path) = @_;
    my $format = '%F|%a|%u|%g|%s|%y|%z|%i';
    my $before = capture('stat', '-c', $format, '--', $path) // return;
    my $meta = join '|', (split /\|/, $before)[0..3];
    my $hash = '-';
    if (-l $path) {
        my $target = readlink($path) // return;
        $hash = sha256_hex("$target\0");
    } elsif (-f $path) {
        $hash = file_hash($path) // return;
        return unless (capture('stat', '-c', $format, '--', $path) // '') eq $before;
    }
    return quoted($path) . "\t$meta\t$hash\n";
}

sub inventory {
    my ($out, $build) = @_;
    open my $fh, '>', "$work/raw" or fail('Cannot create inventory');
    $build->(sub { print $fh @_ or fail('Cannot write inventory') });
    close $fh or fail('Cannot close inventory');
    fail('Cannot sort inventory') if run("$work/sorted", 'sort', '-u', "$work/raw");
    rename "$work/sorted", $out or fail("Cannot save $out");
}

sub manifest {
    my ($out, @roots) = @_;
    inventory($out, sub {
        my ($emit) = @_;
        for my $root (@roots) {
            if (!-e $root && !-l $root) {
                $emit->(quoted($root) . "\tMISSING\t-\n");
                next;
            }
            traverse($root, 'traversal', sub {
                my $line = record($_[0]) // return error('Cannot record: ' . quoted($_[0]));
                $emit->($line);
            }, exclusions());
        }
    });
}

sub home_paths {
    my @paths;
    my $fh = input('/etc/passwd');
    while (<$fh>) {
        chomp;
        my ($home, $shell) = (split /:/, $_, -1)[5,6];
        next unless $home =~ m{^/.};
        push @paths, map { "$home/$_" } qw(.ssh/authorized_keys .ssh/authorized_keys2 .ssh/rc .config/systemd/user);
        push @paths, map { "$home/$_" } qw(.profile .bashrc .bash_profile .zshrc .config/autostart)
            if $shell =~ m{/(bash|sh|dash|zsh|fish|ksh)$};
    }
    return @paths;
}

sub sockets { run("$work/ss", 'ss', @_) }

sub snapshot {
    my ($dest, $type) = @_;
    mkdir $dest or fail('Cannot create snapshot');
    manifest("$dest/quick.tsv", list('QUICK_PATHS'), home_paths(), list(qw(WEB_CONFIG_PATHS QUICK_APP_PATHS)));
    if (sockets('-H', '-lntu')) { error('ss listening sockets failed') }
    else {
        inventory("$dest/ports.tsv", sub {
            my ($emit) = @_;
            my $fh = input("$work/ss");
            while (<$fh>) {
                my @row = split;
                $emit->("$row[0]\t$row[4]\n");
            }
        });
    }
    inventory("$dest/accounts.tsv", sub {
        my ($emit) = @_;
        for my $file (qw(passwd group)) {
            my $fh = input("/etc/$file");
            while (<$fh>) {
                chomp;
                my @row = split /:/, $_, -1;
                my @fields = $file eq 'passwd' ? ('USER', @row[0,2,3,5,6]) : ('GROUP', @row[0,2,3]);
                $emit->(join("\t", @fields) . "\n");
            }
            fail('Account inventory failed') if $fh->error;
        }
    });
    if ($type eq 'full') {
        manifest("$dest/full.tsv", list(qw(FULL_PATHS APP_PATHS WEB_ROOTS WEB_CODE_ROOTS)));
        inventory("$dest/privileged.tsv", sub {
            my ($emit) = @_;
            for my $root (list('SUID_ROOTS')) {
                unless (-d $root && !-l $root) { error('Invalid SUID scan root: ' . quoted($root)); next }
                traverse($root, 'SUID/SGID search', sub {
                    my @s = lstat $_[0] or return error('Cannot stat privileged file: ' . quoted($_[0]));
                    $emit->(sprintf("%s\t%o|%d|%d\n", quoted($_[0]), $s[2] & 07777, @s[4,5]));
                }, qw(-type f -perm /6000));
            }
        });
    }
    write_file("$dest/host", "$host\n");
    write_file("$dest/config.sha256", "$config_hash  -\n");
    error('Configuration changed during scan') unless (file_hash($CONFIG) // '') eq $config_hash;
}

sub digest {
    my ($dir) = @_;
    my $data = '';
    for my $name ('host', 'config.sha256', @full) {
        my $hash = file_hash("$dir/$name") // fail('Invalid candidate');
        $data .= "$hash  $name\n";
    }
    return sha256_hex($data);
}

sub baseline {
    my $pointer = "$STATE/current";
    return undef unless -e $pointer || -l $pointer;
    fail('Invalid baseline') unless -f $pointer && !-l $pointer;
    my ($id, $approved, @extra) = split ' ', contents($pointer);
    fail('Invalid baseline') unless defined $approved && !@extra && $id =~ $valid_id && $approved =~ $valid_hash;
    my $dir = "$STATE/candidates/$id";
    fail('Invalid baseline') unless private_dir($dir) && digest($dir) eq $approved && contents("$dir/host") eq "$host\n";
    return $dir;
}

# Only ordinary data files in runtime directories can be informational.
# Keep the manifest and candidate review complete, including these rows.
my %routine_rows;
sub routine_data {
    my ($path, $entry, $explicit) = @_;
    return 0 unless $explicit || $path =~ m{\A/[a-zA-Z0-9_./+@%-]+\z};
    return 0 if $entry->{'-'} && $entry->{'+'} && $entry->{'-'} ne $entry->{'+'};
    my ($type, $mode) = split /\|/, ($entry->{'+'} // $entry->{'-'});
    if ($explicit && $type eq 'directory') {
        return $path =~ m{/[a-f0-9]{1,64}\z}i && !(oct($mode) & 07002);
    }
    return 0 unless $type =~ /^regular (?:empty )?file$/ && !(oct($mode) & 07113);
    if ($explicit && $path =~ /\.php\z/i) {
        return !!runtime_profile($path, $entry, $1) if $path =~ m{\A(.+?/data/cache/application)/};
        return 0;
    }
    return 0 unless ($explicit && $path =~ m{/[a-zA-Z0-9_-]+\.repo\z}i)
        || $path =~ m{/(?:[a-zA-Z0-9_-]+|[^/]+\.(?:log(?:\.\d+)?|txt|json|cache|css|png|jpe?g|woff2?))\z}i;
    return 1 unless $entry->{'+'};
    sysopen my $fh, $path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK or return 0;
    return 0 unless -f $fh;
    if ($explicit) {
        # Inspect the complete data file, including signatures across read boundaries.
        my $sha = Digest::SHA->new(256);
        my $tail = '';
        my $first = 1;
        while (1) {
            my $n = read($fh, my $chunk, 65536);
            return 0 unless defined $n;
            last unless $n;
            return 0 if $first && $chunk =~ /\A(?:#!|MZ|\x7fELF|\xca\xfe\xba\xbe)/;
            $first = 0;
            $sha->add($chunk);
            my $window = $tail . $chunk;
            return 0 if $window =~ /<\?(?:php|=)/i;
            $tail = length($window) > 4 ? substr($window, -4) : $window;
        }
        return $sha->hexdigest eq $entry->{'+hash'};
    }
    my $sample;
    return 0 unless defined read($fh, $sample, 65536);
    return 0 if $sample =~ /<\?(?:php|=)|\A(?:#!|MZ|\x7fELF|\xca\xfe\xba\xbe)/i;
    return 1;
}

# Convert only the scanner's own canonical path representation. No shell
# interpretation. Re-encoding must reproduce the manifest field byte for byte.
sub manifest_path {
    my ($encoded) = @_;
    my $path = $encoded;
    if ($path =~ s/^\$'(.*)'\z/$1/) {
        my %esc = (n => "\n", r => "\r", t => "\t", a => "\a", b => "\b", f => "\f", v => "\x0b", e => "\e");
        $path =~ s/\\([0-7]{3}|.)/length($1) == 3 ? chr(oct($1)) : ($esc{$1} \/\/ $1)/ge;
    } else { $path =~ s/\\(.)/$1/g }
    return unless $path =~ m{\A/} && quoted($path) eq $encoded;
    return $path;
}

sub current_record {
    my ($path) = @_;
    unless (lstat $path) { return $!{ENOENT} ? 'MISSING' : undef }
    my $row = record($path) // return;
    chomp $row;
    return (split /\t/, $row, 2)[1];
}

# Accept only literal PHP return values. Functions, variable interpolation,
# comments, concatenation and extra statements do not match this grammar.
sub literal_cache {
    my ($text) = @_;
    return 0 unless $text =~ /\A<\?php\s+return\s+/igc;
    my @close;
    my $value = 1;
    while (1) {
        $text =~ /\G\s*/gc;
        if (@close && $text =~ /\G([\]\)])/gc) {
            return 0 unless pop(@close) eq $1;
        } elsif ($value && $text =~ /\G(\[|array\s*\()/igc) {
            push @close, $1 eq '[' ? ']' : ')';
            next;
        } elsif ($value && $text =~ /\G(?:'(?:[^'\\]++|\\.)*+'|-?\d+(?:\.\d+)?|true|false|null)/igc) {
            # A scalar or an array key.
        } elsif (!$value && @close && $text =~ /\G(?:,|=>)/gc) {
            $value = 1;
            next;
        } else { return 0 }
        $value = 0;
        last unless @close;
    }
    return $text =~ /\G\s*;\s*(?:\?>\s*)?\z/gc ? 1 : 0;
}

my $baseline_token;
sub runtime_profile {
    my ($path, $entry, $scope) = @_;
    return unless $scope && $path !~ m{/(?:\.\.?|)/} && $entry->{'+'} && (!$entry->{'-'} || $entry->{'-'} eq $entry->{'+'});
    my ($type, $mode, $uid, $gid) = split /\|/, $entry->{'+'};
    return if oct($mode) & 07002;
    my $kind;
    if ($type eq 'directory' && $scope =~ m{/tmp/assets$} && $path =~ m{/[a-f0-9]{8,64}$}i) {
        $kind = 'generated asset directories';
    } elsif ($type eq 'regular file' && !(oct($mode) & 0111) && $scope =~ m{/data/cache/application$}
             && $path =~ m{/(?:cronLastRunTime|[a-f0-9]{12,64})\.php$}i) {
        sysopen my $fh, $path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK or return;
        return unless -f $fh;
        my $data;
        return unless defined read($fh, $data, 1048577) && length($data) <= 1048576;
        return unless sha256_hex($data) eq $entry->{'+hash'} && literal_cache($data);
        $kind = 'literal PHP cache';
    } else { return }
    return { group => "Runtime profile / " . quoted($scope), part => $kind,
        message => "$kind under " . quoted($scope) . " mode:uid:gid=$mode:$uid:$gid",
        baseline => $baseline_token };
}

sub integrity_reviewed {
    my ($encoded, $entry, $category, $dir, $action) = @_;
    my $path = manifest_path($encoded) // return 0;
    my ($scope) = $category eq 'runtime data' ? ($path =~ m{\A(.+?/(?:data/cache/application|tmp/assets|data/logs))/}) : ();
    my $profile = runtime_profile($path, $entry, $scope);
    my $target = $scope ? quoted($scope) : $dir;
    my $group = $path eq $CONFIG ? 'Integrity / scanner settings' : "Integrity / $category / $target";
    my $current = $entry->{'+'} ? "$entry->{'+'}\t$entry->{'+hash'}" : 'MISSING';
    my $previous = $entry->{'-'} ? "$entry->{'-'} $entry->{'-hash'}" : 'MISSING';
    my $file = { path => $path, record => $current, baseline => $baseline_token };
    my $message = "$action: $encoded | previous=$previous | current=" . ($current =~ s/\t/ /r);
    return reviewed($group, $encoded, $message, 0, $file, $profile);
}

sub directory_changes {
    my ($name, $rows) = @_;
    my %dirs;
    for my $path (sort keys %$rows) {
        my $entry = $rows->{$path};
        my $action = $entry->{'-'} && $entry->{'+'} ? 'modified' : $entry->{'-'} ? 'removed' : 'added';
        my ($dir, $file) = $path =~ m{^(.*)/([^/]*)$};
        $dir ||= '/';
        my $raw = list('VOLATILE_PATHS') ? manifest_path($path) : undef;
        my $explicit = defined($raw) && scalar grep { index($raw, "$_/") == 0 } list('VOLATILE_PATHS');
        my $runtime = $explicit || $path =~ m{/(?:data/(?:cache|logs)|tmp/assets)/|^/var/(?:cache|log)/};
        my $category = $name eq 'privileged.tsv' ? 'privileged files'
                     : $path =~ m{(?:^|/)(?:etc|config)(?:/|$)|\.(?:conf|ini|cfg|service)$} ? 'configuration'
                     : $explicit && $path =~ m{/(?:bin|sbin|libexec)/} ? 'programs'
                     : $runtime ? 'runtime data'
                     : $path =~ m{/(?:bin|sbin|libexec|lib\d*)/} ? 'programs' : 'files';
        my $routine = $category eq 'runtime data' && routine_data($explicit ? $raw : $path, $entry, $explicit);
        my ($type, $mode) = split /\|/, ($entry->{'+'} // '');
        my $critical = $name eq 'privileged.tsv' || ($action eq 'added' && $type =~ /^regular /
            && (oct($mode) & 0111) && ($runtime || $path =~ m{/(?:upload|uploads|tmp)/}));
        if (!$routine && $name ne 'privileged.tsv' && integrity_reviewed($path, $entry, $category, $dir, $action)) {
            $routine_rows{$path} = 1;
            next;
        }
        my $level = $critical ? 'critical' : $routine ? 'info' : 'warn';
        my $group = $dirs{$level}{"$category in $dir"} //= {};
        push @{$group->{$action}}, $file;
        $routine_rows{$path} = 1 if $routine;
    }
    for my $level (qw(critical warn info)) {
        for my $key (sort keys %{$dirs{$level}}) {
            my @parts;
            for my $action (qw(added removed modified)) {
                my $files = $dirs{$level}{$key}{$action} or next;
                my $count = @$files;
                my $examples = join(', ', @$files[0 .. ($count > 3 ? 2 : $count - 1)]);
                $examples .= ', ...' if $count > 3;
                push @parts, "$count $action ($examples)";
            }
            my $msg = "Integrity: $key - " . join('; ', @parts);
            if ($level eq 'info') { note($msg) }
            else { finding(($level eq 'critical' ? 'CRITICAL ' : '') . $msg) }
        }
    }
}


sub compare {
    my ($old, $new, $name, $diff) = @_;
    my $rc = run("$work/diff", 'diff', '-u', '--label', "approved/$name", '--label', "current/$name",
                 "$old/$name", "$new/$name");
    if (!$rc) { note("$name unchanged") }
    elsif ($rc == 1) {
        if (!$diff) { finding("$name differs (added +, removed -)") }
        elsif ($name eq 'ports.tsv') { finding('Integrity: listening network ports changed') }
        elsif ($name eq 'accounts.tsv') { finding('Integrity: user accounts or groups changed') }
        my $fh = input("$work/diff");
        my %paths;
        while (<$fh>) {
            print;
            next unless $diff;
            print $diff $_ or fail('Cannot save full diff');
            next unless $name =~ /^(quick|full|privileged)\.tsv$/ && /^([+-])([^\t]+)\t([^\t\n]+)/;
            my ($side, $path, $meta) = ($1, $2, $3);
            next if $meta eq 'MISSING';
            $paths{$path}{$side} = $meta;
            my (undef, undef, $hash) = split /\t/;
            chomp $hash if defined $hash;
            $paths{$path}{$side . 'hash'} = $hash;
        }
        directory_changes($name, \%paths) if %paths;
    } else { error("Comparison failed: $name") }
}

sub accounts {
    my $fh = input('/etc/passwd');
    while (<$fh>) {
        my ($user, $uid) = (split /:/)[0,2];
        finding('Unexpected UID 0 account: ' . quoted($user)) if $uid == 0 && !allowed('ALLOWED_UID0', $user);
    }
    finding('/etc/ld.so.preload exists; review legitimate preload configuration') if -e '/etc/ld.so.preload';
}

sub processes {
    for my $path (glob '/proc/[0-9]*/exe') {
        my $exe = readlink($path) // next;
        $path =~ s{^/proc/}{};
        if ($exe =~ m{^/(?:tmp|var/tmp|dev/shm)/|^/?memfd:}) {
            finding("Process $path: unusual executable " . quoted($exe));
        } elsif ($exe =~ / \(deleted\)\z/) {
            finding("Process $path: deleted executable " . quoted($exe) . ' (also possible after updates)');
        }
    }
    return unless $cfg{CHECK_TEMP};
    for my $root (qw(/tmp /var/tmp /dev/shm)) {
        next unless -d $root;
        my @skip = map { ('!', '-path', $_) } list('EXCLUDE_PATHS');
        traverse($root, 'temporary-file scan', sub {
            finding('Executable in temporary location: ' . quoted($_[0]));
        }, qw(-type f -perm /111), @skip);
    }
}

sub journal {
    my @units = map { ('-u', $_) } @_;
    return run("$work/journal", 'journalctl', '--since', "$cfg{SSH_LOOKBACK_MIN} minutes ago",
               '--no-pager', '-q', '-o', 'cat', @units);
}

# Finding approvals are independent of baseline manifests. Only explicitly
# supported detectors submit structured evidence here.
my ($accepted, %observed, %matched, %expired);
my $json = JSON::PP->new->canonical->ascii;

sub review_state {
    my ($name) = @_;
    my $path = "$STATE/$name.json";
    return {} unless -e $path || -l $path;
    fail("Unsafe $name state") unless trusted($path);
    my $data = $json->decode(contents($path));
    fail("Invalid or foreign $name state") unless ref($data) eq 'HASH' && ($data->{host} // '') eq $host;
    return $data;
}

sub save_review_state {
    my ($name, $data) = @_;
    $data->{host} = $host;
    write_file("$work/$name", $json->encode($data));
    rename "$work/$name", "$STATE/$name.json" or fail("Cannot save $name state");
}

sub reviewed {
    # Keep the original category flag in the digest so existing approvals still match.
    # Only the approval's until field controls expiry.
    my ($group, $part, $message, $legacy_flag, $file, $profile) = @_;
    my $item = { group => $group, part => $part, message => $message, temporary => $legacy_flag ? 1 : 0 };
    $item->{file} = $file if $file;
    $item->{profile} = $profile if $profile;
    my $id = sha256_hex($json->encode($item));
    $observed{$id} = $item;
    if ($profile) {
        my $key = sha256_hex($json->encode($profile));
        if (my $policy = $accepted->{$key}) {
            fail('Invalid runtime profile') unless $json->encode($policy->{item}) eq $json->encode($profile)
                && defined $policy->{until} && $policy->{until} eq '0';
            $matched{$id} = 1;
            note("Runtime profile $key $message");
            return 1;
        }
    }
    my $entry = $accepted->{$id} or return 0;
    fail('Invalid approval record') unless sha256_hex($json->encode($entry->{item})) eq $id
        && defined($entry->{until}) && $entry->{until} =~ /^\d+$/;
    if ($entry->{until} && $entry->{until} <= time) {
        $expired{$id} = 1;
        return 0;
    }
    $matched{$id} = 1;
    note("Accepted finding $id $message");
    return 1;
}

sub file_evidence {
    my ($path) = @_;
    my @s = lstat $path;
    return unless @s && S_ISREG($s[2]);
    my $hash = file_hash($path) // return;
    my @end = lstat $path;
    return unless @end && join(':', @s[0,1,2,4,5,7,9,10]) eq join(':', @end[0,1,2,4,5,7,9,10]);
    return { path => $path, sha256 => $hash, metadata => sprintf('%04o:%d:%d', $s[2] & 07777, @s[4,5]) };
}

sub review_upload {
    my ($root, $path, $messages, $before) = @_;
    return unless @$messages;
    my $file = file_evidence($path);
    my @now = lstat $path;
    if (!$file || !@now || join(':', @$before[0,1,2,4,5,7,9,10]) ne join(':', @now[0,1,2,4,5,7,9,10])) {
        finding($_) for @$messages;
        return error('Cannot verify stable upload: ' . quoted($path));
    }
    for my $msg (@$messages) {
        my ($rule) = split /: /, $msg, 2;
        my ($group, $part) = (quoted($root) . " / $rule", quoted($path));
        my $limited = $rule =~ /^Archive inspection incomplete/;
        if ($rule =~ /^(?:Script-like filename|PHP opening tag|Possible PHP webshell)/
            && $path =~ m{\A(.+?/(?:extensions?|installers?))/([^/]+)}i) {
            $group = 'Extensions / ' . quoted($1);
            $part = quoted($2);
        }
        finding($msg) unless reviewed($group, $part, $msg, $limited, $file);
    }
}

sub review_prompt {
    print $_[0];
    my $line = <STDIN>;
    return 'q' unless defined $line;
    chomp $line;
    return lc $line;
}

sub review_audit {
    my ($action, $batch, $ids, $until) = @_;
    write_file("$LOG/audit.log", "INFO  $action batch=$batch UTC=" . utc() .
        " expires=$until findings=" . join(',', @$ids) . "\n", '>>');
}

# Presentation only. Never include a URL in the finding identity.
sub tracker_link {
    my ($line) = @_;
    return unless $line =~ /\A(?:WARN  |INFO  CVE resolved: |[a-z0-9-]+ )?(?:VULNERABLE|UNVERIFIED|FIXED|REMOVED) (CVE-[0-9]{4}-[0-9]{4,})(?= |\z)/;
    return ($1, "https://security-tracker.debian.org/tracker/$1");
}

sub with_tracker {
    my ($line) = @_;
    my (undef, $url) = tracker_link($line);
    return $url ? "$line $url" : $line;
}

sub list_or_revoke {
    my ($mode, $target) = @_;
    my %batches;
    for my $id (sort keys %$accepted) {
        my $entry = $accepted->{$id};
        next if defined $target && $target ne $entry->{batch} && $target ne $id;
        push @{$batches{$entry->{batch}}}, $id;
    }
    fail('Unknown approval or finding ID') if defined $target && !%batches;
    say 'No accepted findings.' unless %batches;
    for my $batch (sort keys %batches) {
        my @ids = @{$batches{$batch}};
        my $entry = $accepted->{$ids[0]};
        if ($mode eq '--revoke') {
            review_audit('revoking', $batch, \@ids, 0);
            delete @$accepted{@ids};
            save_review_state('accepted', { entries => $accepted });
            say "Revoked $batch: " . scalar(@ids) . ' findings';
            next;
        }
        my $expiry = $entry->{until} ? strftime('%FT%TZ', gmtime($entry->{until})) : 'never';
        $expiry .= ' (expired)' if $entry->{until} && $entry->{until} <= time;
        say "$batch  $entry->{item}{group}  count=" . scalar(@ids) . " expires=$expiry";
        if (defined $target) {
            for my $id (@ids) {
                my $item = $accepted->{$id}{item};
                say "$id  " . with_tracker($item->{message});
            }
        }
    }
    return 0;
}

sub review_findings {
    my ($lock) = @_;
    my $scan = review_state('findings');
    fail('Run a complete --full scan before reviewing findings') unless $scan->{items};
    fail('Configuration changed. Run --full again') unless $scan->{config} eq $config_hash;
    my $items = $scan->{items};
    my $snapshot = file_hash("$STATE/findings.json") // fail('Cannot verify review snapshot');
    my $revision = $json->encode($accepted);
    # Do not block scheduled scans while the operator reads the menu.
    flock($lock, LOCK_UN) or fail('Cannot release scan lock');
    local $| = 1;
    say "Reviewable findings from full scan $scan->{utc}. Decisions leave the baseline unchanged.";
    my (%skip, %skip_ids);
    while (1) {
        my %groups;
        for my $id (sort keys %$items) {
            next if $skip_ids{$id} || ($accepted->{$id} && (!$accepted->{$id}{until} || $accepted->{$id}{until} > time));
            next if $items->{$id}{profile} && $accepted->{sha256_hex($json->encode($items->{$id}{profile}))};
            my $g = $items->{$id}{group};
            push @{$groups{$g}}, $id unless $skip{$g};
        }
        my @groups = sort { ($a =~ /^Integrity/ ? 1 : 0) <=> ($b =~ /^Integrity/ ? 1 : 0) || $a cmp $b } keys %groups;
        last unless @groups;
        say "\nGroup   Findings   Category";
        printf "%5d   %8d   %s\n", $_ + 1, scalar(@{$groups{$groups[$_]}}), $groups[$_] for 0 .. $#groups;
        my $choice = review_prompt('Group number, [R]ecursive directory or [Q]uit: ');
        last if $choice eq 'q';
        my ($group, @ids);
        if ($choice eq 'r') {
            # Keep case and whitespace in paths; review_prompt is for commands.
            print 'Absolute directory path (includes all subdirectories): ';
            my $dir = <STDIN>;
            last unless defined $dir;
            chomp $dir;
            $dir =~ s{/+\z}{} unless $dir eq '/';
            next unless $dir =~ m{\A/} && $dir !~ m{/(?:\.\.?)(?:/|\z)};
            my $prefix = $dir eq '/' ? '/' : "$dir/";
            @ids = grep {
                my $path = $items->{$_}{file} ? $items->{$_}{file}{path} : '';
                $path eq $dir || index($path, $prefix) == 0
            } sort map { @$_ } values %groups;
            $group = 'Directory / ' . quoted($dir);
            say scalar(@ids) . ' findings in selected directory tree.';
        } else {
            next unless $choice =~ /^[1-9]\d*$/ && $choice <= @groups;
            $group = $groups[$choice - 1];
            @ids = @{$groups{$group}};
        }
        while (@ids) {
            my (%parts, %files, %rules, %profiles);
            for my $id (@ids) {
                my $item = $items->{$id};
                push @{$parts{$item->{part}}}, $id;
                $files{$item->{file}{path}} = 1 if $item->{file};
                my ($rule) = split /: /, $item->{message}, 2;
                ++$rules{$rule} if $item->{file};
                if (my $profile = $item->{profile}) {
                    push @{$profiles{$profile->{message}}}, $id;
                }
            }
            my @parts = sort keys %parts;
            say "\n$group | " . scalar(@ids) . " findings | " . scalar(@parts) . ' items | ' . scalar(keys %files) . ' files';
            say "  $rules{$_}  $_" for sort keys %rules;
            say 'Example: ' . with_tracker($items->{$ids[0]}{message});
            say 'V covers future matching runtime entries. A and T cover only the current entries.' if %profiles;
            my $option = %profiles ? '[V]olatile profile  ' : '';
            my $cmd = review_prompt($option . '[A]ccept exact matches without expiry  ' .
                '[T]emporary  [L]ist/select item  [F]ile  [D]etails  [S]kip  [B]ack  [Q]uit: ');
            return 0 if $cmd eq 'q';
            last if $cmd eq 'b';
            if ($cmd eq 's') {
                if ($group =~ /^Directory \/ /) { $skip_ids{$_}=1 for @ids }
                else { $skip{$group} = 1 }
                last;
            }
            if ($cmd eq 'd') {
                for my $id (@ids) {
                    my $item = $items->{$id};
                    say "$id  " . with_tracker($item->{message});
                    say "  SHA256=$item->{file}{sha256} mode:uid:gid=$item->{file}{metadata}" if $item->{file} && !exists $item->{file}{record};
                }
                next;
            }
            if ($cmd eq 'l') {
                printf "%5d  %s (%d)\n", $_ + 1, $parts[$_], scalar(@{$parts{$parts[$_]}}) for 0 .. $#parts;
                my $pick = review_prompt('Select one number or Enter to keep all: ');
                @ids = @{$parts{$parts[$pick-1]}} if $pick =~ /^[1-9]\d*$/ && $pick <= @parts;
                next;
            }
            if ($cmd eq 'f') {
                my @paths = sort keys %files;
                next unless @paths;
                printf "%5d  %s\n", $_ + 1, quoted($paths[$_]) for 0 .. $#paths;
                my $pick = review_prompt('Select one file number or Enter to keep all: ');
                @ids = grep { $items->{$_}{file} && $items->{$_}{file}{path} eq $paths[$pick - 1] } @ids
                    if $pick =~ /^[1-9]\d*$/ && $pick <= @paths;
                next;
            }
            my @selected = @ids;
            if ($cmd eq 'v' && %profiles) {
                @selected = map { @$_ } values %profiles;
                say 'This covers future matching runtime entries in these scopes, including new paths:';
                say "  $_" for sort keys %profiles;
                say 'Only these profiles are accepted. Other findings remain pending.';
            } else { next unless $cmd eq 't' || $cmd eq 'a' }
            my $days = 0;
            if ($cmd eq 't') {
                $days = review_prompt('Days (1-30): ');
                next unless $days =~ /\A(?:[1-9]|[12]\d|30)\z/;
            }
            my $duration = $days ? "for $days days" : 'until revoked or changed';
            my $what = $cmd eq 'v' ? scalar(keys %profiles) . ' runtime profiles' : scalar(@ids) . ' findings';
            next unless review_prompt("Type ACCEPT to accept $what $duration: ") eq 'accept';
            flock($lock, LOCK_EX | LOCK_NB) or fail('Scan running. Retry review after completion');
            my $current = review_state('accepted')->{entries} // {};
            fail('Review data changed. Restart review') unless $revision eq $json->encode($current)
                && (file_hash("$STATE/findings.json") // '') eq $snapshot
                && (file_hash($CONFIG) // '') eq $config_hash;
            my (%checked, %decisions);
            my $pointer = file_hash("$STATE/current") // '';
            my $until = $days ? time + 86400 * $days : 0;
            my $batch = substr(sha256_hex(join(':', $$, time, @selected)), 0, 20);
            for my $id (@selected) {
                my $item = $items->{$id};
                fail('Invalid finding digest') unless sha256_hex($json->encode($item)) eq $id;
                if (my $file = $item->{file}) {
                    if (exists $file->{record}) {
                        fail('Baseline changed. Run --full again') if $file->{baseline} && $file->{baseline} ne $pointer;
                        my $now = current_record($file->{path});
                        fail('File changed. Run --full and review again') unless defined $now && $now eq $file->{record};
                    } else {
                        my $now = $checked{$file->{path}} //= file_evidence($file->{path});
                        fail('Upload changed. Run --full and review again') unless $now && $json->encode($now) eq $json->encode($file);
                    }
                }
                my $decision = $cmd eq 'v' ? $item->{profile} : $item;
                my $key = sha256_hex($json->encode($decision));
                $decisions{$key} = { batch => $batch, until => $until, item => $decision };
            }
            review_audit('accepting', $batch, [sort keys %decisions], $until);
            $accepted->{$_} = $decisions{$_} for keys %decisions;
            save_review_state('accepted', { entries => $accepted });
            $revision = $json->encode($accepted);
            flock($lock, LOCK_UN) or fail('Cannot release scan lock');
            say "Accepted batch $batch. Revoke with --revoke $batch";
            last;
        }
    }
    say 'No more unskipped groups. Run --full to refresh the report.';
    return 0;
}

sub ssh_logs {
    return note('SSH journal scan disabled') unless list('SSH_UNITS');
    return error('Cannot read SSH journal') if journal(list('SSH_UNITS'));
    note('No SSH journal entries in lookback; verify logging if unexpected') unless -s "$work/journal";
    my $fh = input("$work/journal");
    my $count = 0;
    while (<$fh>) { ++$count if /Failed password|Invalid user|authentication failure|Failed publickey/i }
    note("SSH failure-related messages in last $cfg{SSH_LOOKBACK_MIN} minutes: $count");
    finding("SSH failure-message threshold reached: $count") if $count >= $cfg{SSH_FAIL_THRESHOLD};
    seek $fh, 0, 0 or fail('Cannot rewind journal');
    my %logins;
    while (<$fh>) {
        next unless /^Accepted\s+\S+\s+for\s+(\S+)\s+from\s+(\S+)/;
        ++$logins{$2}{$1};
    }
    for my $ip (sort keys %logins) {
        for my $user (sort keys %{$logins{$ip}}) {
            my $msg = 'SSH accepted login: user=' . quoted($user) . ' ip=' . quoted($ip)
                    . " count=$logins{$ip}{$user}";
            my $trusted = trusted_login($ip);
            my $pair = quoted($user) . ' from ' . quoted($ip);
            if ((!$trusted || $user eq 'www-data') &&
                reviewed("SSH / $pair", $pair, "SSH $pair trusted=$trusted", 1)) {
                note("Reviewed $msg");
            } else { $trusted ? note($msg) : finding($msg) }
        }
    }
}

sub outbound {
    return unless $cfg{CHECK_OUTBOUND};
    my $mode = $cfg{OUTBOUND_MODE};
    my %listeners;
    if ($mode eq 'likely-outbound') {
        return error('No listening inventory for outbound classification') unless -f "$work/current/ports.tsv";
        my $fh = input("$work/current/ports.tsv");
        while (<$fh>) { $listeners{$1} = 1 if /^tcp\t.*:(\d+)$/ }
    }
    return error('Established TCP inventory failed') if sockets(qw(-H -ntp state established));
    my $fh = input("$work/ss");
    while (<$fh>) {
        chomp;
        next unless length;
        s/^ESTAB\s+//;
        my ($local, $peer, $proc) = (split ' ', $_, 5)[2..4];
        unless (defined $peer && $peer =~ /:\d+$/ && $local =~ /:(\d+)$/) {
            error('Unrecognized established TCP socket output');
            next;
        }
        next if $listeners{$1};
        my $ip = $peer;
        $ip =~ s/:\d+$//;
        $ip =~ s/^\[|\]$//g;
        next if $ip =~ /^(?:(?:::ffff:)?127\.|::1$)/ || allowed('ALLOWED_REMOTE_IPS', $ip);
        finding("Established TCP peer outside allowlist ($mode; direction heuristic): " .
            quoted($peer) . ' local=' . quoted($local) . ' process=' . quoted($proc // 'unknown'));
    }
}

sub apache_files {
    my ($vhosts) = @_;
    my @dirs = list($vhosts ? 'APACHE_VHOST_DIRS' : 'APACHE_LOG_DIRS');
    my $auto = $vhosts ? '/etc/apache2/sites-enabled' : '/var/log/apache2';
    push @dirs, $auto if $cfg{APACHE_AUTO_LOGS} && -d $auto;
    my @files;
    for my $root (@dirs) {
        unless (-d $root && !-l $root) {
            error('Apache directory unavailable or symlink: ' . quoted($root));
            next;
        }
        my @filters = $vhosts ? ('-maxdepth', 1, '(', '-type', 'f', '-o', '-type', 'l', ')', '-name', '*.conf')
                              : ('-type', 'f');
        traverse($root, 'Apache discovery', sub {
            my ($name) = $_[0] =~ m{([^/]+)\z};
            push @files, $_[0] if $vhosts || ($name =~ /\.log\z|_log\z|access|error/ &&
                                              $name !~ /\.(gz|xz|zst|bz2)\z|\.[0-9]/);
        }, @filters);
    }
    return @files;
}

sub apache_logs {
    my (%seen, %scanned, %reviewed);
    my $probe = qr{/\.env|/\.git/|/wp-admin/|/wp-login\.php|/vendor/phpunit/|/etc/passwd|%2e%2e|\.\./|%252e%252e|/cgi-bin/|/shell\.php|/cmd\.php|%00|/\.htaccess|/\.user\.ini}i;
    for my $path (list('APACHE_LOGS'), apache_files(0)) {
        next if $seen{$path}++;
        my $label = quoted($path);
        unless (-f $path && !-l $path) { error("Apache log unavailable or symlink: $label"); next }
        if (run("$work/tail", 'timeout', $cfg{SCAN_TIMEOUT}, 'tail', '-n', $cfg{LOG_TAIL_LINES}, '--', $path)) {
            error("Cannot read Apache log: $label");
            next;
        }
        my $fh = input("$work/tail");
        my ($failed, $total) = (0, 0);
        my (%samples, %counts);
        while (<$fh>) {
            next unless /^[^"]*\[[^\]]+\]\s*"((?:[^"\\]|\\.)*)"\s+(\d{3})(?:\s|$)/;
            my ($request, $status) = ($1, $2);
            ++$failed if $status =~ /^5/;
            next unless $request =~ /^([A-Z]+)\s+(\S+)/;
            my ($method, $target) = ($1, $2);
            next unless $target =~ /($probe)/;
            my $pattern = $1;
            my $group = $status =~ /^2/ ? '2xx' : $status =~ /^5/ ? '5xx'
                      : $status =~ /^3/ ? 'redirects' : $status =~ /^(400|403|404)$/ ? 'rejected' : 'other';
            ++$total;
            ++$counts{$group};
            # Never include credentials or query values in examples.
            my $examples = $samples{$group} //= {};
            $examples->{"$method $pattern ($status)"} = 1 if keys %$examples < 3;
        }
        for my $group (qw(2xx 5xx other)) {
            next unless $counts{$group};
            my $kind = $group eq 'other' ? 'other status codes' : "$group status";
            finding("Apache: $counts{$group} suspicious request(s) with $kind in $label examples=" .
                join(', ', sort keys %{$samples{$group}}));
        }
        if ($total) {
            my $summary = join(', ', map { "$_=" . ($counts{$_} // 0) } qw(rejected redirects 2xx 5xx other));
            note("Apache probes: $label - $total matched ($summary)");
            for my $group (qw(rejected redirects)) {
                note("Apache $group examples: $label " . join(', ', sort keys %{$samples{$group}})) if $counts{$group};
            }
        }
        my $state = "$STATE/apache-probes-" . sha256_hex("$path\0$cfg{LOG_TAIL_LINES}");
        if (-f $state && contents($state) =~ /\A(\d+)\n\z/) {
            my $previous = $1;
            finding("Apache: probe count rose from $previous to $total in the log tail: $label")
                if $total >= $previous + 50 && $total >= 3 * $previous;
        }
        write_file("$work/probes", "$total\n");
        rename "$work/probes", $state or fail('Cannot save Apache probe count');
        finding("Apache: $failed HTTP 5xx responses in log tail: $label") if $failed >= $cfg{APACHE_5XX_THRESHOLD};
        $scanned{$path} = 1;
        note("Apache log checked: $label");
    }
    note('No Apache logs configured/discovered') unless %seen;
    for my $path (apache_files(1)) {
        my $file = abs_path($path);
        unless (defined $file && trusted($file)) {
            error('Untrusted/unreadable Apache vhost config: ' . quoted($path));
            next;
        }
        next if $reviewed{$file}++;
        my $fh = input($file);
        while (<$fh>) {
            next unless /^\s*(?:CustomLog|ErrorLog|TransferLog)\s+(?:"([^"]*)"|(\S+))/i;
            my $log = $1 // $2;
            $log =~ s{^\$\{APACHE_LOG_DIR\}/}{$cfg{APACHE_DEFAULT_LOG_DIR}/};
            if ($log =~ m{^/} && $log !~ /\$/) {
                finding('Apache vhost log not in current scan: ' . quoted($log) . ' config=' . quoted($path))
                    unless $scanned{$log};
            } else {
                note('Apache vhost log directive requires manual coverage check (relative/piped/variable/syslog): ' . quoted($path));
            }
        }
    }
}

sub gitea_count {
    my $fh = input($_[0]);
    my $count = 0;
    while (<$fh>) {
        ++$count if /authentication fail|invalid credentials|failed login|invalid token|unauthorized|permission denied|new administrator|admin.*(creat|delet|chang)|hook.*(error|fail)/i;
    }
    return $count;
}

sub gitea_logs {
    for my $file (list('GITEA_LOGS')) {
        my $label = quoted($file);
        unless (-f $file) { error("Gitea log unavailable: $label"); next }
        if (run("$work/tail", 'tail', '-n', $cfg{LOG_TAIL_LINES}, '--', $file)) {
            error("Cannot read Gitea log: $label");
            next;
        }
        my $count = gitea_count("$work/tail");
        if ($count) { finding("Gitea: $count matching lines in last $cfg{LOG_TAIL_LINES} lines of $label") }
        else { note("Gitea: no pattern matches in $label") }
    }
    for my $unit (list('GITEA_UNITS')) {
        if (journal($unit)) { error("Cannot read $unit journal"); next }
        my $count = gitea_count("$work/journal");
        finding("$unit: $count suspicious/authentication-related journal messages") if $count;
    }
}

sub web_scan {
    my ($key, $label, $callback) = @_;
    for my $root (list($key)) {
        unless (-d $root && !-l $root) { error("$label root unavailable or symlink: " . quoted($root)); next }
        traverse($root, "$label scan", $callback, exclusions());
    }
}

sub webshells {
    my $skipped = 0;
    my $pattern = qr{
        (eval|assert)\s*\(\s*(base64_decode|gzinflate|gzuncompress|str_rot13)\s*\(
        | (system|shell_exec|passthru|exec|popen|proc_open|eval|assert)\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)
        | \$_(GET|POST|REQUEST|COOKIE)\s*\[[^\]]+\]\s*\(
    }ix;
    web_scan('WEB_ROOTS', 'Web', sub {
        my ($p) = @_;
        return unless -f $p && !-l $p && $p =~ /\.(?:php[0-9]?|phtml|phar|inc|php\..*|pht)\z/is;
        if (-s $p > $cfg{WEB_MAX_BYTES}) { ++$skipped; return }
        sysopen my $fh, $p, O_RDONLY | O_NOFOLLOW | O_NONBLOCK or return error('Cannot scan web file: ' . quoted($p));
        while (<$fh>) {
            if (/$pattern/) { finding('Possible PHP webshell pattern: ' . quoted($p)); last }
        }
        error('Cannot scan web file: ' . quoted($p)) if $fh->error;
    });
    note("PHP scan skipped $skipped files exceeding WEB_MAX_BYTES") if $skipped;
    note('No PHP web roots configured') unless list('WEB_ROOTS');
}

sub upload_name {
    my ($name, $label) = @_;
    if ($name =~ /\.(php(?:[0-9.].*)?|phtml|phar|pht|cgi|pl|py|sh|jsp|aspx?|shtml|fcgi)\z/is) {
        if ($verified_upload) { note("Verified script-like filename: $label") }
        else { finding("Script-like filename in upload tree: $label") }
    } elsif ($name =~ m{(?:^|[/\\])(?:\.htaccess|\.user\.ini|php\.ini|web\.config)\z}i) {
        finding("Server/runtime control file in upload tree: $label");
    }
}

sub upload_kind {
    my ($data) = @_;
    return 'ZIP' if $data =~ /\APK(?:\x03\x04|\x05\x06)/;
    return 'gzip' if $data =~ /\A\x1f\x8b/;
    return 'unsupported archive' if $data =~ /\A(?:Rar!\x1a\x07|7z\xbc\xaf\x27\x1c|BZh[1-9]|\xfd7zXZ\0|.{257}ustar)/s;
    return 'OLE/CFB' if $data =~ /\A\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1/;
    return 'PDF' if $data =~ /\A%PDF-/;
    return 'JPEG' if $data =~ /\A\xff\xd8\xff/;
    return 'PNG' if $data =~ /\A\x89PNG\r\n\x1a\n/;
    return 'GIF' if $data =~ /\AGIF8[79]a/;
    return 'WebP' if $data =~ /\ARIFF....WEBP/s;
    return 'TIFF' if $data =~ /\A(?:II\x2a\0|MM\0\x2a)/;
    return 'BMP' if $data =~ /\ABM/;
    return 'media' if $data =~ /\A(?:....ftyp|OggS|ID3|RIFF....(?:WAVE|AVI ))/s;
    return 'executable' if $data =~ /\A(?:\x7fELF|MZ|\xca\xfe\xba\xbe|#![ \t]*\/)/;
    return 'binary' if $data =~ /[\0-\x08\x0e-\x1f]/;
    if ($data =~ /[\x80-\xff]/) {
        my $copy = $data;
        return 'binary' unless utf8::decode($copy);
    }
    return 'text';
}

# A short echo tag can occur by chance. Require a plausible expression
# with a terminator in the same printable run for binary containers.
sub embedded_php {
    my ($data) = @_;
    while ($data =~ /<\?(php(?=\s)|=)/ig) {
        my $tag = lc $1;
        my ($code) = substr($data, pos($data), 2048) =~ /\A[ \r\n\t]*+([\t\r\n -~]+)/;
        next unless defined $code;
        return 1 if $code =~ /\A(?:eval|assert|system|shell_exec|passthru|exec|include|require|base64_decode)\s*\(/i;
        next unless $code =~ /;|\?>/;
        return 1 if $code =~ /\A(?:\$[a-z_]\w*|[a-z_]\w*\s*\(|['"][^'"]*['"]|\d+\s*(?:;|\?>))/i;
        return 1 if $tag eq 'php' && $code =~ /\A(?:echo|print|include|require|function|if|return|class|namespace)\b/i;
    }
    return 0;
}

sub embedded_pe {
    my ($data) = @_;
    while ($data =~ /MZ/g) {
        my $start = pos($data) - 2;
        last if $start + 64 > length $data;
        my $offset = unpack('V', substr($data, $start + 60, 4));
        next if $offset < 64 || $start + $offset + 4 > length $data;
        return 1 if substr($data, $start + $offset, 4) eq "PE\0\0";
    }
    return 0;
}

sub inspect_payload {
    my ($data, $kind, $label, $end) = @_;
    if ($kind eq 'text' && $data =~ /<\?(?:php(?:\s|\z)|=)/i) {
        my $danger = $data =~ /\b(?:eval|assert|system|shell_exec|passthru|exec|proc_open|popen)\s*\(/i
                  || $data =~ /\$_(?:GET|POST|REQUEST|COOKIE)\s*\[[^\]]+\]\s*\(/i;
        if ($danger) { finding("Possible PHP webshell pattern: $label") }
        elsif ($verified_upload) { note("Verified PHP content: $label") }
        else { finding("PHP opening tag in upload content (any extension): $label") }
    } elsif (embedded_php($data)) {
        finding("Suspicious $kind polyglot in upload: $label");
    }
    if ($data =~ /\x7fELF[\x01\x02][\x01\x02]\x01/
        || embedded_pe($data)
        || $data =~ m{(?:%%EOF|IEND....|\xff\xd9|;\x00)\s*(?:MZ|\x7fELF|\#!\s*/|PK\x03\x04)}s) {
        finding("Embedded executable or archive in $kind upload: $label");
    }
    return unless $end;
    my %markers = (JPEG => "\xff\xd9", PNG => "IEND\xaeB\x60\x82", PDF => '%%EOF');
    if (my $marker = $markers{$kind}) {
        my $offset = rindex($end, $marker);
        if ($offset < 0 || substr($end, $offset + length $marker) =~ /[^\0\r\n\t ]/) {
            finding("Structural anomaly in $kind upload (missing end or trailing data): $label");
        }
    }
}

sub inspect_content {
    my ($data, $label, $budget, $depth) = @_;
    my $kind = upload_kind($data);
    if ($kind eq 'ZIP' || $kind eq 'gzip') {
        die "depth limit\n" if $depth >= 2;
        if ($data =~ /\APK\x05\x06/) {
            die "invalid empty ZIP\n" unless $data =~ /\APK\x05\x06\0{18}\z/;
            return 'ZIP';
        }
        my $class = $kind eq 'ZIP' ? 'IO::Uncompress::Unzip' : 'IO::Uncompress::Gunzip';
        my $zip = $class->new(\$data, Transparent => 0, Strict => 1) or die "invalid archive\n";
        while (1) {
            die "entry limit\n" if --$budget->{entries} < 0;
            my $name = $zip->getHeaderInfo->{Name} // '';
            die "invalid name\n" if length($name) > 1024 || $name =~ /\0/;
            my $member = $label . '!' . quoted($name);
            upload_name($name, $member);
            finding("Unsafe archive path: $member") if $name =~ m{(?:\A[/\\]|(?:\A|[/\\])\.\.(?:[/\\]|\z))};
            my $body = '';
            while (1) {
                my $n = $zip->read(my $chunk, 16384);
                die "read failure\n" unless defined $n && $n >= 0;
                last unless $n;
                die "size limit\n" if ($budget->{bytes} -= $n) < 0;
                $body .= $chunk;
            }
            $kind = 'OOXML' if $name =~ m{^(?:word|xl|ppt)/};
            $kind = 'ODF' if $name eq 'mimetype' && $body =~ /^application\/vnd\.oasis\.opendocument\./;
            finding("Office macro project: $member") if $name =~ m{(?:^|/)vbaProject\.bin$}i;
            inspect_content($body, $member, $budget, $depth + 1);
            my $next = $zip->nextStream();
            die "stream failure\n" unless defined $next && $next >= 0;
            last unless $next;
        }
    } elsif ($kind eq 'unsupported archive') {
        finding("Archive inspection incomplete (unsupported format): $label");
    } elsif ($kind eq 'executable') {
        finding("Executable content in upload: $label");
    } else {
        inspect_payload($data, $kind, $label, $data);
    }
    return $kind;
}

sub inspect_upload {
    my ($path) = @_;
    my $label = quoted($path);
    local $verified_upload = 0;
    sysopen my $fh, $path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK or return error("Cannot open upload: $label");
    return error("Upload changed type: $label") unless -f $fh;
    my $size = -s $fh;
    return error("Cannot stat upload: $label") unless defined $size;
    my $max = 8 * 1024 * 1024;
    my $requested = $cfg{UPLOAD_SAMPLE_BYTES};
    my $hash = $verified_paths{$path};
    my $bytes = $hash && $size <= $max ? $size + 1 : $requested;
    defined read($fh, my $data, $bytes) or return error("Cannot read upload: $label");
    return error("Upload changed during inspection: $label") if length($data) < $bytes && length($data) != $size;
    if ($hash) {
        $verified_upload = $size <= $max && length($data) == $size && sha256_hex($data) eq $hash;
        if ($verified_upload) { note("Verified upload path and SHA256: $label") }
        else { finding("Upload exception hash mismatch or size limit: $label") }
    }
    upload_name($path, $label);
    my $kind = upload_kind($data);
    if ($kind eq 'ZIP' || $kind eq 'gzip') {
        if ($size > $max) {
            finding("Archive inspection incomplete (input size limit): $label");
            return $kind;
        }
        if (length($data) != $size) {
            seek($fh, 0, 0) && defined read($fh, $data, $max + 1) && length($data) == $size
                or return error("Cannot read archive: $label");
        }
        if ($kind eq 'ZIP') {
            my $eocd = rindex($data, "PK\x05\x06");
            if ($eocd >= 0 && $eocd + 22 <= length($data)) {
                my $end = $eocd + 22 + unpack('v', substr($data, $eocd + 20, 2));
                if ($end < length($data)) {
                    finding("Structural anomaly in ZIP upload (trailing data): $label");
                    inspect_payload(substr($data, $end), 'ZIP', $label);
                }
            }
        }
        local $SIG{ALRM} = sub { die "time limit\n" };
        my $result = eval {
            alarm 3;
            inspect_content($data, $label, { entries => 256, bytes => 16 * 1024 * 1024 }, 0);
        };
        alarm 0;
        unless ($result) {
            my $reason = $@ =~ /^(\w+ limit)\n\z/ ? $1 : 'invalid, encrypted or unsupported';
            finding("Archive inspection incomplete ($reason): $label");
            return $kind;
        }
        return $result;
    }
    return inspect_content($data, $label, undef, 0) if $kind eq 'executable' || $kind eq 'unsupported archive';
    my $tail = $data;
    if ($size > length($data)) {
        my $start = $size - $requested;
        seek($fh, $start, 0) && defined read($fh, $tail, $requested) && length($tail) == $requested
            or return error("Cannot read upload tail: $label");
        inspect_payload($tail, $kind, $label) if $start >= length($data);
        $data .= substr($tail, length($data) - $start) if $start < length($data);
    }
    inspect_payload($data, $kind, $label, $tail);
    return $kind;
}

sub upload_scan {
    my ($type) = @_;
    return if $type eq 'quick' && !$cfg{UPLOAD_QUICK};
    for my $root (list('UPLOAD_ROOTS')) {
        unless (-d $root && !-l $root) { error('Upload root unavailable or symlink: ' . quoted($root)); next }
        note("Upload root: " . quoted($root));
        my %formats;
        my $cutoff = time - 60 * $cfg{UPLOAD_LOOKBACK_MIN};
        traverse($root, 'upload scan', sub {
            my ($p) = @_;
            my @s = lstat $p or return error('Cannot stat upload: ' . quoted($p));
            return finding('Symlink in upload tree: ' . quoted($p)) if S_ISLNK($s[2]);
            return unless S_ISREG($s[2]);
            return if $type eq 'quick' && $s[9] < $cutoff && $s[10] < $cutoff;
            my @messages;
            {
                local $upload_messages = \@messages;
                finding('Executable permission in upload tree: ' . quoted($p)) if $s[2] & 0111;
                my $kind = inspect_upload($p);
                ++$formats{$kind} if defined $kind;
            }
            review_upload($root, $p, \@messages, \@s);
        }, exclusions('UPLOAD_EXCLUDE_PATHS'));
        note("Upload formats: " . join(" ", map { "$_=$formats{$_}" } sort keys %formats)) if %formats;
        note("Upload tree checked ($type): " . quoted($root));
    }
    note('No upload roots configured') unless list('UPLOAD_ROOTS');
}

sub web_code_permissions {
    return unless list('WEB_CODE_ROOTS');
    my (%uids, %gids);
    for my $user (list('WEB_SERVICE_USERS')) {
        my $uid = capture('id', '-u', '--', $user);
        my $groups = capture('id', '-G', '--', $user);
        unless (defined $uid && defined $groups) { error('Unknown web service account: ' . quoted($user)); next }
        chomp $uid;
        $uids{$uid} = 1;
        $gids{$_} = 1 for split ' ', $groups;
    }
    web_scan('WEB_CODE_ROOTS', 'Immutable code', sub {
        my ($p) = @_;
        my @s = lstat $p or return error('Cannot inspect code permissions: ' . quoted($p));
        my $mode = $s[2];
        return unless S_ISREG($mode) || S_ISDIR($mode);
        finding('Immutable code writable by web account or everyone: ' . quoted($p))
            if ($mode & 0002) || (($mode & 0200) && $uids{$s[4]}) || (($mode & 0020) && $gids{$s[5]});
    });
}

sub show_lines {
    my ($file, $limit) = @_;
    my $range = $limit ? "1,${limit}l" : 'l';
    error('Cannot display package report') if system('sed', '-n', $range, '--', $file);
}

sub package_check {
    return unless $cfg{CHECK_DPKG};
    my $rc = run("$work/dpkg", 'timeout', $cfg{SCAN_TIMEOUT}, 'dpkg', '-V');
    error("dpkg -V failed (exit $rc)") if $rc;
    error('dpkg -V emitted diagnostics; inspect manually') if -s "$work/dpkg.err";
    my $fh = input("$work/dpkg");
    my %pending;
    while (<$fh>) {
        chomp;
        my $line = $_;
        # Only accept unambiguous dpkg verification records. Keep unusual
        # diagnostics visible and independent from per-file decisions.
        unless (/\A(missing|[.?A-Za-z0-9]{9}) +(?:c +)?(\/[^\x00-\x1f]+)\z/) {
            finding('Unrecognized dpkg verification output: ' . quoted($line));
            next;
        }
        my ($status, $path) = ($1, $2);
        my $row = current_record($path);
        if (!defined($row) || ($status eq 'missing') != ($row eq 'MISSING')) {
            error('Cannot confirm dpkg result for ' . quoted($path));
            next;
        }
        my $group = $path =~ m{^/etc/} ? 'configuration' : 'package files';
        my $description = quoted($line) . ' | current=' . ($row =~ s/\t/ /r);
        note("dpkg verification: $description");
        next if reviewed("dpkg verification / $group", quoted($path), $description, 0,
            { path => $path, record => $row });
        push @{$pending{$group}}, quoted($path);
    }
    fail('Cannot read dpkg verification report') if $fh->error;
    for my $group (sort keys %pending) {
        my @paths = @{$pending{$group}};
        my $count = @paths;
        splice @paths, 3 if $count > 3;
        finding("dpkg -V: $count changed or missing $group (" . join(', ', @paths) .
            ($count > 3 ? ', ...' : '') . ')');
    }
}

sub package_update_check {
    return unless $cfg{CHECK_UPDATES};
    my $dir = '/var/lib/apt/lists';
    return error('APT package indexes are unavailable') unless -d $dir;
    my $newest = 0;
    for (glob "$dir/*") {
        next unless -f && !-l;
        my $mtime = (stat)[9];
        $newest = $mtime if $mtime > $newest;
    }
    if ($newest) {
        my $age = int((time - $newest) / 3600);
        $age = 0 if $age < 0;
        my $msg = "APT package indexes are approximately $age hours old";
        if ($age > $cfg{APT_MAX_INDEX_AGE_HOURS}) {
            finding("$msg (limit $cfg{APT_MAX_INDEX_AGE_HOURS}); update results may be stale");
        } else { note($msg) }
    } else { error('APT package indexes are empty; run apt update through normal maintenance') }

    my $limit = $cfg{UPDATE_MAX_LINES};
    my $rc = run("$work/apt", 'timeout', $cfg{SCAN_TIMEOUT}, qw(apt-get -s -o Debug::NoLocking=1 dist-upgrade));
    if ($rc) {
        error("APT upgrade simulation failed (exit $rc)");
        show_lines("$work/apt.err", $limit);
        return;
    }
    my $fh = input("$work/apt");
    my ($security, $regular, $removals) = (0, 0, 0);
    my @actions;
    while (<$fh>) {
        next unless /^(Inst|Remv) /;
        if ($1 eq 'Remv') { ++$removals }
        elsif (/security|UbuntuESM/i) { ++$security }
        else { ++$regular }
        push @actions, $_ if @actions < $limit;
    }
    finding("$security pending package action(s) appear to come from a security/ESM repository") if $security;
    finding("$regular other pending package upgrade action(s)") if $regular;
    finding("$removals package removal action(s) proposed by dist-upgrade simulation; review manually") if $removals;
    if (@actions) {
        write_file("$work/actions", join('', @actions));
        show_lines("$work/actions");
        note("APT action report truncated at UPDATE_MAX_LINES=$limit") if $security + $regular + $removals > $limit;
    } else { note('APT simulation reports no pending package upgrade actions') }
    if (-e '/var/run/reboot-required') {
        finding('System reboot is required to complete installed updates');
        show_lines('/var/run/reboot-required.pkgs', $limit) if -f '/var/run/reboot-required.pkgs';
    } else { note('No /var/run/reboot-required marker present') }
}

# Match APT version rows to release metadata. A candidate's repository
# cannot establish the provenance of an older installed build.
sub package_origins {
    my ($suite) = @_;
    my @timeout = ('timeout', $cfg{CVE_TIMEOUT});
    my $installed = capture(@timeout, 'dpkg-query', '-W',
        '-f=${db:Status-Status} ${binary:Package} ${source:Package} ${Version} ${source:Version}\n');
    fail('Cannot read installed package inventory') unless defined $installed;
    my (%packages, @names);
    for (split /\n/, $installed) {
        next unless /^installed /;
        my (undef, $binary, $source, $version, $srcver) = split;
        fail('Invalid installed package record') unless defined $srcver && $binary =~ /^[a-z0-9][a-z0-9.+:-]*$/;
        push @names, $binary;
        $binary =~ s/:.*//;
        $packages{$source}{$binary}{$version} = $srcver;
    }
    fail('Empty installed package inventory') unless @names;
    my @apt = (@timeout, qw(apt-cache -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache= policy));
    my $files = capture(@apt);
    fail('Cannot read APT release metadata') unless defined $files;
    my (%repo, %policy, $index);
    for (split /\n/, $files) {
        if (/^\s*-?\d+ (.+ Packages)$/) { $index = $1 }
        elsif (defined $index && /^\s+release (.+)/) {
            my $release = $1;
            $repo{$index} = $release =~ /(?:^|,)o=Debian(?:,|$)/ &&
                            $release =~ /(?:^|,)n=\Q$suite\E(?:-security|-updates)?(?:,|$)/ ? 'Debian'
                          : $release =~ /(?:^|,)o=Debian(?:,|$)/ ? 'other-release'
                          : "$index $release" =~ /sury/i ? 'Sury'
                          : "$index $release" =~ /mariadb/i ? 'MariaDB' : 'third-party';
            undef $index;
        }
    }
    while (@names) {
        my $data = capture(@apt, splice(@names, 0, 1000));
        fail('Cannot read APT package policy') unless defined $data;
        my ($name, $version);
        for (split /\n/, $data) {
            if (/^([a-z0-9.+-]+)(?::[\w-]+)?:$/) { $name = $1; undef $version }
            next unless defined $name;
            if (/^\s+Candidate: (\S+)/) { $policy{$name}{candidates}{$1} = 1 }
            elsif (/^\s+(?:\*\*\* )?(\S+) -?\d+(?: \(.*\))?$/) { $version = $1 }
            elsif (defined $version && /^\s+-?\d+ (.+ Packages)$/) {
                $policy{$name}{origins}{$version}{$repo{$1} // 'unknown'} = 1;
            }
        }
    }
    return (\%packages, \%policy);
}

sub origin {
    my ($policy, $version) = @_;
    return 'Sury' if $version =~ /sury|\+0~\d+\.\d+\+debian\d+~\d+\.gbp/i;
    return 'MariaDB' if $version =~ /(?:maria~|mariadb[.+~-])/i;
    my @origins = keys %{$policy->{origins}{$version} // {}};
    return @origins == 1 ? $origins[0] : 'unknown';
}

sub kev_ids {
    my $path = $cfg{CVE_KEV_FILE};
    return unless length $path;
    my $data = eval { trusted($path) && (-s $path) < 32 * 1024 * 1024 && decode_json(contents($path)) };
    unless (ref $data eq 'HASH' && ref $data->{vulnerabilities} eq 'ARRAY') {
        error('Cannot read trusted CISA KEV catalog');
        return;
    }
    my %ids;
    for (@{$data->{vulnerabilities}}) {
        unless (ref eq 'HASH' && ($_->{cveID} // '') =~ /^CVE-\d{4}-\d+$/) {
            error('Invalid CISA KEV record');
            return;
        }
        $ids{$_->{cveID}} = 1;
    }
    return \%ids;
}

sub debsecan_entries {
    my ($data, $suite) = @_;
    my %groups;
    for my $record (split /(?=^(?:CVE|TEMP)-)/m, $data) {
        next unless $record =~ /\S/;
        my ($id, $flags) = $record =~ /\A((?:CVE|TEMP)-[\w-]+)(?: \(([^\n]*)\))?\n/;
        my ($name, $installed, $source, $srcver) =
            $record =~ /^  installed: ([\w.+-]+) (\S+)\n +\(built from ([\w.+-]+) (\S+)\)$/m;
        fail('Unrecognized debsecan detail output; previous CVE history retained') unless $id && $srcver;
        my $g = $groups{"$id $source"} //= { id => $id, source => $source };
        my ($urgency) = ($flags // '') =~ /([\w-]+) urgency/;
        my %severity = (unknown => 0, low => 1, medium => 2, high => 3);
        $g->{urgency} //= 'unknown';
        $g->{urgency} = $urgency if $urgency && ($severity{$urgency} // 0) > $severity{$g->{urgency}};
        my $item = $g->{packages}{$name}{$installed} //= { source_version => $srcver, fixes => {} };
        if ($record =~ /^  fix is available for the selected suite \(([^)]+)\)/m) {
            if ($1 eq $suite) { $item->{available} = 1 }
            else { $item->{foreign_suite} = 1 }
        }
        while ($record =~ /^  fixed on branch:\s+([\w.+-]+) (\S+) \((source|binary) package\)/mg) {
            $item->{fixes}{$2} = $3 if $1 eq ($3 eq 'source' ? $source : $name);
        }
    }
    return \%groups;
}

sub classify_cve {
    my ($g, $packages, $policy, $kev, $missing) = @_;
    my ($unknown, $update, @details);
    my $source = $g->{source};
    for my $name (sort keys %{$g->{packages}}) {
        my $p = $policy->{$name} // {};
        my @candidates = keys %{$p->{candidates} // {}};
        my $candidate = @candidates == 1 ? $candidates[0] : 'unknown';
        my $target = origin($p, $candidate);
        my $versions = $g->{packages}{$name};
        my $current = $packages->{$source}{$name} // {};
        for my $version (sort keys %$versions) {
            my $item = $versions->{$version};
            my $fixes = $item->{fixes};
            my $fix = join(',', sort keys %$fixes) || 'unknown';
            my $from = origin($p, $version);
            if ($missing) {
                for my $v (sort keys %$current) {
                    my $actual = origin($p, $v);
                    $unknown = 1 unless !$item->{foreign_suite} && $actual eq 'Debian' &&
                        (($fixes->{$v} // '') eq 'binary' || ($fixes->{$current->{$v}} // '') eq 'source');
                    push @details, "$name installed=$v origin=$actual candidate=$candidate candidate-origin=$target previous=$version branch-fixes=$fix";
                }
                next;
            }
            # A tracker row that conflicts with the installed branch is inconclusive.
            $unknown = 1 if $item->{foreign_suite} || $from ne 'Debian'
                || ($current->{$version} // '') ne $item->{source_version}
                || ($fixes->{$version} // '') eq 'binary'
                || ($fixes->{$item->{source_version}} // '') eq 'source';
            $update = 1 if $from eq 'Debian' && $item->{available} && $target eq 'Debian' && $candidate ne $version
                && exists $fixes->{$candidate};
            my $available = $item->{available} ? 'yes' : 'unknown';
            push @details, "$name installed=$version origin=$from candidate=$candidate candidate-origin=$target suite-fix=$available branch-fixes=$fix";
        }
    }
    return 'REMOVED' if $missing && !@details;
    my $status = $unknown ? 'UNVERIFIED' : $missing ? 'FIXED' : 'VULNERABLE';
    my $patch = $status eq 'FIXED' ? 'installed' : $update && !$unknown ? 'UPDATE' : 'unconfirmed';
    my $known = !$kev ? 'unknown' : $kev->{$g->{id}} ? 'yes' : 'no';
    $g->{line} = "$status $g->{id} source=$source urgency=$g->{urgency} KEV=$known patch=$patch " . join('; ', @details);
    $g->{line} .= ' absent-from-feed' if $missing && $unknown;
    return $status;
}

sub php_changelog {
    my ($major) = @_;
    require HTTP::Tiny;
    my $http = HTTP::Tiny->new(verify_SSL => 1, timeout => 12, max_redirect => 0, max_size => 8*1024*1024);
    local $SIG{ALRM} = sub { die "PHP changelog timeout\n" };
    alarm 20;
    my $response = eval { $http->get("https://www.php.net/ChangeLog-$major.php") };
    alarm 0;
    return unless $response;
    return $response->{success} ? $response->{content} : undef;
}

sub php_fixes {
    my ($major, $html) = @_;
    my %fix;
    for (split /<section\b/, $html // '') {
        next unless /^\s+class="version" id="($major\.\d{1,2})\.(\d{1,4})"/;
        my ($branch, $patch) = ($1, $2);
        my ($body, $end) = split m{</section>}, $_, 2;
        next unless defined $end;
        while ($body =~ /\b(CVE-\d{4}-\d{4,12})\b/g) {
            # Keep all references, including later corrections to a fix.
            $fix{$branch}{$1}{$patch} = 1;
        }
    }
    return \%fix;
}

sub php_support {
    my ($branch, $today) = @_;
    # Upstream dates only. Do not extrapolate to unlisted future branches.
    my %end = ('8.2'=>'2026-12-31', '8.3'=>'2027-12-31', '8.4'=>'2028-12-31',
               '8.5'=>'2029-12-31', '8.6'=>'2030-12-31');
    return 'EOL' if $branch =~ /^(?:5\.6|7\.[0-4]|8\.[01])$/;
    return 'unknown' unless $end{$branch};
    return $today gt $end{$branch} ? 'EOL' : "supported-through-$end{$branch}";
}

sub php_candidate {
    my ($policy, $installed, $candidate) = @_;
    return 'unknown' if $candidate eq 'unknown' || $candidate eq '(none)';
    return 'same-version' if $candidate eq $installed;
    my $from = origin($policy, $candidate);
    return "other-origin($from)" unless $from eq 'Sury';
    my $rc = run("$work/php-compare", 'dpkg', '--compare-versions', $installed, 'lt', $candidate);
    return $rc == 0 ? 'update-available' : $rc == 1 ? 'not-newer' : 'unknown';
}

my (%preventive_debian, %preventive_origins, $preventive_debian_complete);
sub debian_report {
    my ($suite) = @_;
    my $groups = debsecan_entries(contents("$work/cve"), $suite);
    my ($packages, $policy) = package_origins($suite);
    my $kev = kev_ids();
    my $file = "$STATE/cve-$suite.json";
    my $initial = !-e $file;
    my $old = $initial ? {} : decode_json(contents($file));
    my (%counts, %changes, @rows, %vendors, %unmapped, %php, %upstream);
    for my $source (keys %$packages) {
        for my $name (keys %{$packages->{$source}}) {
            for my $version (keys %{$packages->{$source}{$name}}) {
                my $vendor = origin($policy->{$name}, $version);
                $preventive_origins{"$name $version"} = $vendor if $cfg{CHECK_PREVENTIVE};
                next if $vendor eq 'Debian';
                if ($vendor eq 'unknown') { $unmapped{$source} = 1; next }

                my @targets = sort keys %{$policy->{$name}{candidates} // {}};
                if ($vendor eq 'Sury' && $source =~ /^php(5\.6|[78]\.\d{1,2})$/) {
                    my $branch = $1;
                    my $candidate = @targets == 1 ? $targets[0] : 'unknown';
                    my $pair = "installed=$version candidate=$candidate";
                    my $from = origin($policy->{$name}, $candidate);
                    $php{$branch}{pairs}{$pair}{$from} //= php_candidate($policy->{$name}, $version, $candidate);
                }
                my $detail = "vendor=$vendor source=$source $name installed=$version candidate=" .
                     (join(',', @targets) || 'unknown');
                push @{$vendors{"$vendor/$source"}}, $detail;
                note("CVE detail: $detail");
            }
        }
    }
    note("APT origin unknown for " . scalar(keys %unmapped) . " installed source(s)") if %unmapped;
    for my $key (keys %vendors) {
        my ($vendor, $source) = split m{/}, $key, 2;
        delete $vendors{$key} if reviewed("Vendor coverage / $vendor", $source, join('; ', sort @{$vendors{$key}}), 1);
    }
    if (%vendors) {
        finding('UNVERIFIED vendor coverage; check vendor advisories for ' . scalar(keys %vendors) .
                ' source(s): ' . join(', ', sort keys %vendors));
    }
    my $incomplete;
    if ($cfg{PHP_UPSTREAM_CHECK}) {
        for my $branch (sort keys %php) {
            my ($major) = split /\./, $branch;
            next unless $major =~ /^[78]$/;
            $upstream{$major} //= php_fixes($major, scalar eval { php_changelog($major) });
            unless ($upstream{$major}{$branch}) {
                $incomplete = 1;
                error("Cannot verify php.net changelog for PHP $branch. Check HTTPS access and Perl TLS support.");
            }
        }
    }
    my %all = (%$old, %$groups);
    for my $key (sort keys %all) {
        my $g = $all{$key};
        my $previous = $old->{$key} && $old->{$key}{line};
        my $status = classify_cve($g, $packages, $policy, $kev, !exists $groups->{$key});
        if ($status eq 'REMOVED' || $status eq 'FIXED') {
            ++$changes{resolved};
            note("CVE detail: resolved " . ($status eq 'REMOVED' ? "$key package removed" : $g->{line}));
            push @rows, [3, 'resolved', ($status eq 'REMOVED' ? "REMOVED $key" : $g->{line})];
            next;
        }
        my ($major, $minor) = $g->{source} =~ /^php(\d+)\.(\d+)$/;
        my $branch = defined $major ? "$major.$minor" : '';
        my $sury = $php{$branch} && $status eq 'UNVERIFIED' && $g->{line} =~ / origin=Sury /;
        if ($sury && $upstream{$major}{$branch}) {
            if (my $refs = $upstream{$major}{$branch}{$g->{id}}) {
                my $versions = join(',', map { "$branch.$_" } sort { $a <=> $b } keys %$refs);
                $g->{line} =~ s/( patch=\S+)/$1 php.net-releases=$versions/;
                ++$php{$branch}{references};
            }
        }
        $groups->{$key} = $g;
        $preventive_debian{$key} = $g if $cfg{CHECK_PREVENTIVE};
        my $change = $initial ? 'initial' : !$old->{$key} ? 'new' : $g->{line} ne $previous ? 'changed' : 'unchanged';
        my $priority_group = $g->{line} =~ / KEV=yes / ? 'KEV' : $g->{line} =~ / patch=UPDATE / ? 'Update available'
                           : $g->{urgency} eq 'high' ? 'High urgency' : $status;
        my ($origin) = $g->{line} =~ / origin=(\S+)/;
        my $category = "CVEs / $priority_group / " . ($origin // 'unknown');
        if (reviewed($category, $g->{source}, "$suite $g->{line}", 1)) {
            ++$counts{accepted};
            ++$php{$branch}{accepted} if $sury;
            next;
        }
        ++$php{$branch}{pending} if $sury;
        ++$changes{$change};
        ++$counts{$status};
        my $update = $g->{line} =~ / patch=UPDATE /;
        ++$counts{UPDATE} if $update;
        ++$counts{KEV} if $g->{line} =~ / KEV=yes /;
        ++$counts{high} if $g->{urgency} eq 'high';
        my $priority = $update ? 1 : $g->{urgency} eq 'high' ? 2 :
                       $sury ? ($g->{line} =~ /php\.net-releases=/ ? 3 : 4) :
                       $change =~ /^(new|changed)$/ ? 3 : 4;
        $priority -= 5 if $g->{line} =~ /KEV=yes/;
        push @rows, [$priority, $change, $g->{line}];
    }
    for my $branch (sort keys %php) {
        my $data = $php{$branch};
        my $support = php_support($branch, substr(utc(), 0, 10));
        my @pairs;
        for my $pair (sort keys %{$data->{pairs}}) {
            push @pairs, map { "$pair APT=$_" } sort values %{$data->{pairs}{$pair}};
        }
        my $text = "Sury PHP $branch: " . join('; ', @pairs) . " upstream=$support";
        my $review = $support eq 'EOL' || $text =~ /APT=update-available/;
        my $warn = $review && !reviewed('PHP packages / Sury', $branch, $text, 1);
        $text .= ' unverified=' . ($data->{pending} // 0) . ' accepted=' . ($data->{accepted} // 0);
        if ($cfg{PHP_UPSTREAM_CHECK}) {
            my ($major) = split /\./, $branch;
            $text .= ' php.net-matches=' . ($upstream{$major}{$branch} ? ($data->{references} // 0) : 'unknown');
        }
        $warn ? finding($text) : note($text);
    }
    my $summary = join(' ', (map { "$_=" . ($counts{$_} // 0) } qw(VULNERABLE UNVERIFIED UPDATE high KEV)),
                            (map { "$_=" . ($changes{$_} // 0) } qw(initial new changed resolved unchanged)));
    $summary .= " accepted=$counts{accepted}" if $counts{accepted};
    (!$cfg{CHECK_PREVENTIVE} && ($counts{VULNERABLE} || $counts{UNVERIFIED})) ? finding("Debian CVEs: $summary") : note("Debian CVEs: $summary");
    my $shown = 0;
    my %critical;
    for my $row (sort { $a->[0] <=> $b->[0] || $a->[2] cmp $b->[2] } @rows) {
        my ($rank, $change, $line) = @$row;
        if ($shown < $cfg{CVE_MAX_LINES} && $shown < 12 && $rank < 4) {
            my ($brief) = split / [^ ]+ installed=/, $line, 2;
            if ($change eq 'resolved') { note("CVE resolved: $brief") }
            else {
                $cfg{CHECK_PREVENTIVE} ? note("$brief [$change]") : finding("$brief [$change]");
                note("CVE detail: $line [$change]");
            }
            ++$shown;
        } elsif ($change ne 'resolved') {
            note("CVE detail: $line [$change]");
            ++$critical{$1} if $line =~ / source=(\S+) urgency=\S+ KEV=yes /;
        }
    }
    if (%critical) {
        note('Additional KEV findings by source: ' . join(', ', map { "$_=$critical{$_}" } sort keys %critical));
    }
    note('Additional CVE details in local report: ' . (@rows - $shown)) if @rows > $shown;
    # Hash every active row, independent of display limits and transition labels.
    my $digest = Digest::SHA->new(256);
    $digest->add($groups->{$_}{line}, "\n") for sort keys %$groups;
    note('CVE snapshot ' . $digest->hexdigest);
    $preventive_debian_complete = 1 unless $incomplete;
    return note('Previous CVE history retained because PHP coverage is incomplete') if $incomplete;
    write_file("$work/cve.json", encode_json($groups));
    rename "$work/cve.json", $file or fail('Cannot save CVE history');
}

sub vulnerability_check {
    return unless $cfg{CHECK_CVE};
    my $backend = $cfg{CVE_BACKEND};
    my $os = -r '/etc/os-release' ? contents('/etc/os-release') : '';
    my ($id) = $os =~ /^ID=["']?([^"'\n]+)/m;
    my ($suite) = $os =~ /^VERSION_CODENAME=["']?([^"'\n]+)/m;
    if ($backend eq 'auto') {
        my %backends = (debian => 'debsecan', ubuntu => 'ubuntu-pro');
        $id //= 'unknown';
        $backend = $backends{$id} // return error('No automatic CVE backend for derivative/unsupported OS id=' .
            quoted($id) . '; do not assume Debian/Ubuntu package status applies');
    }
    my $debian = $backend eq 'debsecan';
    return error('Cannot determine Debian VERSION_CODENAME for debsecan') if $debian && (!$suite || $suite !~ /\A[a-z0-9-]+\z/);
    my @cmd = $debian ? ('debsecan', '--suite', $suite, '--format', 'detail') : qw(pro security-status --format text);
    my $limit = $cfg{CVE_MAX_LINES};
    my $rc = run("$work/cve", 'timeout', $cfg{CVE_TIMEOUT}, @cmd);
    if ($rc) {
        error("$cmd[0] failed (exit $rc); security metadata may be unavailable or stale");
        show_lines("$work/cve.err", $limit);
        return;
    }
    if ($debian) {
        debian_report($suite);
    } else {
        my $fh = input("$work/cve");
        my $updates = grep { /(^|[^0-9])[1-9][0-9]*.*security updates?/i } <$fh>;
        if ($updates) { finding('Ubuntu security status reports security updates requiring review') }
        else { note('Ubuntu security status returned no non-zero security-update count') }
        show_lines("$work/cve", $limit);
    }
    note('Distribution CVE backend covers distribution packages; application and dependency coverage is separate');
}

# Public product identifiers only. Local paths are never sent to advisory APIs.
sub component_products {
    return (
        gitea => ['go-gitea/gitea', 'v', 'gitea', 'code.gitea.io/gitea'],
        nextcloud => ['nextcloud/server', 'v', 'nextcloud', 'nextcloud/server'],
        espocrm => ['espocrm/espocrm', '', 'espocrm', 'espocrm/espocrm'],
        limesurvey => ['LimeSurvey/LimeSurvey', '', 'limesurvey', 'limesurvey/limesurvey'],
        wordpress => ['WordPress/WordPress', '', 'wordpress', 'wordpress/wordpress'],
        apache => ['apache/httpd', '', 'apache-http-server', 'apache/httpd'],
        php => ['php/php-src', 'php-', 'php', 'php/php-src'],
        mariadb => ['MariaDB/server', 'mariadb-', 'mariadb', 'mariadb/server'],
    );
}

sub component_spec {
    my ($entry) = @_;
    my ($product, $path, $version, $origin, $exposure, $auth, $support, @extra) = split /\|/, $entry, -1;
    my %products = component_products();
    fail('Invalid VULNERABILITY_COMPONENTS: product|path-or-package|version|origin|exposure|auth|support')
        unless !@extra && defined $support && ($products{$product} || $product =~ m{\Agithub:[a-zA-Z0-9][a-zA-Z0-9_.-]*/[a-zA-Z0-9][a-zA-Z0-9_.-]*\z})
        && $path =~ m{\A(?:/[^\x00-\x1f]+|[a-z0-9][a-z0-9.+:-]*)\z}
        && $version =~ /\A(?:auto|[0-9v][a-zA-Z0-9.+:~_-]{0,80})\z/
        && $origin =~ /\A(?:upstream|distribution|external|unknown)\z/
        && $exposure =~ /\A(?:auto|public|private|unknown)\z/
        && $auth =~ /\A(?:none|required|unknown)\z/
        && $support =~ /\A(?:auto|unknown|\d{4}-\d{2}-\d{2})\z/;
    return { product=>$product, path=>$path, version=>$version, origin=>$origin,
             exposure=>$exposure, auth=>$auth, support=>$support };
}

sub component_version_files {
    return (
        nextcloud => ['version.php', qr/\$OC_VersionString\s*=\s*['"]([0-9.]+)['"]/],
        wordpress => ['wp-includes/version.php', qr/\$wp_version\s*=\s*['"]([0-9.]+)['"]/],
        espocrm => ['data/config.php', qr/['"]version['"]\s*=>\s*['"]([0-9.]+)['"]/],
        limesurvey => ['application/config/version.php', qr/\$config\[['"]versionnumber['"]\]\s*=\s*['"]([0-9.]+)['"]/],
    );
}

# Read version metadata as text; never execute application code or PHP.
sub component_version {
    my ($c) = @_;
    return $c->{version} unless $c->{version} eq 'auto';
    my $path = $c->{path};
    if ($path !~ m{^/}) {
        my $result = capture('dpkg-query', '-W', '-f=$' . '{db:Status-Status} $' . '{Version}', '--', $path);
        return $1 if defined $result && $result =~ /\Ainstalled ([0-9][A-Za-z0-9.+:~_-]{0,80})\z/;
        return;
    }
    my %files = component_version_files();
    if (my $spec = $files{$c->{product}}) {
        sysopen my $fh, "$path/$spec->[0]", O_RDONLY | O_NOFOLLOW | O_NONBLOCK or return;
        return unless -f $fh;
        my $data = '';
        return unless defined read($fh, $data, 1048577) && length($data) <= 1048576;
        return $1 if $data =~ $spec->[1];
    } elsif ($c->{product} eq 'gitea' && -f $path && !-l $path) {
        # go version -m parses Go build metadata without executing the binary.
        my ($go) = grep { -f $_ && -x $_ } (map { "$_/go" } split /:/, $ENV{PATH});
        return unless $go;
        my $data = capture('timeout', 10, $go, 'version', '-m', $path);
        return $1 if defined $data && $data =~ /^\s+mod\s+code\.gitea\.io\/gitea\s+v([0-9.]+)\s/m;
    }
    return;
}

our $advisory_deadline;
sub advisory_json {
    my ($url, $body, $next_link) = @_;
    my $remaining = defined $advisory_deadline ? $advisory_deadline - time : 25;
    return if $remaining <= 0;
    my $timeout = $remaining < 25 ? $remaining : 25;
    my $result = eval {
        require HTTP::Tiny;
        local $SIG{ALRM} = sub { die "Advisory lookup timeout\n" };
        alarm $timeout;
        my $http = HTTP::Tiny->new(verify_SSL => 1, timeout => ($timeout < 15 ? $timeout : 15), max_redirect => 0, max_size => 32*1024*1024,
            agent => "security-check/$VERSION");
        my $response = defined $body
            ? $http->post($url, { headers => {'content-type'=>'application/json'}, content => encode_json($body) })
            : $http->get($url, {headers=>{'accept'=>'application/json'}});
        fail("HTTP status $response->{status}") unless $response->{success};
        if ($next_link) {
            ($$next_link) = ($response->{headers}{link} // '') =~ /<([^>]+)>\s*;\s*rel="next"/;
        }
        decode_json($response->{content});
    };
    alarm 0;
    return $result;
}

sub numeric_version {
    my ($v) = @_;
    return unless defined $v && $v =~ /\Av?(\d+(?:\.\d+){1,3})\z/;
    my @parts = split /\./, $1;
    return if grep { length > 8 } @parts;
    push @parts, 0 while @parts < 4;
    return \@parts;
}

sub version_cmp {
    my ($a, $b) = map { numeric_version($_) } @_;
    return unless $a && $b;
    for (0..3) { return $a->[$_] <=> $b->[$_] if $a->[$_] != $b->[$_] }
    return 0;
}

# Evaluate common numeric GitHub advisory operators. Other syntax is unknown.
sub advisory_range {
    my ($version, $range) = @_;
    return unless defined $range && $range =~ /\d/;
    my $unknown;
    for my $branch (split /\s*\|\|\s*/, $range) {
        return unless $branch =~ /\d/;
        my ($matched, $uncertain) = (1, 0);
        for my $term (split /\s*,\s*/, $branch) {
            unless ($term =~ /\A\s*(<=|>=|<|>|==|=)?\s*(v?\d+(?:\.\d+){1,3})\s*\z/) {
                $uncertain = 1; next;
            }
            my ($op, $target) = ($1 // '=', $2);
            my $cmp = version_cmp($version, $target);
            if (!defined $cmp) { $uncertain = 1; next }
            $matched &&= $op eq '<' ? $cmp < 0 : $op eq '<=' ? $cmp <= 0 :
                $op eq '>' ? $cmp > 0 : $op eq '>=' ? $cmp >= 0 : $cmp == 0;
        }
        return 1 if $matched && !$uncertain;
        $unknown ||= $matched && $uncertain;
    }
    return $unknown ? undef : 0;
}

sub exposure_evidence {
    my ($c, $listeners, $roots, $web_ports) = @_;
    return $c->{exposure} unless $c->{exposure} eq 'auto';
    my %ports_web = map { $_=>1 } (80,443,8080,8443,@{$web_ports // []});
    my $web = grep { /:(\d+)\z/ && $ports_web{$1} } @$listeners;
    my $path = $c->{path} =~ m{^/} ? abs_path($c->{path}) // '' : '';
    return 'possible-public' if $web && $path &&
        grep { $_ eq $path || index("$_/", "$path/") == 0 || index("$path/", "$_/") == 0 } @$roots;
    return 'possible-public' if $web && $c->{product} =~ /^(?:apache|php)$/;
    my %ports = (apache => qr/:(?:80|443|8080|8443)\z/, php => qr/:(?:80|443|8080|8443)\z/,
                 gitea => qr/:(?:3000|80|443)\z/, mariadb => qr/:3306\z/);
    return 'possible-public' if $ports{$c->{product}} && grep { /$ports{$c->{product}}/ } @$listeners;
    return 'unknown';
}

sub web_exposure_config {
    my (@roots, @ports);
    for my $file (@_) {
        next unless -f $file || -l $file;
        my $realfile = abs_path($file);
        my $fh;
        unless (defined $realfile && sysopen($fh, $realfile, O_RDONLY | O_NOFOLLOW | O_NONBLOCK)) {
            finding('PREVENTIVE UNKNOWN cannot inspect web server configuration ' . quoted($file)); next;
        }
        unless (-f $fh && -s $fh <= 1024*1024) {
            finding('PREVENTIVE UNKNOWN unsupported or oversized web server configuration ' . quoted($file)); next;
        }
        while (<$fh>) {
            if (/^\s*(?:<VirtualHost|Listen|listen)\s+([^;>]+)/i) {
                my $declarations = $1;
                for my $address (split /\s+/, $declarations) {
                    push @ports, $1 if $address =~ /(?:^|:)(\d+)$/ && $1 > 0 && $1 <= 65535;
                }
            }
            next unless /^\s*(?:DocumentRoot|root)\s+(?:"([^"]+)"|'([^']+)'|([^;\s]+))/i;
            my $path = $1 // $2 // $3;
            next unless $path =~ m{^/} && -d $path;
            my $real = abs_path($path);
            push @roots, $real if defined $real && $real ne '/';
        }
    }
    return (\@roots, \@ports);
}

sub exposure_inventory {
    my @listeners;
    if (sockets('-H', '-lntu')) { finding('PREVENTIVE UNKNOWN exposure: socket inventory unavailable') }
    else {
        for (split /\n/, contents("$work/ss")) {
            my @row = split;
            next unless ($row[0] // '') eq 'tcp';
            my $bind = $row[4] // '';
            next if $bind =~ /^(?:127\.|\[?::1\]?:)/;
            push @listeners, $bind;
        }
    }
    my ($roots,$ports) = web_exposure_config('/etc/apache2/apache2.conf', '/etc/apache2/ports.conf',
        glob('/etc/apache2/sites-enabled/*'), glob('/etc/apache2/sites_enabled/*'), glob('/etc/apache2/conf-enabled/*.conf'),
        '/etc/apache/apache.conf', glob('/etc/apache/sites_enabled/*'), glob('/etc/apache/sites-enabled/*'),
        '/etc/nginx/nginx.conf', glob('/etc/nginx/sites-enabled/*'), glob('/etc/nginx/sites_enabled/*'), glob('/etc/nginx/conf.d/*.conf'));
    return (\@listeners, $roots, $ports);
}

sub fresh_date {
    my ($date, $days) = @_;
    return unless defined $date && $date =~ /^(\d{4})-(\d{2})-(\d{2})/;
    my ($y,$m,$d) = ($1,$2,$3);
    require Time::Local;
    my $stamp = eval { Time::Local::timegm(0,0,0,$d,$m-1,$y) };
    return defined $stamp && $stamp <= time + 86400 && time - $stamp <= $days*86400;
}

sub preventive_kev {
    my $data;
    if (length $cfg{CVE_KEV_FILE}) {
        my $path = $cfg{CVE_KEV_FILE};
        $data = eval { trusted($path) && (-s $path) < 32*1024*1024 && decode_json(contents($path)) };
    } else {
        $data = advisory_json('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json');
        unless (ref $data eq 'HASH' && ref $data->{vulnerabilities} eq 'ARRAY'
                && fresh_date($data->{dateReleased},14)) {
            note('CISA KEV primary source unavailable or stale; trying the official GitHub mirror');
            $data = advisory_json('https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json');
        }
    }
    return unless ref $data eq 'HASH' && ref $data->{vulnerabilities} eq 'ARRAY'
        && fresh_date($data->{dateReleased},14);
    my %ids;
    for (@{$data->{vulnerabilities}}) {
        return unless ref eq 'HASH' && ($_->{cveID} // '') =~ /\ACVE-\d{4}-\d+\z/;
        $ids{$_->{cveID}} = 1;
    }
    return \%ids;
}

sub preventive_epss {
    my (@ids) = @_;
    my %scores;
    while (@ids) {
        my @batch = splice @ids, 0, 60;
        my $data = advisory_json('https://api.first.org/data/v1/epss?cve=' . join(',', @batch) . '&limit=100');
        return unless ref $data eq 'HASH' && ref $data->{data} eq 'ARRAY';
        for (@{$data->{data}}) {
            next unless ref eq 'HASH' && ($_->{cve} // '') =~ /\ACVE-\d{4}-\d+\z/
                && ($_->{epss} // '') =~ /\A(?:0(?:\.\d+)?|1(?:\.0+)?)\z/
                && fresh_date($_->{date},2);
            $scores{$_->{cve}} = 0 + $_->{epss};
        }
    }
    return \%scores;
}

sub preventive_priority {
    my ($v, $exposure, $kev, $epss, $auth) = @_;
    my $vector = $v->{vector} // '';
    my $severity = lc($v->{severity} // '');
    my $network = $vector =~ /(?:^|\/)AV:N(?:\/|$)/;
    my $public = $exposure =~ /^(?:public|possible-public)$/;
    my $score = cvss3_score($vector);
    if (defined $score && !$severity) {
        $severity = $score >= 9 ? 'critical' : $score >= 7 ? 'high' : $score >= 4 ? 'medium' : 'low';
    }
    my $critical = $severity eq 'critical' || (defined $score && $score >= 9);
    my $unauth = $vector =~ /(?:^|\/)PR:N(?:\/|$)/ && $vector =~ /(?:^|\/)UI:N(?:\/|$)/;
    # Known exploited or critical network attacks on exposed services are first.
    return 'URGENT' if $public && $network && ($kev || ($critical && $unauth && $auth ne 'required'));
    return 'HIGH' if $public && $network && ($critical || $kev);
    return 'UNKNOWN' if !$severity || !$vector || $exposure eq 'unknown';
    return 'HIGH' if $critical || $kev;
    return 'MEDIUM' if $severity =~ /^(?:high|medium|moderate)$/;
    return 'LOW' if $severity eq 'low';
    return 'UNKNOWN';
}

sub cvss3_critical { (cvss3_score($_[0]) // -1) >= 9 }

sub cvss3_score {
    my ($vector) = @_;
    return unless $vector =~ /^CVSS:3\.[01]\//;
    my %m = $vector =~ /\/(AV|AC|PR|UI|S|C|I|A):([A-Z])/g;
    my %av = (N=>.85,A=>.62,L=>.55,P=>.2);
    my %ac = (L=>.77,H=>.44);
    my %ui = (N=>.85,R=>.62);
    my %impact = (H=>.56,L=>.22,N=>0);
    return unless exists $av{$m{AV}//''} && exists $ac{$m{AC}//''}
        && exists $ui{$m{UI}//''} && ($m{S}//'') =~ /^[UC]$/
        && ($m{PR}//'') =~ /^[NLH]$/ && !grep { !exists $impact{$m{$_}//''} } qw(C I A);
    my %pr = $m{S} eq 'C' ? (N=>.85,L=>.68,H=>.5) : (N=>.85,L=>.62,H=>.27);
    my $isc = 1 - (1-$impact{$m{C}})*(1-$impact{$m{I}})*(1-$impact{$m{A}});
    my $imp = $m{S} eq 'U' ? 6.42*$isc : 7.52*($isc-.029)-3.25*($isc-.02)**15;
    return 0 if $imp <= 0;
    my $score = ($imp + 8.22*$av{$m{AV}}*$ac{$m{AC}}*$pr{$m{PR}}*$ui{$m{UI}}) * ($m{S} eq 'C' ? 1.08 : 1);
    # CVSS 3 base scores round up to one decimal place.
    $score = 10 if $score > 10;
    return POSIX::ceil(($score - 1e-10)*10)/10;
}

sub component_support {
    my ($c, $product, $version) = @_;
    my $date = $c->{support};
    my $source = 'configured vendor support date';
    if ($date eq 'auto' && $product && $c->{path} =~ m{^/} && $c->{origin} =~ /^(?:upstream|unknown)$/) {
        my $data = advisory_json("https://endoflife.date/api/v1/products/$product/");
        return unless ref $data eq 'HASH' && ref $data->{result} eq 'HASH'
            && ref $data->{result}{releases} eq 'ARRAY' && fresh_date($data->{generated_at},7);
        my @matches = sort { length($b->{name}) <=> length($a->{name}) }
            grep { ref eq 'HASH' && defined $_->{name} && $version =~ /^\Q$_->{name}\E(?:\.|$)/ } @{$data->{result}{releases}};
        return unless @matches && defined $matches[0]{isEol};
        $source = "https://endoflife.date/$product";
        $date = $matches[0]{eolFrom} // return;
    }
    return unless $date =~ /^\d{4}-\d{2}-\d{2}$/;
    return ($date, $source);
}

sub component_advisories {
    my ($repo,$tag,$package,$version,$label,$name,$complete) = @_;
    $version =~ s/^v//;
    my %records;
    my @queries = ({package=>{ecosystem=>'GIT',name=>"https://github.com/$repo.git"},version=>"$tag$version"});
    push @queries, {package=>{ecosystem=>'Go',name=>$package},version=>"v$version"} if $name eq 'gitea';
    push @queries, {package=>{ecosystem=>'Packagist',name=>$package},version=>$version}
        if $name =~ /^(?:nextcloud|espocrm|limesurvey|wordpress)$/;
    for my $query (@queries) {
    my $page;
    for (1..5) {
        $query->{page_token} = $page if defined $page;
        my $data = advisory_json('https://api.osv.dev/v1/query',$query);
        unless (ref $data eq 'HASH' && (!exists $data->{vulns} || ref $data->{vulns} eq 'ARRAY')) {
            $$complete = 0 if $complete;
            finding("PREVENTIVE UNKNOWN $label: OSV source unavailable or invalid"); last;
        }
        for my $v (@{$data->{vulns} // []}) {
            next unless ref $v eq 'HASH' && !$v->{withdrawn} && ($v->{id} // '') =~ /\A[A-Za-z0-9-]{1,100}\z/;
            my ($cve) = grep { /\ACVE-\d{4}-\d+\z/ } ($v->{id}, @{$v->{aliases} // []});
            my ($vector) = grep { /^(?:CVSS:|AV:)/ } map { $_->{score} // '' } grep { ref eq 'HASH' } @{$v->{severity} // []};
            my %fix;
            for my $affected (@{$v->{affected} // []}) {
                for my $range (@{$affected->{ranges} // []}) {
                    next unless ($range->{repo} // '') =~ m{\Ahttps://github\.com/\Q$repo\E(?:\.git)?/?\z}i
                        || ($affected->{package}{name} // '') eq $query->{package}{name}
                        && ($affected->{package}{ecosystem} // '') eq $query->{package}{ecosystem};
                    for my $event (@{$range->{events} // []}) {
                        if (($event->{fixed} // '') =~ /\Av?\d+(?:\.\d+){1,3}\z/) {
                            my $cmp = version_cmp($event->{fixed},$version);
                            $fix{$event->{fixed}} = 1 if defined $cmp && $cmp > 0;
                        }
                    }
                }
            }
            my $id = $cve // $v->{id};
            $records{$id} = {id=>$id,cve=>$cve,severity=>$v->{database_specific}{severity} // '',
                vector=>$vector // '',fix=>join(',',sort keys %fix),source=>"https://osv.dev/vulnerability/$v->{id}"};
        }
        $page = $data->{next_page_token};
        last unless defined $page && length $page;
        if ($_ == 5) { $$complete = 0 if $complete; finding("PREVENTIVE UNKNOWN $label: OSV pagination limit reached") }
    }
    }
    # Published repository advisories are vendor-authored. Also query GitHub's
    # global reviewed database when the product has a known ecosystem name.
    my @feeds = (["https://api.github.com/repos/$repo/security-advisories?state=published&per_page=100", "https://github.com/$repo/security/advisories"]);
    my $ecosystem = $name eq 'gitea' ? 'go' : $name =~ /^(?:nextcloud|espocrm|limesurvey|wordpress)$/ ? 'composer' : '';
    if ($ecosystem) {
        my $affects = "$package\@" . ($ecosystem eq 'go' ? 'v' : '') . $version;
        $affects =~ s/([^a-zA-Z0-9_.-])/sprintf('%%%02X',ord $1)/ge;
        push @feeds, ["https://api.github.com/advisories?type=reviewed&ecosystem=$ecosystem&affects=$affects&per_page=100",
            'https://github.com/advisories'];
    }
    for my $feed (@feeds) {
        my $url = $feed->[0];
        my ($endpoint) = split /\?/, $url, 2;
        for my $n (1..5) {
            my $next;
            my $data = advisory_json($url,undef,\$next);
            unless (ref $data eq 'ARRAY') {
                $$complete = 0 if $complete;
                finding("PREVENTIVE UNKNOWN $label: GitHub advisory source unavailable ($feed->[1])"); last;
            }
            for my $v (@$data) {
                next unless ref $v eq 'HASH' && !$v->{withdrawn_at} && ($v->{ghsa_id} // '') =~ /\AGHSA-[a-z0-9-]+\z/;
                for my $a (@{$v->{vulnerabilities} // []}) {
                    next unless lc($a->{package}{name} // '') eq lc($package) ||
                        lc($a->{package}{name} // '') eq lc($repo) || lc($a->{package}{name} // '') eq lc($name);
                    my $match = advisory_range($version,$a->{vulnerable_version_range});
                    unless (defined $match) {
                        $$complete = 0 if $complete;
                        finding("PREVENTIVE UNKNOWN $label: verify range at https://github.com/advisories/$v->{ghsa_id}"); next;
                    }
                    next unless $match;
                    my $cve = ($v->{cve_id} // '') =~ /\ACVE-\d{4}-\d+\z/ ? $v->{cve_id} : undef;
                    my $id = $cve // $v->{ghsa_id};
                    my $previous = $records{$id} // {};
                    my $fixed = $a->{patched_versions} // $a->{first_patched_version};
                    $fixed = $fixed->{identifier} if ref $fixed eq 'HASH';
                    $records{$id} = {id=>$id,cve=>$cve,severity=>$v->{severity} || $previous->{severity} || '',
                        vector=>$v->{cvss_severities}{cvss_v3}{vector_string} || $v->{cvss}{vector_string} ||
                            $v->{cvss_severities}{cvss_v4}{vector_string} || $previous->{vector} || '',
                        fix=>$fixed || $previous->{fix} || '',
                        source=>"$feed->[1]/$v->{ghsa_id}"};
                }
            }
            last unless defined $next;
            # GitHub can switch from the named repository path to its numeric
            # repository ID in the first cursor link. Pin subsequent pages.
            if ($endpoint eq "https://api.github.com/repos/$repo/security-advisories" &&
                    $next =~ m{\A(https://api\.github\.com/repositories/\d+/security-advisories)\?[^#\r\n]*\z}) {
                $endpoint = $1;
            }
            unless ($next =~ /^\Q$endpoint\E\?[^#\r\n]*$/) {
                $$complete = 0 if $complete;
                finding("PREVENTIVE UNKNOWN $label: unexpected GitHub pagination link"); last;
            }
            $url = $next;
            if ($n == 5) { $$complete = 0 if $complete; finding("PREVENTIVE UNKNOWN $label: GitHub advisory pagination limit reached") }
        }
    }
    return values %records;
}

sub distribution_advisory_metadata {
    my ($id) = @_;
    my $meta = advisory_json("https://api.osv.dev/v1/vulns/$id");
    my ($vector) = ref $meta eq 'HASH' ?
        grep { /^(?:CVSS:|AV:)/ } map { $_->{score} // '' } grep { ref eq 'HASH' } @{$meta->{severity} // []} : ();
    my $severity = ref $meta eq 'HASH' ? ($meta->{database_specific}{severity} // '') : '';
    unless ($vector) {
        my $entries = advisory_json("https://api.github.com/advisories?cve_id=$id&per_page=10");
        for my $entry (ref $entries eq 'ARRAY' ? @$entries : ()) {
            next unless ref $entry eq 'HASH' && !$entry->{withdrawn_at} && ($entry->{cve_id} // '') eq $id;
            $vector = $entry->{cvss_severities}{cvss_v3}{vector_string} || $entry->{cvss}{vector_string} ||
                $entry->{cvss_severities}{cvss_v4}{vector_string};
            $severity = $entry->{severity} || $severity;
            last if $vector;
        }
    }
    return ($severity,$vector);
}

sub preventive_check {
    return unless $cfg{CHECK_PREVENTIVE};
    local $advisory_deadline = time + $cfg{CVE_TIMEOUT};
    my %products = component_products();
    my @components = map { component_spec($_) } list('VULNERABILITY_COMPONENTS');
    my %seen;
    $seen{"$_->{product}|$_->{path}"} = 1 for @components;
    my ($listeners,$roots,$web_ports) = exposure_inventory();
    my @paths = (list(qw(APP_PATHS WEB_ROOTS QUICK_APP_PATHS)), @$roots);
    push @paths, map { s{/public/?$}{}r } grep { m{/public/?$} } @paths;
    my %files = component_version_files();
    for my $path (@paths) {
        for my $product (qw(nextcloud wordpress espocrm limesurvey gitea)) {
            next if $seen{"$product|$path"} || ($product eq 'gitea' && $path !~ m{/gitea$});
            next unless $product eq 'gitea' ? -f $path : -f "$path/$files{$product}[0]";
            my $c = {product=>$product,path=>$path,version=>'auto',origin=>'unknown',exposure=>'auto',auth=>'unknown',support=>'auto'};
            push @components, $c;
            $seen{"$product|$path"} = 1;
        }
    }
    # Inventory packages that may serve publicly reachable applications.
    # APT origin from the Debian backend is authoritative for the local match.
    my $installed = capture('dpkg-query','-W','-f=$' . '{db:Status-Status} $' . '{binary:Package} $' . '{Version}\n');
    if (defined $installed) {
        for (split /\n/, $installed) {
            next unless /^installed ([a-z0-9][a-z0-9.+:-]*) (\S+)$/;
            my ($package,$version) = ($1,$2);
            my $binary = $package =~ s/:.*//r;
            my $product = $binary eq 'apache2' ? 'apache' : $binary =~ /^(?:php\d+\.\d+-fpm|libapache2-mod-php\d+\.\d+)$/ ? 'php'
                : $binary eq 'mariadb-server' ? 'mariadb' : $binary eq 'gitea' ? 'gitea' : undef;
            next unless $product && !$seen{"$product|$package"} && !$seen{"$product|$binary"};
            my $origin = $preventive_origins{"$binary $version"} // 'unknown';
            my $c = {product=>$product,path=>$package,version=>$version,
                origin=>$origin eq 'Debian' ? 'distribution' : $origin eq 'unknown' ? 'unknown' : 'external',
                exposure=>'auto',auth=>'unknown',support=>'auto'};
            next unless exposure_evidence($c,$listeners,$roots,$web_ports) eq 'possible-public';
            push @components,$c;
        }
    } else { finding('PREVENTIVE UNKNOWN installed package inventory unavailable') }
    finding('PREVENTIVE UNKNOWN no application inventory; configure VULNERABILITY_COMPONENTS') unless @components;
    my $kev = preventive_kev();
    finding('PREVENTIVE UNKNOWN CISA KEV missing, stale or unreachable; refresh or verify catalog') unless $kev;
    my (@rows, %cves, %counts, %coverage);
    for my $c (@components) {
        my $name = $c->{product};
        my $version = component_version($c);
        my $label = "$name path=" . quoted($c->{path});
        my $exposure = exposure_evidence($c,$listeners,$roots,$web_ports);
        unless (defined $version) {
            $coverage{"$label version=unknown"}=0;
            finding("PREVENTIVE UNKNOWN $label: determine installed version and configure it"); next;
        }
        my $scope = "$label version=$version";
        $coverage{$scope} = 0;
        note("Preventive inventory: $label version=" . quoted($version) . " origin=$c->{origin} exposure=$exposure auth=$c->{auth}");
        my ($repo,$tag,$lifecycle,$package) = @{$products{$name} // [substr($name,7),'v',undef,substr($name,7)]};
        my ($end,$support_source) = eval { component_support($c,$lifecycle,$version) };
        if ($end && substr(utc(),0,10) gt $end) {
            push @rows, {label=>$label,version=>$version,exposure=>$exposure,auth=>$c->{auth},
                id=>'EOL',severity=>'critical',vector=>'',fix=>'move to a supported release',source=>$support_source,
                origin=>$c->{origin},priority=>$exposure =~ /public/ ? 'HIGH' : 'MEDIUM'};
        } elsif (!$end) { finding("PREVENTIVE UNKNOWN $label: security support unverified; check vendor support dates") }
        else { note("Preventive support: $label through $end source=$support_source") }
        if ($c->{origin} eq 'distribution' || $c->{path} !~ m{^/}) {
            finding("PREVENTIVE UNKNOWN $label: enable CHECK_CVE for distribution package coverage") unless $cfg{CHECK_CVE};
            # Use the suite-aware result rather than comparing package versions
            # with upstream releases. Enrich only relevant high-priority records.
            my $binary = $c->{path} =~ s/:.*//r;
            my @candidates = grep { exists $_->{packages}{$binary} || $_->{source} eq $binary } values %preventive_debian;
            my $lookups = 0;
            $coverage{$scope} = $preventive_debian_complete ? 1 : 0;
            for my $g (sort { ($kev && $kev->{$b->{id}} ? 1 : 0) <=> ($kev && $kev->{$a->{id}} ? 1 : 0)
                    || ($b->{urgency} eq 'high' ? 1 : 0) <=> ($a->{urgency} eq 'high' ? 1 : 0) || $a->{id} cmp $b->{id} } @candidates) {
                next unless $g->{id} =~ /\ACVE-\d{4}-\d+\z/;
                if (++$lookups > 25) { $coverage{$scope}=0; finding("PREVENTIVE UNKNOWN $label: distribution enrichment limit reached"); last }
                my ($severity,$vector) = eval { distribution_advisory_metadata($g->{id}) };
                $coverage{$scope}=0 unless $vector;
                $severity ||= $g->{urgency};
                my $fix = $g->{line} =~ /patch=UPDATE/ ? 'install the verified distribution security update' : 'check vendor patch status and restrict external access';
                push @rows, {label=>$label,version=>$version,exposure=>$exposure,auth=>$c->{auth},origin=>$c->{origin},
                    id=>$g->{id},cve=>$g->{id},severity=>$severity,vector=>$vector // '',action=>$fix,
                    source=>"https://security-tracker.debian.org/tracker/$g->{id}"};
                $cves{$g->{id}}=1;
            }
            finding("PREVENTIVE UNKNOWN $label: individual distribution CVE metadata unavailable or incomplete")
                if $cfg{CHECK_CVE} && !$preventive_debian_complete;
            next;
        }
        unless (numeric_version($version)) { finding("PREVENTIVE UNKNOWN $label: upstream version unverified; check package vendor advisories"); next }
        $coverage{$scope}=1;
        my @records = eval { component_advisories($repo,$tag,$package,$version,$label,$name,\$coverage{$scope}) };
        if ($@) {
            $coverage{$scope}=0;
            finding("PREVENTIVE UNKNOWN $label: malformed advisory metadata; verify vendor advisory source");
        }
        $coverage{$scope}=0 unless @records;
        for my $v (@records) {
            $v->{label}=$label; $v->{version}=$version; $v->{auth}=$c->{auth}; $v->{exposure}=$exposure; $v->{origin}=$c->{origin};
            $cves{$v->{cve}}=1 if $v->{cve};
            push @rows,$v;
        }
        note("Preventive coverage: $label: " . scalar(@records) .
            ' matching indexed advisories; vendor coverage may be incomplete');
        finding("PREVENTIVE UNKNOWN $label: no matching indexed records; verify vendor advisory coverage") unless @records;
        finding("PREVENTIVE UNKNOWN $label: verify vendor/backported fixes (origin=$c->{origin})") unless $c->{origin} eq 'upstream';
    }
    my $scores = preventive_epss(sort keys %cves);
    finding('PREVENTIVE UNKNOWN EPSS unavailable or stale; check FIRST scores') if %cves && (!$scores || keys(%$scores) < keys(%cves));
    my %rank = (URGENT=>0,HIGH=>1,MEDIUM=>2,LOW=>3,UNKNOWN=>4);
    for my $v (@rows) {
        my $known = $kev && $v->{cve} && $kev->{$v->{cve}};
        my $score = $scores && $v->{cve} ? $scores->{$v->{cve}} : undef;
        $v->{priority} //= preventive_priority($v,$v->{exposure},$known,$score,$v->{auth});
        $v->{score} = $score // -1;
        ++$counts{$v->{priority}};
        my $fix = $v->{action} // ($v->{fix} ? 'upgrade to vendor-confirmed fixed release ' . quoted($v->{fix}) : 'check vendor fix; restrict access or isolate affected service');
        $fix = 'upgrade to a supported release' if $v->{id} eq 'EOL';
        $fix = 'verify vendor package patch; ' . $fix if ($v->{origin} // 'upstream') ne 'upstream';
        $v->{line} = "$v->{priority} $v->{label} version=" . quoted($v->{version}) . " $v->{id} exposure=$v->{exposure} auth=$v->{auth} origin=" .
            ($v->{origin} // 'unknown') . ' KEV=' .
            (!$kev || !$v->{cve} ? 'unknown' : $known ? 'yes' : 'no') . ' EPSS=' . (defined $score ? $score : 'unknown') .
            " action=$fix source=$v->{source}";
        note("Preventive detail: $v->{line} severity=" . quoted(substr($v->{severity} // 'unknown',0,40)) .
            ' vector=' . quoted(substr($v->{vector} // 'unknown',0,180)));
        if ($v->{exposure} =~ /public/ && !$v->{vector} && $v->{id} ne 'EOL' &&
                ($known || lc($v->{severity} // '') eq 'critical')) {
            finding("PREVENTIVE UNKNOWN $v->{label} version=" . quoted($v->{version}) .
                " $v->{id}: verify Internet exploitability promptly; source=$v->{source}");
        }
    }
    my @priority = sort { $rank{$a->{priority}} <=> $rank{$b->{priority}} || $b->{score} <=> $a->{score} || $a->{line} cmp $b->{line} }
        grep { $_->{priority} eq 'URGENT' || ($_->{priority} eq 'HIGH' && $_->{exposure} =~ /public/
            && ($_->{id} eq 'EOL' || $_->{vector} =~ /(?:^|\/)AV:N(?:\/|$)/)) } @rows;
    # Keep unresolved urgent observations when advisory coverage for the same
    # installed component/version is temporarily incomplete.
    my $old = review_state('preventive-urgent')->{entries} // {};
    my %urgent;
    for my $v (grep { $_->{priority} eq 'URGENT' } @priority) {
        my $scope = "$v->{label} version=$v->{version}";
        $urgent{sha256_hex("$scope $v->{id}")} = {scope=>$scope,label=>$v->{label},line=>$v->{line}};
    }
    for my $id (sort keys %$old) {
        next if exists $urgent{$id};
        my $previous = $old->{$id};
        my $uncertain = exists $coverage{$previous->{scope}} && (!$coverage{$previous->{scope}} || !$kev);
        if (!$uncertain && $previous->{label}) {
            $uncertain = grep { index($_,"$previous->{label} version=") == 0 && !$coverage{$_} } keys %coverage;
        }
        next unless $uncertain;
        $urgent{$id} = $previous;
        unshift @priority, {line=>"$previous->{line} (previous urgent finding; refresh incomplete)"};
        ++$counts{URGENT};
    }
    save_review_state('preventive-urgent', {entries=>\%urgent});
    my $shown = 0;
    my $unknown = grep { $_->{priority} eq 'UNKNOWN' ||
        ($_->{priority} eq 'HIGH' && $_->{exposure} =~ /public/ && $_->{id} ne 'EOL' && !$_->{vector}) } @rows;
    finding("PREVENTIVE UNKNOWN $unknown advisory records need exposure/severity verification; review audit.log") if $unknown;
    for my $v (@priority) {
        last if $shown++ >= 8;
        finding("PREVENTIVE $v->{line}");
    }
    note('Preventive priority counts: ' . join(' ', map {"$_=".($counts{$_}//0)} qw(URGENT HIGH MEDIUM LOW UNKNOWN)));
    finding('PREVENTIVE action required: ' . scalar(@priority) . ' priority findings; full details in audit.log') if @priority;
    note('Preventive snapshot ' . sha256_hex(join("\n",sort map { $_->{line} } @priority)));
    note('Preventive urgent unresolved') if $counts{URGENT};
}

sub check {
    my ($type) = @_;
    my $current = "$work/current";
    note("security-check $VERSION host=" . hostname() . " mode=$type UTC=" . utc());
    snapshot($current, $type);
    my $old = eval { baseline() };
    if ($@) { error('Approved baseline invalid or altered; no comparison possible') }
    elsif (!$old) { error('No approved baseline; heuristic checks only') }
    else {
        $baseline_token = file_hash("$STATE/current") // fail('Cannot identify baseline');
        if (contents("$old/config.sha256") ne contents("$current/config.sha256")) {
            my $row = current_record($CONFIG) // fail('Cannot verify current configuration');
            my $message = 'Configuration differs from approved baseline; review scope';
            finding($message) unless reviewed('Integrity / scanner settings', quoted($CONFIG),
                "$message SHA256=$config_hash", 0, { path => $CONFIG, record => $row, baseline => $baseline_token });
        }
        open my $diff, '>', "$work/changes" or fail('Cannot create diff report');
        compare($old, $current, $_, $diff) for ($type eq 'full' ? @full : @quick);
        close $diff or fail('Cannot close diff report');
        rename "$work/changes", "$STATE/latest-$type.diff" or fail('Cannot save diff report');
        note("Full diff: $STATE/latest-$type.diff") if -s "$STATE/latest-$type.diff";
    }
    accounts();
    processes();
    $cfg{SSH_LOOKBACK_MIN} = $cfg{FULL_LOOKBACK_MIN} if $type eq 'full';
    ssh_logs();
    outbound();
    apache_logs();
    gitea_logs();
    upload_scan($type);
    if ($type eq 'full') {
        webshells();
        web_code_permissions();
        package_check();
        package_update_check();
        if ($cfg{CHECK_PREVENTIVE}) {
            eval { vulnerability_check(); 1 } or error('Distribution vulnerability check incomplete; verify distribution metadata');
        } else { vulnerability_check() }
        preventive_check();
    }
    my $pending = keys(%observed) - keys(%matched);
    note("Finding review: pending=$pending accepted=" . scalar(keys %matched) . " expired=" . scalar(keys %expired));
    say "SUMMARY warnings=$warnings errors=$errors";
    return $errors ? 2 : $warnings ? 1 : 0;
}

sub open_mail {
    open my $mail, '|-', '/usr/sbin/sendmail', '-t', '-oi' or fail('Mail notification failed');
    return $mail;
}

# Keep the raw report for audit, attachments and repeat detection. Only
# the console and findings mail use the bounded presentation below.
sub concise_report {
    my ($path, $overview_only) = @_;
    my (%installers, %checks, %vendor, %cves, %login, %uploads, @actions, @preventive, @preventive_coverage);
    my $fh = input($path);
    my ($header, $totals, $diff, $root, %rows, %counts, %limits, %hidden);
    my @sections = ('Critical', 'Errors', 'Security updates', 'PHP packages', 'Integrity', 'Access', 'Web activity', 'Uploads', 'Other', 'Coverage');
    while (<$fh>) {
        chomp;
        if (/^INFO  security-check /) { $header = $_; next }
        if (/^SUMMARY /) { $totals = $_; next }
        if (/^WARN  PREVENTIVE (?:URGENT|HIGH) /) { push @preventive, $_; next }
        if (/^WARN  PREVENTIVE UNKNOWN /) { push @preventive_coverage, $_; next }
        if (/^WARN  PREVENTIVE action required: (.*)/) { push @actions, "Prevention: $1"; next }
        if (/^INFO  Preventive detail: /) { next }
        if ($cfg{CHECK_PREVENTIVE} && /^(?:INFO|WARN)  (?:Debian CVEs:|Additional CVE|Additional KEV|CVE detail:|(?:VULNERABLE|UNVERIFIED) (?:CVE|TEMP)-)/) { next }
        if (/^INFO  Finding review: pending=(\d+) accepted=(\d+) expired=(\d+)/) {
            push @actions, "Reviewable findings: $1 pending, $2 accepted, $3 expired." if $1 || $2;
            push @actions, 'Run security-check.sh --review-findings as root to review the latest full scan.' if $1;
            next;
        }
        if (/^INFO  Full diff: /) { $diff = $_; next }
        if (/^INFO  Upload root: (.*)/) { $root = $1; next }
        if (/^INFO  Upload tree checked/) { undef $root; next }
        if (/^(?:INFO|WARN)  Debian CVEs: (.+)/) {
            %cves = $1 =~ /(\w+)=(\d+)/g;
        }
        if (/^INFO  CVE detail: UNVERIFIED (\S+) source=(\S+)/) { ++$vendor{$2}; next }
        if (/^(?:INFO|WARN)  SSH accepted login: user=(\S+) ip=\S+ count=(\d+)/) {
            $login{$1} += $2;
        }
        ++$checks{integrity} if /^WARN  (?:(?:CRITICAL )?Integrity:|Configuration differs)/;
        ++$checks{archive} if /^WARN  Archive inspection incomplete/;
        ++$checks{exec} if /^WARN  (?:Executable content|Embedded executable)/;
        ++$checks{polyglot} if /^WARN  Suspicious .* polyglot/;
        ++$checks{shell} if /^WARN  Possible PHP webshell/;
        ++$checks{access} if /^WARN  SSH accepted login/;
        ++$checks{apache} if /^WARN  Apache: /;
        ++$checks{errors} if /^ERROR /;
        ++$checks{php} if /^WARN  Sury PHP /;
        if (/^WARN  (?:Script-like filename in upload tree|PHP opening tag in upload content \(any extension\)): (.+)/) {
            my $file = $1;
            if ($file =~ m{^(.+?/(?:extensions?|installers?))/([^/]+)/}i) {
                my ($dir, $pkg) = ($1, $2);
                $installers{$dir}{packages}{$pkg} = 1;
                $installers{$dir}{files}{$file} = 1;
                ++$installers{$dir}{signals};
                next;
            }
            $uploads{$file} = 1 unless $file =~ /!/;
        }
        next unless /^(?:WARN  |ERROR |INFO  (?:Sury PHP |Integrity:|Apache probes:|Upload formats:|SSH accepted|Apache log checked:|Debian CVEs:|Additional KEV|Additional CVE|CVE resolved:|Verified upload path))/;
        my $section = /^INFO  Additional KEV/ || /^WARN  (?:VULNERABLE|UNVERIFIED) \S+ source=\S+ urgency=\S+ KEV=yes/ ? 'Critical'
                    : /^ERROR / ? 'Errors'
                    : /^(?:INFO|WARN)  Sury PHP / ? 'PHP packages'
                    : /^WARN  (?:CRITICAL |Possible PHP webshell|Embedded executable|Executable content|Suspicious .* polyglot|Unexpected UID 0|\/etc\/ld.so.preload|privileged.tsv differs|Upload exception hash mismatch)/ ? 'Critical'
                    : /^(?:INFO|WARN)  (?:Debian CVEs:|Additional CVE|CVE resolved:|UNVERIFIED|VULNERABLE|\d+ pending package action)/ ? 'Security updates'
                    : /^(?:INFO|WARN)  (?:Integrity:|Configuration differs)/ ? 'Integrity'
                    : /^INFO  Apache probes:/ ? 'Web activity'
                    : /^WARN  (?:SSH|Apache|Gitea|Established TCP)/ ? 'Access'
                    : /^INFO  / ? 'Coverage'
                    : defined $root ? 'Uploads' : 'Other';
        $section = 'Critical' if /^WARN  PHP opening tag .*: [^!]+$/;
        $section = 'Access' if /^INFO  SSH accepted login: user=www-data /;
        $_ .= " ($root)" if defined $root && /^INFO  Upload formats:/;
        my $key = $_;
        if ($section eq 'Uploads' && /^WARN  Archive inspection incomplete \(([^)]+)\):/) {
            ++$limits{$root}{$1};
            next;
        }
        if ($section eq 'Uploads' && /^(WARN  [^:]+): (.*)$/) {
            my ($reason, $path) = ($1, $2);
            # Group scripts by outer installer archive or application directory.
            $path =~ s/!.*// or $path =~ s{/[^/]+$}{};
            $path =~ s{(/(?:extensions?|installers?)/[^/]+)/.*}{$1}i;
            $key = "$reason $root $path";
        } elsif ($section eq 'Other' && /^(WARN  [^:]+): /) {
            $key = $1;
        }
        my $id = "$section\0$key";
        if (!$counts{$id}++) {
            push @{$rows{$section}}, [$id, $_];
        }
    }
    for my $app (sort keys %limits) {
        my $text = join(', ', map { "$_=$limits{$app}{$_}" } sort keys %{$limits{$app}});
        unshift @{$rows{Uploads}}, ['', "WARN  Archive inspection incomplete: $app ($text)"];
    }
    for my $dir (sort keys %installers) {
        my $group = $installers{$dir};
        my $packages = keys %{$group->{packages}};
        my $files = keys %{$group->{files}};
        unshift @{$rows{Uploads}}, ['', "Review extensions in $dir (directories: $packages, files: $files, signals: $group->{signals})"];
    }
    push @actions, "Check scan errors ($checks{errors}). Coverage may be incomplete." if $checks{errors};
    my $suspect = ($checks{exec} // 0) + ($checks{polyglot} // 0) + ($checks{shell} // 0) + keys(%uploads);
    push @actions, "Check uploads for executables, scripts or mixed formats ($suspect signals). Verify files before opening them." if $suspect;
    push @actions, "Confirm that SSH access as www-data was expected (logins: $login{'www-data'})." if $login{'www-data'};
    push @actions, "Check SSH logins from outside the allowlist." if $checks{access};
    push @actions, "Review flagged HTTP responses and unusual probe activity in the access logs." if $checks{apache};
    push @actions, "Review individual file changes. The approved baseline remains unchanged." if $checks{integrity};
    push @actions, "Review $cves{KEV} known exploited vulnerability records first." if $cves{KEV};
    push @actions, "Review Sury PHP updates or upstream support expiry (affected branches: $checks{php}). Check vendor patches separately." if $checks{php};
    if ($cves{VULNERABLE} || $cves{UNVERIFIED}) {
        my $patch = $cves{UPDATE} ? "$cves{UPDATE} with matching updates" : "no matching update confirmed";
        push @actions, "Package review: $cves{VULNERABLE} reported vulnerable, $cves{UNVERIFIED} unverified, $patch.";
    }
    push @actions, "Review incomplete archive checks ($checks{archive})." if $checks{archive};
    push @actions, "Verify preventive coverage gaps (" . scalar(@preventive_coverage) . "); see audit.log."
        if @preventive_coverage;
    my @out = ($header // 'security-check', $totals // 'Scan incomplete');
    push @out, 'Warnings count individual checks. Several can refer to the same file.' if $totals && $totals =~ /warnings=[1-9]/;
    push @out, '', 'What to review', map { "- $_" } @actions if @actions;
    if (@preventive) {
        my $limit = $overview_only ? 3 : 8;
        push @out, '', '[Priority preventive actions]', @preventive[0 .. ($#preventive < $limit-1 ? $#preventive : $limit-1)];
        push @out, 'More priority actions in audit.log' if @preventive > $limit;
    }
    if (@preventive_coverage && !$overview_only) {
        push @out, '', '[Preventive coverage]', @preventive_coverage[0 .. ($#preventive_coverage < 4 ? $#preventive_coverage : 4)];
        push @out, 'More coverage details in audit.log' if @preventive_coverage > 5;
    }
    return join("\n", @out) . "\n" if $overview_only;
    if (%vendor) {
        my @top = sort { $vendor{$b} <=> $vendor{$a} || $a cmp $b } keys %vendor;
        my $more = @top > 6 ? ' and ' . (@top - 6) . ' other sources' : '';
        splice @top, 6 if @top > 6;
        unshift @{$rows{'Security updates'}}, ['', 'Check vendor advisories: ' .
            join(', ', map { "$_ ($vendor{$_})" } @top) . $more];
    }
    my %budget = ('Security updates' => 16, 'PHP packages' => 8, Integrity => 10, Access => 7, 'Web activity' => 8, Uploads => 8, Other => 6, Coverage => 6);
    for my $section (@sections) {
        my $rows = $rows{$section} or next;
        @$rows = sort { ($a->[1] =~ /^INFO/ ? 1 : 0) <=> ($b->[1] =~ /^INFO/ ? 1 : 0) } @$rows if $section eq 'Integrity';
        my $title = $section eq 'Critical' ? 'Inspect first' : $section;
        push @out, '', "[$title]";
        for my $row (@$rows) {
            my ($id, $text) = @$row;
            if (exists $budget{$section} && --$budget{$section} < 0) {
                ++$hidden{$section};
                next;
            }
            $text = substr($text, 0, 217) . '...' if length($text) > 220 && exists $budget{$section};
            $text .= " ($counts{$id} occurrences)" if ($counts{$id} // 0) > 1;
            push @out, with_tracker($text);
        }
        push @out, "$hidden{$section} more groups in audit.log" if $hidden{$section};
    }
    push @out, $diff if $diff;
    push @out, "Details: $LOG/audit.log";
    return join("\n", @out) . "\n";
}

sub html_report {
    my ($text, $type, $status) = @_;
    eval { require HTML::Entities; 1 } or fail('HTML reporting requires libhtml-parser-perl');
    my ($header, $totals, @lines) = split /\n/, $text;
    my ($warnings, $errors) = $totals =~ /warnings=(\d+) errors=(\d+)/;
    my ($title, $accent, $tint) = $status == 2 ? ('Scan incomplete', '#982c32', '#fff0ef')
        : $status ? ('Review required', '#904400', '#fff4da') : ('No findings', '#086451', '#e4f6ed');
    $header =~ s/^INFO  security-check \S+ host=//;
    $header =~ s/ mode=\w+ UTC=/ | /;
    my $escape = sub { HTML::Entities::encode_entities($_[0], q{<>&"'}) };
    $header = $escape->($header);
    my $mode = uc $type;
    my $metrics = 'Totals unavailable';
    if (defined $warnings) {
        $metrics = "$warnings warning" . ($warnings == 1 ? '' : 's') .
            " &nbsp; &middot; &nbsp; $errors error" . ($errors == 1 ? '' : 's');
    }
    my $html = <<"HTML";
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="generator" content="security-check"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Security review | $header</title>
<style>\@media print {body,main{background:white!important;padding:0!important}h2{break-after:avoid}p{break-inside:avoid}}</style>
</head><body style="margin:0;background:#edf2f5;color:#21374a;font:15px/1.5 Arial,sans-serif">
<main style="max-width:760px;margin:auto;background:#fff;padding:5%;overflow-wrap:anywhere">
<div style="color:#136360;font-size:12px;letter-spacing:1.5px;font-weight:bold">SECURITY CHECK &nbsp; / &nbsp; $mode SCAN</div>
<p style="color:#486176;margin:4px 0 18px">$header</p>
<div style="padding:16px 20px;background:$tint;border-left:5px solid $accent">
<h1 style="font-size:25px;color:$accent;margin:0">$title</h1>
<div style="font-weight:bold">$metrics</div></div>
HTML
    my $color = '#33566c';
    my $step = 0;
    for my $line (@lines) {
        next unless length $line;
        if ($line eq 'What to review' || $line =~ /^\[([^\]]+)\]$/) {
            my $heading = $line eq 'What to review' ? $line : $1;
            $color = $heading =~ /^(Inspect first|Errors)$/ ? '#982c32'
                   : $heading eq 'What to review' ? '#086451' : '#33566c';
            $html .= qq{<h2 style="margin:24px 0 8px;padding-top:10px;border-top:1px solid #d5e0e6;color:$color;font-size:18px">}
                   . $escape->($heading) . "</h2>\n";
            next;
        }
        my ($cve, $url) = tracker_link($line);
        $line =~ s/ \Q$url\E\z// if $url;
        my $prefix = '';
        if ($line =~ s/^- //) { $prefix = '<b>' . ++$step . '.</b> &nbsp;' }
        elsif ($line =~ s/^(WARN|ERROR|INFO) +//) {
            my $label = $1;
            my $ink = $label eq 'ERROR' ? '#982c32' : $label eq 'WARN' ? '#904400' : '#476175';
            $prefix = qq{<b style="color:$ink;font-size:12px">$label</b> &nbsp;};
        }
        my $safe = $escape->($line);
        $safe =~ s{\Q$cve\E}{<a href="$url" style="color:#075e86;text-decoration:underline">$cve</a>} if $url;
        $html .= qq{<p style="margin:6px 0;word-break:break-word">$prefix$safe</p>\n};
    }
    return $html . "</main></body></html>\n";
}

sub safe_report_parent {
    my @s = lstat $_[0];
    return @s && S_ISDIR($s[2]) && !$s[4] && (!($s[2] & 0022) || ($s[2] & 01000));
}

sub own_html_report {
    my ($path) = @_;
    return 0 unless trusted($path);
    my $fh = input($path);
    my $start;
    return defined read($fh, $start, 160) && $start =~ /\A<!doctype html>\n<html lang="en"><head><meta charset="utf-8"><meta name="generator" content="security-check">/;
}

sub save_html {
    my ($type, $html) = @_;
    my $dir = $cfg{HTML_REPORT_DIR};
    my $parent = '';
    for my $component (split m{/}, substr($dir, 1)) {
        $parent .= "/$component";
        last if $parent eq $dir;
        fail("Unsafe HTML report parent: $parent") unless safe_report_parent($parent);
    }
    unless (-e $dir) {
        mkdir($dir, 0700) or fail("Cannot create HTML report directory: $!");
    }
    fail("HTML report directory must be private and root-owned: $dir") unless private_dir($dir);
    my $latest = "$dir/latest-$type.html";
    fail('Unsafe HTML report destination') if -l $latest || (-e $latest && !own_html_report($latest));
    my $tmp = File::Temp->new(DIR => $dir, TEMPLATE => '.report-XXXXXXXX');
    print $tmp $html or fail('Cannot write HTML report');
    close $tmp or fail('Cannot close HTML report');
    my $stamp = utc('%Y%m%dT%H%M%SZ');
    my $archive = "$dir/security-check-$type-$stamp-" . sha256_hex($html) . '.html';
    # Publish complete files only. Repeated identical scans in one second share a copy.
    link($tmp->filename, $archive) or
        (trusted($archive) && (file_hash($archive) // '') eq sha256_hex($html))
        or fail('Cannot archive HTML report');
    rename($tmp->filename, $latest) or fail('Cannot publish HTML report');
    my $cutoff = time - 86400 * $cfg{HTML_RETENTION_DAYS};
    opendir my $dh, $dir or fail('Cannot list HTML reports');
    while (my $name = readdir $dh) {
        next unless $name =~ /\Asecurity-check-(?:quick|full)-\d{8}T\d{6}Z-([0-9a-f]{64})\.html\z/;
        my ($hash, $path) = ($1, "$dir/$name");
        next unless (lstat $path)[9] < $cutoff && own_html_report($path);
        next unless (file_hash($path) // '') eq $hash;
        unlink $path or fail('Cannot expire HTML report');
    }
}

sub notify_mail {
    my ($status, $type, $report) = @_;
    return unless length $cfg{MAIL_TO};
    my $file = "$STATE/last-alert-$type";
    my $day = utc('%Y-%m-%d');
    my $daily = "$STATE/last-clean-full";
    if (!$status) {
        write_file($file, "clear\n");
        return unless $cfg{MAIL_DAILY} && $type eq 'full';
        return if -f $daily && contents($daily) eq $day;
    }
    my $sha = Digest::SHA->new(256);
    my $fh = input($report);
    my ($cve, $urgent);
    while (<$fh>) {
        $urgent = 1 if /^INFO  Preventive urgent unresolved$/;
        if (/^INFO  CVE snapshot ([a-f0-9]{64})$/) { $sha->add($1) unless $cfg{CHECK_PREVENTIVE}; $cve = 1; next }
        if (/^INFO  Preventive snapshot ([a-f0-9]{64})$/) { $sha->add($1); next }
        next unless /^(?:(?:WARN|ERROR|SUMMARY) |[+-][^+-])/;
        next if /^[+-]([^\t]+)\t/ && $routine_rows{$1};
        # The snapshot covers CVE findings, including those summarized on later scans.
        unless (/^WARN  (?:Debian CVEs:|(?:UPDATE|UNVERIFIED|VULNERABLE) (?:CVE|TEMP)-)/ || ($cve && /^SUMMARY /)) {
            $sha->add($_);
        }
    }
    my $digest = $sha->hexdigest . "  -\n";
    return if $status && !$urgent && !$cfg{MAIL_REPEAT} && -f $file && contents($file) eq $digest;
    my $attach = $cfg{MAIL_ATTACH} || $cfg{MAIL_MODE} eq 'full';
    my $body = concise_report($report, $cfg{MAIL_MODE} ne 'findings');
    local $SIG{PIPE} = 'IGNORE';
    my $name = hostname();
    $name =~ s/[\r\n]//g;
    $body .= "Review root-only report on host $name: $LOG/audit.log\n";
    my $html = $cfg{MAIL_FORMAT} eq 'html' ? html_report($body, $type, $status) : undef;
    my $mail = open_mail();
    print $mail "To: $cfg{MAIL_TO}\nSubject: security-check $name $type status=$status\n";
    my $boundary = "security-check-$$";
    if ($attach) {
        print $mail "MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=\"$boundary\"\n\n--$boundary\n";
    }
    if (defined $html) {
        my $alt = "alternatives-$$";
        print $mail "MIME-Version: 1.0\n" unless $attach;
        print $mail "Content-Type: multipart/alternative; boundary=\"$alt\"\n\n";
        for my $format (qw(plain html)) {
            my $content = $format eq 'plain' ? $body : $html;
            print $mail "--$alt\nContent-Type: text/$format; charset=UTF-8\n",
                "Content-Transfer-Encoding: base64\n\n", encode_base64($content);
        }
        print $mail "--$alt--\n";
    } else {
        print $mail "Content-Type: text/plain; charset=UTF-8\n\n$body";
    }
    if ($attach) {
        print $mail "\n--$boundary\nContent-Type: text/plain; charset=UTF-8\n",
            "Content-Disposition: attachment; filename=\"security-check-$type.txt\"\n",
            "Content-Transfer-Encoding: base64\n\n";
        seek $fh, 0, 0 or fail('Cannot rewind report');
        if ($cfg{CHECK_PREVENTIVE}) {
            # Keep full vulnerability inventories local even when raw report
            # attachments are enabled. Preserve base64 block boundaries.
            my $buffer = '';
            while (<$fh>) {
                next if /^INFO  (?:Preventive detail:|CVE detail:|CVE snapshot |(?:VULNERABLE|UNVERIFIED) (?:CVE|TEMP)-)/;
                $buffer .= $_;
                while (length $buffer >= 57*128) {
                    print $mail encode_base64(substr($buffer,0,57*128,'')) or fail('Mail notification failed');
                }
            }
            print $mail encode_base64($buffer) if length $buffer;
        } else {
            my $buffer;
            while (1) {
                my $bytes = read $fh, $buffer, 57 * 128;
                defined $bytes or fail('Cannot read report');
                last unless $bytes;
                print $mail encode_base64($buffer) or fail('Mail notification failed');
            }
        }
        print $mail "--$boundary--\n";
    }
    close $mail or fail('Mail notification failed');
    $status ? write_file($file, $digest) : write_file($daily, $day);
}

sub report {
    my ($type) = @_;
    my $path = "$work/report";
    open my $out, '>&', \*STDOUT or fail('Cannot save stdout');
    open my $err, '>&', \*STDERR or fail('Cannot save stderr');
    open STDOUT, '>', $path or fail('Cannot create report');
    open STDERR, '>&', \*STDOUT or fail('Cannot redirect diagnostics');
    $| = 1;
    my $rc = eval { check($type) };
    if ($@) { print "ERROR $@"; $rc = 2 }
    close STDOUT or $rc = 2;
    open STDOUT, '>&', $out or fail('Cannot restore stdout');
    open STDERR, '>&', $err or fail('Cannot restore stderr');
    my $fh = input($path);
    open my $log, '>>', "$LOG/audit.log" or fail('Cannot append audit.log');
    while (<$fh>) {
        print $log $_ or fail('Cannot append audit.log');
    }
    close $log or fail('Cannot append audit.log');
    if ($type eq 'full') {
        my $snapshot = $rc == 2 ? {} : { utc => utc(), config => $config_hash, items => \%observed };
        save_review_state('findings', $snapshot);
    }
    my $brief = concise_report($path);
    print $brief;
    if ($cfg{HTML_REPORT}) {
        eval { save_html($type, html_report($brief, $type, $rc)); 1 } or do {
            my $message = "ERROR HTML report failed: $@";
            print STDERR $message;
            write_file("$LOG/audit.log", $message, '>>');
            write_file($path, $message, '>>');
            $rc = 2;
        };
    }
    notify_mail($rc, $type, $path);
    return $rc;
}

sub usage {
    print <<'HELP';
Usage: security-check.sh --quick | --full | --candidate | --review ID
       security-check.sh --make-baseline [--yes]
       security-check.sh --review-findings | --list-accepted [ID] | --revoke ID
       security-check.sh --approve ID SHA256 | --status | --check-config FILE | --help
Exit: 0 no warnings/success; 1 findings; 2 incomplete/error; 75 lock busy.
--make-baseline requires a trusted host and explicit confirmation or --yes.
For independent review use --candidate, --review and --approve.
--review-findings: R selects a directory recursively; F selects a file.
Full scans include enabled preventive checks from security.ini.
HELP
}

sub create_candidate {
    my ($suffix) = $work =~ /\.([a-zA-Z0-9_]+)\z/;
    fail('Invalid working directory') unless defined $suffix;
    $suffix =~ s/_/X/g;
    my $id = utc('%Y%m%dT%H%M%SZ') . "-$suffix";
    my $dest = "$work/candidate";
    snapshot($dest, 'full');
    fail('Incomplete candidate; not retained') if $errors;
    my $digest = digest($dest);
    rename $dest, "$STATE/candidates/$id" or fail('Cannot retain candidate');
    return ($id, $digest);
}

sub approve_candidate {
    my ($id, $approved) = @_;
    my $dest = "$STATE/candidates/$id";
    fail('No candidate') unless private_dir($dest);
    fail('Host mismatch') unless contents("$dest/host") eq "$host\n";
    fail('Configuration changed since candidate') unless contents("$dest/config.sha256") eq "$config_hash  -\n"
        && (file_hash($CONFIG) // '') eq $config_hash;
    fail('Digest mismatch') unless $approved eq digest($dest);
    if (-f "$STATE/current" && !-l "$STATE/current") {
        my $old = contents("$STATE/current");
        my ($previous_id,$previous_digest,@extra) = split ' ', $old;
        if (defined $previous_digest && !@extra && $previous_id =~ $valid_id && $previous_digest =~ $valid_hash
            && ($previous_id ne $id || $previous_digest ne $approved)) {
            write_file("$work/previous", $old);
            rename "$work/previous", "$STATE/previous" or fail('Cannot retain previous baseline reference');
        }
    }
    write_file("$work/approved", "$id $approved\n");
    # A failed audit write must leave the active pointer untouched.
    write_file("$LOG/audit.log", "INFO  approving candidate $id digest=$approved UTC=" . utc() . "\n", '>>');
    rename "$work/approved", "$STATE/current" or fail('Cannot commit approval');
    say "Approved $id";
}

sub main {
    my ($mode, $id, $approved) = @_;
    $mode //= '';
    if ($mode eq '--help' || $mode eq '-h') { usage(); return 0 }
    if ($mode eq '--check-config') {
        fail('Provide a configuration file') unless @_ == 2;
        load_config($id);
        say 'Configuration valid';
        return 0;
    }
    fail('Must run as root') if $>;
    if ($mode eq '--make-baseline') {
        fail('Usage: --make-baseline [--yes]') unless @_ == 1 || (@_ == 2 && $id eq '--yes');
        if (@_ == 1) {
            fail('Baseline creation cancelled') unless review_prompt(
                'Approve a complete new baseline of this trusted host? Type ACCEPT to continue: ') eq 'accept';
        }
    }
    read_config();
    $host = contents('/etc/machine-id');
    chomp $host;
    fail('Empty machine-id') unless length $host;
    for ($STATE, "$STATE/candidates", $LOG) {
        fail("Missing or insecure directory: $_") unless private_dir($_);
    }
    open my $lock, '>', "$STATE/lock" or fail('Cannot open lock');
    my $deadline = time + ($mode eq '--full' ? 900 : 0);
    until (flock($lock, LOCK_EX | LOCK_NB)) {
        if (time >= $deadline) {
            say 'Another check is running' . ($mode eq '--full' ? '; full scan not started' : '');
            return 75;
        }
        sleep 1;
    }
    local @SIG{qw(HUP INT TERM)} = (sub { exit 2 }) x 3;
    my $tmp = File::Temp->newdir('work.XXXXXXXX', DIR => $STATE);
    $work = "$tmp";
    fail('Unexpected arguments') if $mode =~ /^--(quick|full|candidate|status)$/ && @_ != 1;
    if ($mode =~ /^--(?:quick|full|review-findings|list-accepted|revoke)$/) {
        $accepted = review_state('accepted')->{entries} // {};
        fail('Invalid approvals') unless ref($accepted) eq 'HASH';
        fail('Unexpected arguments') if @_ > 2 || ($mode eq '--review-findings' && @_ != 1);
        return review_findings($lock) if $mode eq '--review-findings';
        fail('Provide a batch or finding ID') if $mode eq '--revoke' && !defined $id;
        return list_or_revoke($mode, $id) if $mode eq '--list-accepted' || $mode eq '--revoke';
    }
    return report($1) if $mode =~ /^--(quick|full)$/;
    if ($mode eq '--candidate' || $mode eq '--make-baseline') {
        my ($id, $digest) = create_candidate();
        say "Candidate: $id\nSHA256:    $digest";
        if ($mode eq '--make-baseline') { approve_candidate($id, $digest) }
        else { say "Not approved. Review with --review $id" }
    } elsif ($mode eq '--review' || $mode eq '--approve') {
        my $review = $mode eq '--review';
        fail('Provide valid candidate ID') unless defined $id && $id =~ $valid_id;
        fail('Unexpected arguments') if $review && @_ != 2;
        fail('Provide candidate ID and reviewed SHA256') unless $review || (@_ == 3 && $approved =~ $valid_hash);
        my $dest = "$STATE/candidates/$id";
        fail('No candidate') unless private_dir($dest);
        my $digest = digest($dest);
        if ($review) {
            say "Candidate: $id  SHA256: $digest";
            my $old = baseline();
            for (@full) {
                if ($old) { compare($old, $dest, $_) }
                else { say "--- $_ ---"; print contents("$dest/$_") }
            }
        } else {
            approve_candidate($id, $approved);
        }
    } elsif ($mode eq '--status') {
        my $old = baseline();
        say $old ? 'Approved: ' . substr($old, length("$STATE/candidates/")) : 'No approved baseline';
        say 'Candidates:';
        opendir my $dh, "$STATE/candidates" or fail('Cannot list candidates');
        say quoted($_) for sort grep { !/^\./ } readdir $dh;
    } else { usage(); return 2 }
    return $errors ? 2 : 0;
}

sub execute {
    my $rc = eval { main(@_) };
    if ($@) { print STDERR "ERROR $@"; return 2 }
    return $rc;
}

exit execute(@ARGV) unless caller;
1;
