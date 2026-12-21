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
use Cwd 'abs_path';

umask 0077;
$ENV{PATH} = '/usr/sbin:/usr/bin:/sbin:/bin';
$ENV{LC_ALL} = 'C';
our $VERSION = '1.2.1';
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
sub finding { ++$warnings; say "WARN  @_" }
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
        UPLOAD_QUICK => 1,
        UPLOAD_LOOKBACK_MIN => 30,
        UPLOAD_SAMPLE_BYTES => 65536,
        SUID_ROOTS => [qw(/)],
        WEB_ROOTS => [],
        EXCLUDE_PATHS => [],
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
        CHECK_DPKG => 1,
        CHECK_UPDATES => 1,
        APT_MAX_INDEX_AGE_HOURS => 48,
        UPDATE_MAX_LINES => 200,
        CHECK_CVE => 0,
        CVE_BACKEND => 'auto',
        CVE_TIMEOUT => 300,
        CVE_MAX_LINES => 500,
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

sub load_config {
    my ($file) = @_;
    fail('Expected a regular configuration file') unless -f $file && !-l $file;
    my $data = contents($file);
    $config_hash = sha256_hex($data);
    %cfg = parse_ini($data);
    for (qw(SSH_LOOKBACK_MIN FULL_LOOKBACK_MIN SSH_FAIL_THRESHOLD LOG_TAIL_LINES WEB_MAX_BYTES
            SCAN_TIMEOUT UPLOAD_LOOKBACK_MIN UPLOAD_SAMPLE_BYTES APACHE_5XX_THRESHOLD
            APT_MAX_INDEX_AGE_HOURS UPDATE_MAX_LINES CVE_TIMEOUT CVE_MAX_LINES)) {
        fail("Invalid numeric setting: $_") unless $cfg{$_} =~ /\A[1-9][0-9]{0,8}\z/;
    }
    for (qw(MAIL_REPEAT MAIL_ATTACH CHECK_DPKG CHECK_UPDATES CHECK_CVE CHECK_TEMP CHECK_OUTBOUND APACHE_AUTO_LOGS UPLOAD_QUICK)) {
        fail("Invalid switch: $_") unless $cfg{$_} =~ /\A[01]\z/;
    }
    fail('Invalid OUTBOUND_MODE') unless $cfg{OUTBOUND_MODE} =~ /\A(all|likely-outbound)\z/;
    fail('Invalid CVE_BACKEND') unless $cfg{CVE_BACKEND} =~ /\A(auto|debsecan|ubuntu-pro)\z/;
    for (list(qw(QUICK_PATHS FULL_PATHS APP_PATHS WEB_ROOTS APACHE_LOGS GITEA_LOGS QUICK_APP_PATHS
                 WEB_CONFIG_PATHS WEB_CODE_ROOTS UPLOAD_ROOTS APACHE_LOG_DIRS APACHE_VHOST_DIRS)),
         $cfg{APACHE_DEFAULT_LOG_DIR}) {
        fail("Path must be absolute and not /: $_") unless m{\A/.}s;
    }
    for (list('SUID_ROOTS')) { fail("Invalid SUID root: $_") unless m{\A/} }
    fail('MAIL_TO must be one email address') unless $cfg{MAIL_TO} =~ /\A(?:[\w.%+-]+@[a-zA-Z0-9.-]+)?\z/a;
}

sub read_config {
    fail("Missing or insecure configuration: $CONFIG") unless trusted($CONFIG);
    load_config($CONFIG);
}

sub traverse {
    my ($root, $label, $callback, @filters) = @_;
    my $out = "$work/paths";
    return error("Incomplete $label: " . quoted($root))
        if run($out, 'timeout', $cfg{SCAN_TIMEOUT}, 'find', '-P', $root, '-xdev', @filters, '-print0');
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

sub compare {
    my ($old, $new, $name) = @_;
    my $rc = run("$work/diff", 'diff', '-u', '--label', "approved/$name", '--label', "current/$name",
                 "$old/$name", "$new/$name");
    if (!$rc) { note("$name unchanged") }
    elsif ($rc == 1) {
        finding("$name differs (added +, removed -)");
        print contents("$work/diff");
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
    while (<$fh>) {
        next unless /Accepted\s+\S+\s+for\s+(\S+)\s+from\s+(\S+)/;
        my ($user, $ip) = ($1, $2);
        my $msg = 'SSH accepted login: user=' . quoted($user) . ' ip=' . quoted($ip);
        if ($user eq 'root' || (list('ALLOWED_SSH_IPS') && !allowed('ALLOWED_SSH_IPS', $ip))) {
            finding($msg);
        } else { note($msg) }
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
        my ($matches, $success, $failed) = (0, 0, 0);
        while (<$fh>) {
            ++$matches if /$probe/;
            next unless /^[^"]*\[[^\]]+\]\s*"([A-Z]+\s[^"]*)"\s*([25])\d\d(?:\s|$)/;
            my ($request, $status) = ($1, $2);
            ++$failed if $status == 5;
            ++$success if $status == 2 && $request =~ /$probe/;
        }
        finding("Apache: $matches probe-pattern lines in $label") if $matches;
        finding("Apache: $success suspicious request(s) with 2xx status (not proof of exploitation): $label") if $success;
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

sub upload_scan {
    my ($type) = @_;
    return if $type eq 'quick' && !$cfg{UPLOAD_QUICK};
    for my $root (list('UPLOAD_ROOTS')) {
        unless (-d $root && !-l $root) { error('Upload root unavailable or symlink: ' . quoted($root)); next }
        my $cutoff = time - 60 * $cfg{UPLOAD_LOOKBACK_MIN};
        traverse($root, 'upload scan', sub {
            my ($p) = @_;
            my @s = lstat $p or return error('Cannot stat upload: ' . quoted($p));
            return finding('Symlink in upload tree: ' . quoted($p)) if S_ISLNK($s[2]);
            return unless S_ISREG($s[2]);
            return if $type eq 'quick' && $s[9] < $cutoff && $s[10] < $cutoff;
            if ($p =~ /\.(php(?:[0-9.].*)?|phtml|phar|pht|cgi|pl|py|sh|jsp|aspx?|shtml|fcgi)\z/is) {
                finding('Script-like filename in upload tree: ' . quoted($p));
            } elsif ($p =~ m{/(\.htaccess|\.user\.ini|php\.ini|web\.config)\z}i) {
                finding('Server/runtime control file in upload tree: ' . quoted($p));
            }
            finding('Executable permission in upload tree: ' . quoted($p)) if $s[2] & 0111;
            return error('Cannot inspect upload prefix: ' . quoted($p))
                if run("$work/prefix", 'timeout', $cfg{SCAN_TIMEOUT}, 'head', '-c', $cfg{UPLOAD_SAMPLE_BYTES}, '--', $p);
            finding('PHP opening tag in upload content (any extension): ' . quoted($p))
                if contents("$work/prefix") =~ /<\?(php(\s|$)|=)/im;
        }, exclusions('UPLOAD_EXCLUDE_PATHS'));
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
    if (-s "$work/dpkg") {
        finding('dpkg -V reported changed/missing package files (including legitimate configuration changes)');
        show_lines("$work/dpkg");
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
    return error('Cannot determine Debian VERSION_CODENAME for debsecan') if $debian && !$suite;
    my @cmd = $debian ? ('debsecan', '--suite', $suite, '--format', 'summary') : qw(pro security-status --format text);
    my $limit = $cfg{CVE_MAX_LINES};
    my $rc = run("$work/cve", 'timeout', $cfg{CVE_TIMEOUT}, @cmd);
    if ($rc) {
        error("$cmd[0] failed (exit $rc); security metadata may be unavailable or stale");
        show_lines("$work/cve.err", $limit);
        return;
    }
    my $fh = input("$work/cve");
    my ($count, $updates) = (0, 0);
    while (<$fh>) {
        ++$count if /CVE-[0-9]{4}-[0-9]+/;
        ++$updates if /(^|[^0-9])[1-9][0-9]*.*security updates?/i;
    }
    if ($debian) {
        if ($count) {
            finding("debsecan reports $count installed-package vulnerability entries; review urgency and fix availability");
            show_lines("$work/cve", $limit);
            note("CVE report truncated at CVE_MAX_LINES=$limit") if $count > $limit;
        } else { note("debsecan reports no known installed-package vulnerabilities for suite $suite") }
    } else {
        if ($updates) { finding('Ubuntu security status reports security updates requiring review') }
        else { note('Ubuntu security status returned no non-zero security-update count') }
        show_lines("$work/cve", $limit);
    }
    note('CVE scope covers distribution packages only; review containers, vendored code and application dependencies separately');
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
        finding('Configuration differs from approved baseline; review scope')
            if contents("$old/config.sha256") ne contents("$current/config.sha256");
        compare($old, $current, $_) for ($type eq 'full' ? @full : @quick);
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
        vulnerability_check();
    }
    say "SUMMARY warnings=$warnings errors=$errors";
    return $errors ? 2 : $warnings ? 1 : 0;
}

sub open_mail {
    open my $mail, '|-', '/usr/sbin/sendmail', '-t', '-oi' or fail('Mail notification failed');
    return $mail;
}

sub notify_mail {
    my ($status, $type, $report) = @_;
    return unless length $cfg{MAIL_TO};
    my $file = "$STATE/last-alert-$type";
    return write_file($file, "clear\n") unless $status;
    my $sha = Digest::SHA->new(256);
    my $fh = input($report);
    while (<$fh>) { $sha->add($_) if /^(?:(?:WARN|ERROR|SUMMARY) |[+-][^+-])/ }
    my $digest = $sha->hexdigest . "  -\n";
    return if !$cfg{MAIL_REPEAT} && -f $file && contents($file) eq $digest;
    local $SIG{PIPE} = 'IGNORE';
    my $name = hostname();
    $name =~ s/[\r\n]//g;
    my $mail = open_mail();
    print $mail "To: $cfg{MAIL_TO}\nSubject: security-check $name $type status=$status\n";
    my $boundary = "security-check-$$";
    if ($cfg{MAIL_ATTACH}) {
        print $mail "MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=\"$boundary\"\n\n--$boundary\n";
    }
    print $mail "Content-Type: text/plain; charset=UTF-8\n\nReview root-only report on host $name: $LOG/audit.log\n";
    if ($cfg{MAIL_ATTACH}) {
        print $mail "\n--$boundary\nContent-Type: text/plain; charset=UTF-8\n",
            "Content-Disposition: attachment; filename=\"security-check-$type.txt\"\n",
            "Content-Transfer-Encoding: base64\n\n";
        seek $fh, 0, 0 or fail('Cannot rewind report');
        my $buffer;
        while (1) {
            my $bytes = read $fh, $buffer, 57 * 128;
            defined $bytes or fail('Cannot read report');
            last unless $bytes;
            print $mail encode_base64($buffer) or fail('Mail notification failed');
        }
        print $mail "--$boundary--\n";
    }
    close $mail or fail('Mail notification failed');
    write_file($file, $digest);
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
        print;
        print $log $_ or fail('Cannot append audit.log');
    }
    close $log or fail('Cannot append audit.log');
    notify_mail($rc, $type, $path);
    return $rc;
}

sub usage {
    print <<'HELP';
Usage: security-check.sh --quick | --full | --candidate | --review ID
       security-check.sh --approve ID SHA256 | --status | --check-config FILE | --help
Exit: 0 no warnings/success; 1 findings; 2 incomplete/error; 75 lock busy.
Candidate is never automatically approved. Review and verify independently.
HELP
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
    return report($1) if $mode =~ /^--(quick|full)$/;
    if ($mode eq '--candidate') {
        # File::Temp also uses underscores, which candidate IDs cannot contain.
        my ($suffix) = $work =~ /\.([a-zA-Z0-9_]+)\z/;
        fail('Invalid working directory') unless defined $suffix;
        $suffix =~ s/_/X/g;
        $id = utc('%Y%m%dT%H%M%SZ') . "-$suffix";
        my $dest = "$work/candidate";
        snapshot($dest, 'full');
        fail('Incomplete candidate; not retained') if $errors;
        my $digest = digest($dest);
        rename $dest, "$STATE/candidates/$id" or fail('Cannot retain candidate');
        say "Candidate: $id\nSHA256:    $digest\nNot approved. Review with --review $id";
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
            fail('Host mismatch') unless contents("$dest/host") eq "$host\n";
            fail('Configuration changed since candidate') unless contents("$dest/config.sha256") eq "$config_hash  -\n"
                && (file_hash($CONFIG) // '') eq $config_hash;
            fail('Digest mismatch') unless $approved eq $digest;
            write_file("$work/approved", "$id $digest\n");
            rename "$work/approved", "$STATE/current" or fail('Cannot commit approval');
            write_file("$LOG/audit.log", "INFO  approved candidate $id digest=$digest UTC=" . utc() . "\n", '>>');
            say "Approved $id";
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
