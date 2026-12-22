#!/usr/bin/perl
# Update a reviewed release without replacing local configuration or baselines.
use strict;
use warnings;
use feature 'say';
use FindBin qw($RealBin);
use lib $RealBin;
use SecurityCheckRelease qw(release_files run install_file validate_source install_html_dependency);
use Fcntl qw(:flock O_CREAT O_WRONLY O_NOFOLLOW);
use File::Compare 'compare';
use File::Basename 'dirname';
use File::Path 'make_path';
use File::Temp 'tempdir';
use POSIX 'strftime';

umask 0077;
$ENV{PATH} = '/usr/sbin:/usr/bin:/sbin:/bin';
$ENV{LC_ALL} = 'C';

sub usage {
    print <<'HELP';
Usage: update.pl [--dry-run] [--force]

Update an existing security-check installation from the files in the same
source directory as this script.

Options:
  --dry-run        Show planned file and dependency changes without installing them.
  --force          Reinstall identical files or allow installing an older
                   version. Use only after reviewing the release carefully.
  --help, -h       Show this help text.

The host-specific configuration, candidates, approved baseline and audit logs
are never replaced. A private rollback backup is retained under
/var/lib/security-check/update-backups/.
At the same version, changed release files are installed and identical files
produce a successful "already up to date" result.
HELP
}

sub version_from {
    my ($file) = @_;
    open my $fh, '<', $file or die "Cannot read $file: $!\n";
    my @versions;
    while (<$fh>) {
        push @versions, $1 if /^our \$VERSION = '([0-9][0-9A-Za-z._-]*)';$/ || /^VERSION=([0-9][0-9A-Za-z._-]*)$/;
    }
    die "Cannot read version from $file\n" unless @versions == 1;
    return $versions[0];
}

sub version_is_older {
    my ($proposed, $installed) = @_;
    return 0 if $proposed eq $installed;
    open my $sort, '|-', 'sort', '-V', '-C' or die "Cannot run sort: $!\n";
    print $sort "$proposed\n$installed\n" or die "Cannot compare versions\n";
    return 1 if close $sort;
    return 0 if $? == 256;
    die "Cannot compare versions\n";
}

sub release_differs {
    for my $file (@_) {
        return 1 if compare($file->[0], $file->[1]) != 0;
    }
    return 0;
}

sub validate_release {
    my (@files) = @_;
    validate_source(@files);
    run('perl', '-c', $_) for qw(security-check.sh configure.sh install.pl update.pl);
    run('bash', '-n', 'test.sh');
}

sub validate_installation {
    my ($config, @files) = @_;
    for my $file (@files) {
        my $target = $file->[1];
        die "Unsafe installation target: $target\n" if -l $target || (-e $target && !-f $target);
    }
    die "No safe existing installation found\n" unless -f $files[0][1];
    my @stat = lstat $config;
    die "Missing or unsafe active configuration\n"
        unless @stat && -f _ && !$stat[4] && !($stat[2] & 0022);
    run('./security-check.sh', '--check-config', $config);
}

sub make_backup {
    my ($root, $config, @files) = @_;
    my $base = "$root/var/lib/security-check/update-backups";
    die "Unsafe backup directory\n" if -l $base;
    make_path($base, {mode => 0700});
    my $backup = tempdir(strftime('%Y%m%dT%H%M%SZ', gmtime) . '-XXXXXXXX', DIR => $base);
    mkdir "$backup/absent", 0700 or die "Cannot create backup index: $!\n";
    my @targets = ((map { $_->[1] } @files), $config);
    for my $i (0 .. $#targets) {
        my $target = $targets[$i];
        if (-f $target && !-l $target) {
            my $saved = "$backup/root" . substr($target, length $root);
            make_path(dirname($saved), {mode => 0700});
            run('cp', '-a', '--', $target, $saved);
        } else {
            die "Unsafe backup source: $target\n" if -l $target || -e $target || $target eq $config;
            open my $marker, '>', "$backup/absent/$i" or die "Cannot mark absent target: $!\n";
            close $marker or die "Cannot close backup index: $!\n";
        }
    }
    return $backup;
}

sub rollback {
    my ($root, $backup, $changed, @files) = @_;
    warn "Update failed; restoring files from $backup\n";
    for my $i (reverse @$changed) {
        my $target = $files[$i][1];
        my $saved = "$backup/root" . substr($target, length $root);
        eval {
            if (-f "$backup/absent/$i") {
                unlink $target or die "Cannot remove newly installed $target: $!\n" if -e $target;
            } else {
                install_file($saved, $target, undef, 1);
            }
            1;
        } or warn "Rollback error: $@";
    }
}

sub update_release {
    my ($root, $options) = @_;
    my @files = release_files($root);
    my $config = "$root/etc/security-check/security.ini";
    # Serialize real updates with scans, manual approvals and other updates.
    my $lock;
    unless ($options->{'--dry-run'}) {
        sysopen $lock, "$root/var/lib/security-check/lock", O_WRONLY | O_CREAT | O_NOFOLLOW, 0600
            or die "Cannot open scan lock: $!\n";
        flock($lock, LOCK_EX | LOCK_NB) or die "A check or update is running; retry later\n";
    }
    validate_installation($config, @files);
    my $installed = version_from($files[0][1]);
    my $proposed = version_from($files[0][0]);
    unless ($options->{'--force'}) {
        die "Refusing downgrade from $installed to $proposed; use --force\n"
            if version_is_older($proposed, $installed);
        if ($installed eq $proposed && !release_differs(@files)) {
            install_html_dependency($options->{'--dry-run'});
            say "Version $proposed is already up to date.";
            return;
        }
    }
    say "Installed version: $installed";
    say "Release version:   $proposed";
    say 'Files to update:';
    say "  $_->[0] -> $_->[1]" for @files;
    say "Preserved: $config, state, candidates, baseline and logs";
    install_html_dependency($options->{'--dry-run'});
    if ($options->{'--dry-run'}) {
        say 'Dry run complete; no files changed.';
        return;
    }

    my $backup = make_backup($root, $config, @files);
    my @changed;
    local @SIG{qw(HUP INT TERM)} = (sub { die "Update interrupted\n" }) x 3;
    eval {
        for my $i (0 .. $#files) {
            push @changed, $i;
            install_file(@{$files[$i]}, 1);
        }
        open my $log, '>>', "$root/var/log/security-check/audit.log" or die "Cannot open audit log: $!\n";
        my $utc = strftime('%FT%TZ', gmtime);
        say $log "INFO  updated security-check $installed -> $proposed UTC=$utc backup=$backup"
            or die "Cannot write audit log: $!\n";
        close $log or die "Cannot close audit log: $!\n";
        1;
    } or do {
        my $failure = $@;
        local @SIG{qw(HUP INT TERM)} = ('IGNORE') x 3;
        rollback($root, $backup, \@changed, @files);
        die $failure;
    };
    say "Updated security-check $installed -> $proposed";
    say "Rollback backup retained at: $backup";
}

sub main {
    my %options;
    for (@ARGV) {
        return usage() if $_ eq '--help' || $_ eq '-h';
        die "Unknown argument: $_\n" unless /\A--(?:dry-run|force)\z/;
        $options{$_} = 1;
    }
    die "Run as root\n" if $>;
    chdir $RealBin or die "Cannot enter $RealBin: $!\n";
    validate_release(release_files(''));
    update_release('', \%options);
}

unless (caller) {
    eval { main(); 1 } or do { print STDERR "ERROR $@"; exit 2 };
}
1;
