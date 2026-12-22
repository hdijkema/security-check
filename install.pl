#!/usr/bin/perl
# First installation only. Scheduling and baseline approval remain manual.
use strict;
use warnings;
use FindBin qw($RealBin);
use lib $RealBin;
use SecurityCheckRelease qw(release_files run available install_file validate_source install_html_dependency);

umask 0077;
$ENV{PATH} = '/usr/sbin:/usr/bin:/sbin:/bin';
$ENV{LC_ALL} = 'C';

sub install_release {
    my ($root) = @_;
    my @files = release_files($root);
    push @files, ['security.ini', "$root/etc/security-check/security.ini", '0600'];
    my @dirs = map { "$root/$_/security-check" } qw(etc var/lib var/log);
    for my $path (@dirs, map { $_->[1] } @files) {
        die "Refusing to overwrite existing $path. See README for update.\n" if -e $path || -l $path;
    }
    validate_source(@files);
    install_html_dependency();
    for my $dir (@dirs, "$root/var/lib/security-check/candidates") {
        mkdir $dir, 0700 or die "Cannot create $dir: $!\n";
        chown 0, 0, $dir or die "Cannot set ownership of $dir: $!\n";
    }
    install_file(@$_, 0) for @files;
    print "Installed. Edit security.ini or generate a reviewed replacement with security-check-configure; see INSTALL.md for cron setup.\n";
}

sub main {
    if (@ARGV == 1 && ($ARGV[0] eq '--help' || $ARGV[0] eq '-h')) {
        print "Usage: install.pl [--html-deps]\nInstall security-check without changing cron. Use --html-deps for HTML dependencies only.\n";
        return;
    }
    my $deps_only = @ARGV == 1 && $ARGV[0] eq '--html-deps';
    die "Usage: install.pl [--html-deps]\n" if @ARGV && !$deps_only;
    die "Run as root\n" if $>;
    return install_html_dependency() if $deps_only;
    chdir $RealBin or die "Cannot enter $RealBin: $!\n";
    for (qw(perl bash install find sort stat sha256sum readlink timeout flock ss journalctl dpkg apt-get grep diff cmp awk sed)) {
        die "Missing dependency: $_\n" unless available($_);
    }
    install_release('');
}

unless (caller) {
    eval { main(); 1 } or do { print STDERR "ERROR $@"; exit 2 };
}
1;
