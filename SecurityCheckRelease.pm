package SecurityCheckRelease;
use strict;
use warnings;
use Exporter 'import';
use File::Basename 'dirname';
use File::Temp;

our @EXPORT_OK = qw(release_files run available install_file validate_source install_html_dependency);

# Both entry points use the same release files. Only a fresh installation
# installs security.ini, which belongs to the administrator after that.
sub release_files {
    my ($root) = @_;
    my @files = (
        ['security-check.sh', "$root/usr/local/sbin/security-check.sh", '0755'],
        ['configure.sh', "$root/usr/local/sbin/security-check-configure", '0755'],
        ['security-check.logrotate', "$root/etc/logrotate.d/security-check", '0644'],
    );
    return @files;
}

sub run {
    my $status = system { $_[0] } @_;
    $status == 0 or die "Command failed: @_\n";
}

sub available {
    my ($name) = @_;
    return scalar grep { -f "$_/$name" && -x _ } split /:/, $ENV{PATH};
}

sub html_available { return eval { require HTML::Entities; 1 } }

sub install_html_dependency {
    my ($dry_run) = @_;
    return if html_available();
    if ($dry_run) {
        print "Would install libhtml-parser-perl for HTML reporting.\n";
        return;
    }
    die "Missing dependency: apt-get\n" unless available('apt-get');
    print "Installing HTML::Entities from the Debian package libhtml-parser-perl.\n";
    # Package scripts need normal system file permissions.
    my $mask = umask 0022;
    my $ok = eval {
        run('/usr/bin/apt-get', 'install', '-y', '--no-remove', '--no-install-recommends', 'libhtml-parser-perl');
        run('/usr/bin/perl', '-MHTML::Entities', '-e', '1');
        1;
    };
    umask $mask;
    die $@ unless $ok;
}

# Stage on the destination filesystem. A hard link prevents clobbering a
# pre-existing file on first install. Updates use an atomic rename.
sub install_file {
    my ($source, $target, $mode, $replace) = @_;
    my $dir = File::Temp->newdir('.security-check.XXXXXXXX', DIR => dirname($target));
    my $stage = "$dir/file";
    if (defined $mode) {
        run('install', '-o', 'root', '-g', 'root', '-m', $mode, '--', $source, $stage);
    } else {
        run('cp', '-a', '--', $source, $stage);
    }
    if ($replace) {
        rename $stage, $target or die "Cannot replace $target: $!\n";
    } else {
        link $stage, $target or die "Cannot install $target: $!\n";
    }
}

sub validate_source {
    my (@files) = @_;
    for my $source ((map { $_->[0] } @files), 'security.ini') {
        die "Missing or unsafe release file: $source\n" unless -f $source && !-l $source;
    }
    for my $script (qw(security-check.sh configure.sh)) {
        die "$script is not executable\n" unless -x $script;
    }
    run('./security-check.sh', '--check-config', 'security.ini');
}

1;
