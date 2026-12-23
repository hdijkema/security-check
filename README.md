# security-check

**A lightweight Linux security monitoring tool for system administrators.**

security-check helps administrators identify preventive security actions,
including overdue updates, exposed application vulnerabilities and expired
security support. It also monitors important system files, accounts, listening
ports, application code, suspicious processes and web application activity.

The tool is designed for Debian, Ubuntu and Linux Mint systems using Perl and Bash,
APT and the system journal. It runs locally as root and can be scheduled with
cron. Findings go to a private audit log, with optional HTML reports and email.

The current version is **1.6.4**, licensed under the [Apache License 2.0](LICENSE).

## Contents

- [Getting started](#getting-started)
- [Configuration](#configuration)
- [Creating a trusted baseline](#creating-a-trusted-baseline)
- [Reviewing groups of findings](#reviewing-groups-of-findings)
- [Running checks and reading results](#running-checks-and-reading-results)
- [Scheduled monitoring](#scheduled-monitoring)
- [What is checked](#what-is-checked)
- [Application-specific configuration](#application-specific-configuration)
- [Package updates and CVEs](#package-updates-and-cves)
- [Email notifications and logs](#email-notifications-and-logs)
- [Updating security-check](#updating-security-check)
- [Security model and limitations](#security-model-and-limitations)
- [Testing and support](#testing-and-support)

## Getting started

### Requirements

- A trusted Debian-family Linux system with Perl, Bash, GNU coreutils and findutils,
  journalctl, dpkg and APT. Use the full `perl` package for the core modules
  including `IO::Uncompress::Unzip`, `IO::Uncompress::Gunzip` and `JSON::PP`.
  Install cron for scheduled scans.
- Root privileges for installation and scanning.
- A local sendmail-compatible mail transfer agent if email alerts are wanted.
- Optional distribution-specific tools for vulnerability reporting.

The isolated functional tests were originally run in a Debian 13 environment.
Ubuntu and Linux Mint compatibility is based on the interfaces used by the
scripts. See [test results](TEST-RESULTS.md) for the actual test coverage.

If you suspect that the host has already been compromised, read
[Security model and limitations](#security-model-and-limitations) before
installing or running the tool.

### 1. Install

Clone the repository as an ordinary user and inspect the source before running
it with elevated privileges. Use a reviewed release or commit for production
systems.

```bash
git clone https://github.com/hdijkema/security-check.git
cd security-check
less security-check.sh
less install.pl SecurityCheckRelease.pm

sudo apt install cron perl bash coreutils findutils grep sed gawk diffutils util-linux iproute2 logrotate
sudo ./install.pl
```

The installer checks for `HTML::Entities` and installs `libhtml-parser-perl`
through APT if missing. The HTML renderer uses this module to escape data
such as filenames and log entries. Plain-text operation still works without
the module. To install just this dependency, run `sudo ./install.pl --html-deps`.

The installer creates the necessary directories, copies the scanner and
configuration wizard, and installs the logrotate configuration. It leaves
your crontab unchanged.
The installer refuses to overwrite an existing installation. For an
existing installation, use the [update procedure](#updating-security-check).

### 2. Discover and configure the system

Run the interactive configuration wizard. It automatically inventories the
local system and suggests web roots, application files, upload directories,
log locations and service accounts.

```bash
sudo security-check-configure --output /etc/security-check/security-new.ini
sudo less /etc/security-check/security-new.ini
sudo security-check.sh --check-config /etc/security-check/security-new.ini
```

Press Enter at the question about advanced settings to accept the suggested
configuration. You can then optionally enter an email address. Choose
`yes` to customize the settings interactively.

After reviewing the generated configuration, install it as the active
configuration.

```bash
sudo install -o root -g root -m 0600 \
  /etc/security-check/security-new.ini \
  /etc/security-check/security.ini
```

Choose a different output filename if the proposed file already exists. The
wizard only creates new files.

### 3. Run the initial checks

```bash
sudo security-check.sh --quick
sudo security-check.sh --full
```

Before a baseline has been approved, both commands report a missing baseline
and exit with status 2. Their heuristic checks still run. Investigate the
results, verify the host independently and follow the
[baseline approval procedure](#creating-a-trusted-baseline).

### 4. Schedule scans with cron

Follow the [cron instructions](INSTALL.md#4-schedule-scans-with-cron)
before creating the baseline so it includes the root crontab.

### 5. Establish a baseline

Follow the [baseline approval procedure](#creating-a-trusted-baseline) to
create a candidate inventory, verify its contents and approve its exact digest.

## Configuration

The active configuration is stored in `/etc/security-check/security.ini`.
The scanner reads INI data without executing commands or expanding environment
variables. Keep the active file root-owned with mode `0600`.

Use the wizard to generate a proposal or edit the existing configuration
directly.

```bash
sudoedit /etc/security-check/security.ini
```

The [example configuration](security.ini) documents the available settings.
For complete defaults, see [security-check.sh](security-check.sh). Start the
file with one `[security-check]` section. All examples below belong in that
section. Setting names are case-sensitive. Use `0` or `1` for switches.
Place comments beginning with `#` or `;` on separate lines.

- Repeat a list key with `=` to replace its defaults, one entry per line.
- Use `+=` instead to extend the defaults. Do not mix both forms for one key.
- Leave a list value empty to clear it. Omit a key to keep its defaults.
- Spaces inside values are literal. Use double quotes to preserve leading
  or trailing spaces. Inside quotes, use `\"`, `\\` and `\xHH` for a quote,
  a backslash and a hexadecimal byte respectively.

Run `security-check.sh --check-config FILE` to validate settings without
scanning. The active file's ownership and permissions are checked at scan time.

### Automatic discovery

The wizard normally starts with local, read-only discovery. From the source
directory, run `./configure.sh` instead of the installed
`security-check-configure` command.

| Wizard option | Behavior |
|---|---|
| `--output FILE` | Required destination for the proposed configuration |
| `--discover` | Include locally discovered values (the interactive default) |
| `--no-discover` | Skip discovery and configure manually |
| `--defaults` | Generate a template without questions |
| `--discover --defaults` | Generate discovered settings without questions |
| `--help` | Display usage information |

Discovery checks literal `DocumentRoot` directives in Apache configuration and
`root` directives in nginx configuration. It examines the standard files and
enabled configuration directories under `/etc/apache2` and `/etc/nginx`,
including Apache's alternative `/etc/apache/sites_enabled` location.

It also looks for websites under `/var/www`, `/srv/www`, `/opt/www` and
`/data/www`, as well as common default document roots. Explicitly configured
document roots take priority over overlapping directory guesses. Symlinked
document roots are resolved to their existing targets. Common upload
directories, Apache logs, Gitea installations and web/PHP service accounts are
also suggested.

Review both the configured document roots and additional directory suggestions.
Discovery uses a simple static parser, so custom includes, variable
expansions, aliases, containers and unusual site layouts may need manual
configuration. Common directories may contain inactive sites. Automatic log
discovery currently targets Apache logs.

The wizard leaves SSH and remote peer allowlists, exclusions and immutable
code roots for the administrator to configure.

### Which paths should I include?

The defaults already cover critical system configuration and scheduled tasks,
SSH keys, `/etc/apache2`, `/etc/php`, `/usr/local` and `/boot`. Add
application-specific files when needed.

| Setting | What to configure |
|---|---|
| `APP_PATHS` | Application binaries, source code and stable configuration for full integrity checks |
| `QUICK_APP_PATHS` | Critical custom paths that should also be checked every 15 minutes |
| `WEB_CONFIG_PATHS` | Web server and runtime configuration included in quick checks |
| `WEB_ROOTS` | Actual website directories for integrity and PHP pattern checks |
| `WEB_CODE_ROOTS` | Code directories expected to be read-only for web service accounts |
| `WEB_SERVICE_USERS` | The actual web server and PHP runtime accounts |
| `UPLOAD_ROOTS` | Directories containing user-uploaded files |
| `SUID_ROOTS` | Filesystems to inspect for SUID and SGID files |
| `VOLATILE_PATHS` | Monitored directories where ordinary runtime changes are informational |
| `EXCLUDE_PATHS` | Explicit exclusions from integrity and applicable web scans |
| `UPLOAD_EXCLUDE_PATHS` | Exclusions specific to upload scanning |

For example, an application installed outside the standard system paths may
need these additions.

```ini
APP_PATHS+=/opt/example-app
QUICK_APP_PATHS+=/opt/example-app/config
```

Prefer stable application code and configuration over entire databases,
repository stores, caches or frequently changing data trees. Missing manifest
paths are recorded as `MISSING`. A missing configured web or upload directory
produces a scan error.

Paths must be absolute. Ordinary scan roots cannot be `/`. File traversal
stays within each configured root's filesystem, so separately mounted
directories need their own entries. For example, include an additional
filesystem in the SUID inventory with `SUID_ROOTS+=/data` if appropriate.

Exclusion patterns use GNU find's `-path` glob syntax. Excluding a directory
itself prunes its entire subtree during manifest and PHP scans. The dedicated
upload scan uses its own exclusions. Temporary-file checks match exclusions
against the discovered file paths. SUID/SGID scanning is independent of these
exclusions. Keep exclusions narrow because they reduce coverage.

## Creating a trusted baseline

A baseline is a saved inventory of expected files, accounts and listening
ports. Future scans compare their observations against that inventory.

Create a candidate only after establishing that the host and its configuration
are trustworthy.

For a host you have already verified, create and approve a complete inventory
in one operation.

```bash
sudo security-check.sh --make-baseline
# Explicit unattended approval on an independently verified host
sudo security-check.sh --make-baseline --yes
```

The interactive command requires typing `ACCEPT`. Both variants stop if the
candidate inventory is incomplete or its configuration changes. They use the
same full inventory and digest checks as the separate candidate and approval
commands. The previous candidate remains available and its ID and digest are
retained in `/var/lib/security-check/previous` for recovery. Restoring a
candidate requires the corresponding trusted configuration.

For an independently reviewed candidate, use the separate commands below.

```bash
sudo security-check.sh --candidate
```

Record the candidate ID and SHA-256 digest printed by the command. Inspect the
candidate using the actual ID.

```bash
sudo security-check.sh --review CANDIDATE_ID | less
```

The first review displays the manifest inventory. Subsequent reviews show
differences from the currently approved baseline. Compare the inventory with
known-good configuration management, trusted software and backups from a
verified clean period.

Keep an independent copy of the candidate and approval digest on a separate,
secured administration host. The candidate bundle is stored under
`/var/lib/security-check/candidates/CANDIDATE_ID/`. To verify its digest from
inside the copied candidate directory, use the following exact file order.

```bash
sha256sum host config.sha256 quick.tsv ports.tsv accounts.tsv full.tsv privileged.tsv | sha256sum
```

Once you have independently verified the candidate, approve its exact digest.

```bash
sudo security-check.sh --approve CANDIDATE_ID REVIEWED_SHA256
sudo security-check.sh --status
sudo security-check.sh --quick
sudo security-check.sh --full
```

Replace the two placeholders with the reviewed ID and digest. Approval checks
the candidate's digest, machine identity and configuration hash before
atomically changing the active baseline reference.

Candidates are retained until the administrator removes them. There is no
automatic approval or baseline retention policy. The candidate format is
bound to the host's `/etc/machine-id` and the configuration used to create it.

## Reviewing groups of findings

Run a full scan after installing or updating. A completed scan with
warnings (exit 1) is suitable for review. Resolve scan errors (exit 2)
first. A quick scan never replaces the full review inventory.

```bash
sudo security-check.sh --full
sudo security-check.sh --review-findings
```

Choose the number beside a group, for example
`Extensions / /data/www/crm/data/upload/extensions`. Check the file count,
detection rules and example against your deployment records. The group can
include potential webshells in installer scripts and archive members. Verify
the source and contents of those packages before accepting the group.

| Key | Action |
|---|---|
| `R` (group menu) | Select all pending file findings in a directory and every subdirectory, across review groups |
| `F` (selection menu) | Narrow the selection to an individual file |
| `L` | List items and optionally narrow the selection to one extension, file or source package |
| `D` | Inspect individual findings, including available file hashes and permissions |
| `A` | Accept exact matches without expiry in any review group |
| `T` | Accept the selected risks for 1 to 30 days |
| `V` | Review a profile for future matching runtime entries, when available |
| `B` / `S` | Return to the group list or skip this group for this session |
| `Q` | Quit while retaining confirmed decisions |

Type `ACCEPT` to confirm the displayed selection. One confirmation records
the selected decisions and prints a batch ID. For `A` and `T` each approval
covers one exact finding. The scanner rechecks file evidence before saving
the batch. If a file, configuration or full inventory changed during review,
run a fresh full scan and restart review. Scheduled scans can run while you
read the menu.

- Upload approvals include the exact path, SHA-256, mode, owner, group and
  detection message. Archive members are bound to the outer file. New
  content, permissions, names or detections require review. The scanner
  reads the entire flagged file to obtain its hash, including files that
  exceed the archive inspection limit.
- SSH decisions apply to the exact user, address and trust classification.
  The number of logins may change. For incomplete archive inspections,
  accepting the finding acknowledges the remaining uncertainty.
- CVEs are grouped by priority and origin. Vendor coverage is reviewed
  separately. A change in the package version, candidate, origin, urgency,
  patch status or KEV status triggers review again.
  Acceptance never marks a vulnerability as fixed.
- Integrity groups cover changes to the scanner settings and entries in
  the quick and full file manifests. Use `D` to compare earlier and current
  evidence. Check each path against a trusted deployment or maintenance
  record before accepting it. Exact decisions include the baseline identity,
  path, operation, recorded metadata and applicable hashes. They stop matching
  after a baseline replacement. Full diffs still include accepted changes.
- Package verification groups cover individual changed and missing paths
  reported by `dpkg -V`. A changed file must still match its reviewed contents
  and metadata. A missing file must still be absent. Unrecognized output
  and verification errors cannot be accepted.
- Changes to accounts, listening ports and the separate SUID/SGID inventory
  still require the [baseline procedure](#creating-a-trusted-baseline).
  Apache activity, upload symlink warnings and scanner errors remain visible.

### Runtime profiles

For recurring generated files, select an integrity group and press `V`
when offered. The scanner shows each proposed scope, entry type, mode,
owner and group. Confirm only if the application is expected to generate
these entries. Even after narrowing the selection with `L`, a profile
covers **future matching paths** throughout the displayed scope. Other
findings in the group stay pending. Profiles have no time limit and can
be revoked with the same commands as exact approvals.

- Under `data/cache/application`, eligible PHP files are named
  `cronLastRunTime.php` or have a 12–64 hexadecimal character stem. They
  must fit within 1 MiB and contain a single return of literal data, such
  as a timestamp or an array. The scanner parses this limited syntax
  without executing PHP. Function calls and additional statements fail
  the profile check.
- Under `tmp/assets`, eligible directories have names of 8–64 hexadecimal
  characters. The profile does not approve their contents. Review scripts,
  stylesheets and other files separately as needed.
- Neither profile matches symlinks, world-writable entries, special permission
  bits or changes in recorded permissions or ownership. Executable PHP files
  cannot match. Profiles apply only to integrity reporting and the baseline
  against which they were reviewed.

### Checking and revoking decisions

Run another full scan to refresh the reports. Exact accepted matches remain
in the audit log and no longer contribute to the warning count. The console,
email and HTML reports count pending, accepted and expired findings seen
during that scan. Expired matches count as pending. The same stored approval
can match again if a previous exact file version returns before expiry.

```bash
sudo security-check.sh --list-accepted
sudo security-check.sh --list-accepted BATCH_ID
sudo security-check.sh --revoke BATCH_ID
```

Replace `BATCH_ID` with the printed ID. To revoke one finding, use its full
finding ID from the batch details instead. Existing temporary decisions
retain their expiry. To change one to an indefinite acceptance, revoke it,
run a full scan and select `A` during review.

Decisions and review inventory are stored in the private state directory
as `accepted.json` and `findings.json`. Acceptance and revocation
are logged in `audit.log`. Neither command changes the approved baseline,
the scanned files or the configuration.

## Running checks and reading results

| Command | Purpose |
|---|---|
| `security-check.sh --quick` | Run the frequent security checks |
| `security-check.sh --full` | Run all enabled checks |
| `security-check.sh --candidate` | Create a full candidate inventory |
| `security-check.sh --make-baseline [--yes]` | Create and explicitly approve a complete baseline on a trusted host |
| `security-check.sh --review ID` | Inspect a candidate or its differences |
| `security-check.sh --approve ID SHA256` | Approve the reviewed candidate |
| `security-check.sh --review-findings` | Review findings from the latest full scan in groups |
| `security-check.sh --list-accepted [ID]` | List batches or inspect specific decisions |
| `security-check.sh --revoke ID` | Revoke a batch or individual decision |
| `security-check.sh --status` | Show the active baseline and available candidates |
| `security-check.sh --check-config FILE` | Validate INI settings without running a scan |
| `security-check.sh --help` | Show the command-line interface |

Only `--help` and `--check-config FILE` work without root. Quick and full
scans print totals, a short review checklist and grouped findings. Warning
counts include multiple checks on the same file. Extension folders show
distinct file and directory counts separately from the number of signals.
The checklist calls out SSH use of the web service account `www-data` even
from trusted addresses. This leaves the configured SSH severity unchanged. Critical alerts and errors
come first. Other sections show a limited number of examples and indicate
when additional groups are available. The private audit log contains the
full report, including individual paths, CVE details and unified diffs.

Each scan builds fresh inventories and compares their contents with the
approved baseline. Regenerating an inventory alone does not count as a
change. An unresolved difference can appear on every subsequent scan.
The summary groups added, removed and modified entries by directory,
showing up to three filenames per action. A rename counts as a removal
and an addition. A modification can affect content, ownership or mode.

Ordinary log and cache files under `data/cache/`, `data/logs/`, `tmp/assets/`,
`/var/cache/` and `/var/log/` can produce `INFO` when only their contents
change or they appear or disappear. This applies to simple data filenames
and recognized log, data and static asset suffixes. The scanner checks the
first 64 KiB of present files for script and executable signatures. Changes
to permissions or ownership, symlinks, configuration and script files still
require review. New executable files in temporary, runtime or upload paths
and changes to the privileged inventory get priority under **Inspect first**.
Every change remains in the diff and candidate review.

### Volatile application data

To reduce routine cache alerts without excluding files from integrity checks,
add one literal absolute directory per line. This setting is empty by default.

```ini
VOLATILE_PATHS=/data/www/sysadm/data/cache
VOLATILE_PATHS=/data/www/crm/data/cache
VOLATILE_PATHS=/data/www/survey/tmp/assets
```

Choose only directories already covered by a file manifest. This setting
does not add scan roots or override `EXCLUDE_PATHS`. Remove overlapping
exclusions if you want these files monitored. Wildcards, the filesystem
root and parent-directory references are rejected.

Within these directories the scanner also recognizes ordinary `.repo`
files with simple names and hexadecimal cache or asset subdirectories.
Before downgrading a present data file to `INFO`, it reads the entire file,
checks its hash against the current inventory, checks for executable
signatures at the start and looks for PHP tags throughout. This extra read
can increase scan time for large changed files. For PHP under
`data/cache/application`, only the restricted data-only files described in
[Runtime profiles](#runtime-profiles) qualify. Configuration files,
symlinks, executable files, unsafe permissions and metadata changes
remain subject to review. Upload scanning is independent.

### Comparing scans

The latest comparison for each mode also has a separate root-only diff.
A clean comparison replaces the corresponding file with an empty diff.
Check the scan for comparison errors before relying on these files.

```bash
sudo less /var/lib/security-check/latest-quick.diff
sudo less /var/lib/security-check/latest-full.diff
```

Candidate review still shows the complete differences. A scan never approves
changes or modifies the baseline.

| Exit status | Meaning |
|---|---|
| `0` | The requested command completed successfully, or a scan reported no findings |
| `1` | The scan completed with warnings that require review |
| `2` | An error or incomplete check, including an invalid or missing baseline |
| `75` | The operation was skipped because another scan or update holds the lock |

A successful `--review` returns 0 even when differences are present.

Investigate unexpected findings in context. A change to an SSH key, a new
listening port, a script in an upload directory or a changed package file
deserves attention. Planned software updates and normal application activity
can also generate warnings.

### Planned maintenance and baseline changes

Run a check before maintenance, apply the intended changes, and run another
check afterwards. Compare the reported differences with the changes you
expected. Create and approve a new candidate only after verifying them. Keep
the previous approved baseline and its digest separately.

Configuration changes also affect the approved scope. Review the new scope and
create a new candidate after verifying the host. A damaged or modified
baseline needs investigation and recovery from an independently trusted copy.

## Scheduled monitoring

Use [root's crontab](INSTALL.md#4-schedule-scans-with-cron) to run a quick
scan every 15 minutes and a full scan at 03:07 local time. Cron skips jobs
while the computer is off. The example commands lower CPU and I/O priority
and set time limits of 45 minutes for quick scans and 6 hours for full scans.

Scans and updates share a lock. Quick scans skip immediately if the lock is
held. Full scans wait up to 15 minutes. Check the private audit log for
completed scans. Investigate missing reports and unexpected gaps.

## What is checked

| Check | Quick | Full |
|---|---|---|
| Accounts, groups, unexpected UID 0 accounts | Yes | Yes |
| Critical file hashes and metadata, SSH keys, sudo and PAM configuration | Yes | Yes |
| Cron, local systemd units, startup and persistence paths | Yes | Yes |
| Listening TCP and UDP endpoints | Yes | Yes |
| Optional established TCP peer allowlist | Yes | Yes |
| Processes running from temporary directories, memfd or deleted executables | Yes | Yes |
| Executable files in temporary directories | Yes | Yes |
| SSH and Gitea journal entries | Last 20 min | Last 25 h |
| Apache and Gitea text logs | Last 2,000 lines | Last 2,000 lines |
| Apache/PHP configuration and custom quick paths | Yes | Yes |
| Upload directory checks | Recent files and all symlinks | All files |
| Extended system and application file integrity | | Yes |
| SUID/SGID inventory | | Yes |
| PHP webshell pattern checks | | Yes |
| Web application code write permissions | | Yes |
| Local package verification (`dpkg -V`) | | Yes |
| Pending APT updates, index age and reboot marker | | Yes |
| Optional distribution vulnerability report | | Yes |

The time windows and limits shown are the defaults. Optional checks require
the corresponding configuration or backend.

### File integrity

Manifests store escaped paths, file types, permission modes, numeric owner
and group IDs, SHA-256 hashes of regular files and hashes of symlink targets.
They omit file contents, password hashes and directory modification times.
Files that change during hashing can cause an incomplete snapshot. File
creation, deletion and modification appear in the baseline diff.

The SUID/SGID check records paths and metadata on each configured filesystem.
The contents of those files are hashed when they also fall within an
integrity manifest root. During this check only, `find -xdev` may report
permission denied for a desktop mount at `.cache/doc` (`fuse.portal`) or
`.cache/gvfs` (`fuse.gvfsd-fuse`). The scanner records these as informational
when the exact mount and ID are present before and after the search and no
other error occurred. Ordinary directories with the same names remain
covered. Other search failures block candidate creation and include the
exit code and diagnostic text.

### Accounts, SSH and network activity

List trusted SSH source addresses or networks, one per line.

```ini
ALLOWED_SSH_IPS=192.0.2.10
ALLOWED_SSH_IPS=198.51.100.0/25
ALLOWED_SSH_IPS=2001:db8:1234::/48
```

Accepted SSH logins are grouped by user and address with a count. Trusted
sources produce `INFO`, including for root. Every other source produces
`WARN`. **An empty list warns on all accepted logins.** CIDR applies only
to SSH. The outbound peer list still uses exact addresses.

Failed-login detection counts journal messages, with a default
threshold of 20 over the configured lookback window. Check that the configured
`SSH_UNITS` actually contain authentication messages on your system.

An optional established TCP peer check can be enabled once you know which
peers are expected.

```ini
CHECK_OUTBOUND=1
OUTBOUND_MODE=likely-outbound
ALLOWED_REMOTE_IPS=192.0.2.10
ALLOWED_REMOTE_IPS=2001:db8::10
```

Use exact numeric IP addresses. The `all` mode includes incoming connections.
The `likely-outbound` mode skips connections whose local port also appears in
the listening inventory. This classification is a heuristic based on a
socket snapshot. An empty peer allowlist flags all non-loopback peers within the
selected mode. Review process and socket information when investigating.

```bash
sudo ss -lntup
sudo ss -ntp state established
ps -eo user,pid,ppid,comm
```

## Application-specific configuration

All paths below are examples. Substitute the actual directories, accounts and
log files used by your applications.

### Web servers and PHP applications

```ini
WEB_ROOTS=/data/www/example/public
QUICK_APP_PATHS+=/data/www/example/config
WEB_CODE_ROOTS=/data/www/example/src
WEB_CODE_ROOTS=/data/www/example/vendor
WEB_SERVICE_USERS=www-data
UPLOAD_ROOTS=/data/www/example/public/uploads

APACHE_LOG_DIRS=/data/log/apache2
APACHE_LOGS=/var/log/apache2/example-access.log
```

With `APACHE_AUTO_LOGS=1` (the default), security-check discovers active log
files in `/var/log/apache2`. Add custom log directories and individual log
files where necessary. Discovery recognizes common log filenames and excludes
usual rotated or compressed logs. The scan inspects the last
`LOG_TAIL_LINES` lines of each selected log.

The scanner also examines trusted virtual-host configuration files in
`/etc/apache2/sites-enabled` and additional `APACHE_VHOST_DIRS`. It reports
explicit log paths outside its coverage. Set `APACHE_DEFAULT_LOG_DIR` to
match the actual Apache log directory when using `${APACHE_LOG_DIR}` paths.
Relative paths, piped logs, arbitrary variables and custom includes need
manual review.

For Apache common/combined access logs the Web activity section groups
probe patterns by log and response status. Counts cover the last
`LOG_TAIL_LINES` lines per log. Successive scans may include the same requests.

| Response to a suspicious request | Report |
|---|---|
| 400, 403, 404 | Informational count of rejected requests |
| 3xx | Informational count, reported separately from rejections |
| 2xx | Warning to check what the server returned |
| 5xx | Warning even for a single suspicious request |
| Other | Warning for review |

A 2xx response alone does not prove exploitation. The audit log retains up
to three examples per group with the method, matched fragment and status.
The report omits full URLs and query values. A separate warning appears
when the count rises by at least 50 and reaches at least three times the
previous count for the same log path and tail length. The first observation
establishes the comparison count. Log rotation can affect this comparison.
The general `APACHE_5XX_THRESHOLD` (default 50) still covers all requests.
See the [Apache log documentation](https://httpd.apache.org/docs/current/en/logs.html#virtualhost).

The daily PHP scan looks for suspicious use of dynamic execution, request
parameters and obfuscation in PHP-like files. Files above `WEB_MAX_BYTES`
(default 2 MiB) are skipped and counted in the report.

### Upload directories and code permissions

Add application storage directories to `UPLOAD_ROOTS`, including EspoCRM
attachment directories. The scanner checks script-like names, server control
files such as `.htaccess` and `.user.ini`, executable permissions and symlinks.
It samples up to `UPLOAD_SAMPLE_BYTES` bytes at each end of regular files
(default 64 KiB per end). Content signatures identify extensionless files,
including OLE/CFB documents, PDFs, JPEG, PNG, GIF, WebP and TIFF images.
The scanner checks for embedded executables, plausible PHP syntax in binary
data, and missing end markers or trailing data in PDFs, JPEGs and PNGs.
A bare `<?=` inside binary data does not trigger a PHP warning. Format
recognition is heuristic and does not validate the entire document.

ZIP (including OOXML and ODF) and gzip entries are inspected in memory.
No files are extracted to disk. Each outer archive has limits of 8 MiB
input, 16 MiB total decompressed data, 256 entries, two archive layers and
three seconds. The scanner flags incomplete inspections, suspicious member
names and Office macro projects. Recognized RAR, 7z, bzip2, xz and tar
containers are reported as unsupported. These signature checks can miss
other formats, obfuscation and payloads between samples. The summary groups
incomplete inspections by upload root and reason, and repeated installer
findings by archive or directory. The audit log retains each occurrence.

For a reviewed installer, pin the exact file path and SHA-256 digest.
Verify the digest against a trusted release before adding an exception.
Replace the placeholder below with 64 lowercase hexadecimal characters.

```ini
# UPLOAD_VERIFIED=REVIEWED_SHA256 /srv/crm/upload/installer.zip
```

Repeat the setting for each file. Wildcards are rejected. For files up to
8 MiB a match downgrades ordinary PHP tag and script-name findings for the
file and its members to local information. A mismatch or oversized file
produces a warning. Symlinks, permissions, control files, suspicious code,
executables, archive limits and baseline checks remain active. Remove stale
exceptions and review new releases independently.

Quick checks sample files whose modification or change time falls within
`UPLOAD_LOOKBACK_MIN` (30 minutes by default). Symlinks are always reported.
Full checks inspect files of all ages. Set `UPLOAD_QUICK=0` if traversing a
large upload tree is too expensive for frequent scans.

If expected upload activity creates too many integrity differences, you can
exclude that specific upload directory from the baseline while keeping its
dedicated scan enabled.

```ini
EXCLUDE_PATHS+=/data/www/example/public/uploads
UPLOAD_ROOTS=/data/www/example/public/uploads
```

Use `UPLOAD_EXCLUDE_PATHS` only for intentional gaps in upload monitoring.

The daily immutable-code check reports regular files and directories that are
writable through ordinary Unix mode bits by a configured web service account
or everyone. Include only code that should be read-only during normal
operation. Applications may legitimately require writable cache, session and
data directories.

### Gitea

```ini
APP_PATHS+=/srv/gitea/gitea
APP_PATHS+=/srv/gitea/custom/conf
GITEA_UNITS=gitea.service
GITEA_LOGS=/srv/gitea/log/gitea.log
```

Verify the actual systemd unit and log configuration before enabling these paths.

```bash
systemctl cat gitea.service
systemctl status gitea.service
sudo journalctl -u gitea.service -n 50
```

Include custom executable code, hooks and templates where appropriate.
Gitea's database, access tokens, users and repository permissions require
separate application-level review.

## Package updates and CVEs

### Pending package updates

The full scan enables the APT check by default.

```ini
CHECK_UPDATES=1
APT_MAX_INDEX_AGE_HOURS=48
UPDATE_MAX_LINES=200
```

It simulates `apt-get -s dist-upgrade` using the existing local package
indexes and reports pending package actions, likely security or ESM updates,
proposed removals and a reboot requirement marker when present.

The index age is estimated from local APT list file timestamps. Empty or stale
indexes are reported. Repository classification is based on simulation output
and may be incomplete. Maintain current package indexes and apply appropriate
security updates through your normal maintenance procedure.

### Optional vulnerability reporting

Enable this after installing and testing the appropriate distribution tool.

```ini
CHECK_CVE=1
CVE_BACKEND=auto
CVE_TIMEOUT=300
CVE_MAX_LINES=500
PHP_UPSTREAM_CHECK=0
# CVE_KEV_FILE=/etc/security-check/known_exploited_vulnerabilities.json
```

| Distribution | Automatic backend | Coverage |
|---|---|---|
| Debian | `debsecan` | Known vulnerabilities in installed distribution packages |
| Ubuntu | `pro security-status` | Missing security updates and security support coverage |
| Linux Mint and other derivatives | No automatic backend | Use a validated distribution-specific vulnerability tool |

On Debian, install `debsecan` separately if needed.

```bash
sudo apt install debsecan
```

On Debian, full scans group `debsecan --format detail` results by identifier
and source package. Each group lists installed binaries, versions, APT
candidates, urgency, suite fix availability and known branch fixes.
The scanner matches exact version rows in `apt-cache policy` against APT
release metadata. This estimates origin from local indexes. Ambiguous or
missing origins remain unknown. Keep APT indexes current separately.

| Status | Meaning |
|---|---|
| `VULNERABLE` | The Debian backend reports exposure for an installed build traced to the selected release. |
| `UNVERIFIED` | Vendor, origin or fix evidence is insufficient. Check vendor advisories and local package history. |
| `FIXED` | A previous finding disappeared and remaining affected binaries match explicit Debian branch fixes from the previous report. |

Patch availability is a separate field. `patch=UPDATE` means the suite has
a fix and a different Debian candidate matches a listed branch fix for at
least one affected binary. Review all binaries before updating. Otherwise
the scanner reports `patch=unconfirmed`, or `patch=installed` for a verified
resolution. The UPDATE, high urgency and KEV counts overlap status counts.

A higher version alone never confirms a fix. Sury PHP, MariaDB vendor builds
and other third-party packages need their own advisory review. A coverage
warning lists detected third-party sources even if Debian reports no CVEs
for them. This scanner does not fetch vendor advisories.

#### Sury PHP on Debian

With `CHECK_CVE=1`, a full Debian scan groups Sury PHP builds by source
branch under **PHP packages**. Check the installed version, local APT
candidate and outstanding versus accepted CVEs. A newer Sury candidate
(`APT=update-available`) means a package upgrade is available. It does
not establish which CVEs it fixes. A candidate from another repository
is shown separately. Review updates and end-of-life warnings with
`security-check.sh --review-findings`.

The built-in [PHP support dates](https://www.php.net/supported-versions.php)
and [end-of-life information](https://www.php.net/eol.php) cover upstream
PHP through 8.6. For `upstream=EOL`, check whether your vendor still
provides security backports or plan a migration.

Optionally set `PHP_UPSTREAM_CHECK=1` in `/etc/security-check/security.ini`.
This requires Perl HTTPS support (`libio-socket-ssl-perl` and
`ca-certificates` on Debian). Each full scan requests the public
[PHP 7](https://www.php.net/ChangeLog-7.php) or
[PHP 8](https://www.php.net/ChangeLog-8.php) changelog once per installed
Sury major version. No package list or CVE IDs are sent. The scan reports
an error if it cannot read the relevant branch.

`php.net-matches` counts tracked CVEs mentioned on that branch, including
accepted ones. See `php.net-releases` in the audit log for the releases
that mention a CVE. A match can reopen a previously accepted finding.
This supplements the Debian inventory without discovering additional CVEs.
Missing references, higher versions and upstream releases cannot establish
the patch status of a Sury build. Check the vendor changelog separately.

Optionally supply a local CISA Known Exploited Vulnerabilities JSON catalog
with a `vulnerabilities` array of `cveID` records. Keep it current separately,
root-owned and protected against group and other writes. Without a catalog,
KEV status is unknown. An invalid configured catalog produces an error.

Full scans compare findings with the last successful Debian inventory in
`/var/lib/security-check/cve-<suite>.json`, separate from approved baselines.
The first scan records an initial inventory. Later scans count new, changed,
unchanged and resolved findings, identifying package removal separately. Disappearing
entries without fix evidence remain unverified while the package is installed.
Known exploited, actionable, high-urgency and changed findings take priority.
Individual CVE identifiers in HTML findings link to the Debian Security
Tracker. The text summary and interactive review show the URL. No lookup is
performed when generating links. Check the release and source package on
the tracker. A package match does not establish that the affected feature
is enabled or reachable on this host.

In distribution-only mode (`CHECK_PREVENTIVE=0`), the summary shows up to
12 priority rows, or fewer if `CVE_MAX_LINES` is
lower. The same budget covers active and resolved findings. Additional KEV
findings are grouped by source. Totals include all unverified findings.
The private `audit.log` retains individual entries regardless of display limits.

Ubuntu uses the Ubuntu Pro Client (`pro`) for package security status, which
may omit individual CVE identifiers. The optional backends may need current
external security metadata.

See the [Debian debsecan manual](https://manpages.debian.org/bookworm/debsecan/debsecan.1.en.html)
and the [Ubuntu Pro command reference](https://ubuntu.com/pro-client/docs/en/docs/references/commands/).

### Preventive monitoring of exposed applications

Preventive mode focuses full scans on critical network exploits affecting the
configured environment. The default `CHECK_PREVENTIVE=auto` enables it when
`CHECK_CVE=1` or vulnerability components are configured. Use `1` to enable
it explicitly or `0` to retain the distribution-only reporting behavior.
Keep `CHECK_CVE=1` on supported distributions for suite-aware package coverage.

```ini
CHECK_PREVENTIVE=1
CHECK_CVE=1
VULNERABILITY_COMPONENTS=nextcloud|/srv/www/nextcloud|auto|upstream|auto|unknown|auto
VULNERABILITY_COMPONENTS=apache|apache2|auto|distribution|auto|unknown|unknown
```

Each repeated `VULNERABILITY_COMPONENTS` entry contains seven fields.

| Field | Values |
|---|---|
| Product | `gitea`, `nextcloud`, `espocrm`, `limesurvey`, `wordpress`, `apache`, `php`, `mariadb` or `github:owner/repository` |
| Installation | Absolute application path or exact dpkg binary package name |
| Version | `auto` or the verified installed version |
| Origin | `upstream`, `distribution`, `external`, `unknown` |
| Exposure | `auto`, `public`, `private`, `unknown` |
| Authentication | `none`, `required`, `unknown` |
| Support end | `auto`, `unknown` or a verified vendor date (YYYY-MM-DD) |

Version detection reads known Nextcloud, WordPress, EspoCRM and LimeSurvey
version metadata as text, uses dpkg for package names, and can read Gitea
Go build metadata if the Go tool is installed. It never executes application
code. Verify versions that cannot be detected and set them explicitly.
Known applications in configured application/web roots and enabled web-server
document roots are also discovered. Installed Apache, PHP-FPM, MariaDB and
Gitea packages with relevant listener evidence are inventoried.

Automatic exposure combines non-loopback TCP listeners from `ss`, literal
Apache/nginx document roots and declared web ports. Custom ports are included
when declared in the inspected configuration. The result
`possible-public` signals a potentially reachable service. Firewall rules,
reverse proxies, NAT, cloud security groups and external reachability require
independent verification. Override with `public` or `private` when known.
Authentication and package origin are explicit configuration decisions.

The scanner uses the existing distribution package checks, version queries
to [OSV](https://google.github.io/osv.dev/post-v1-query/), publicly published
vendor repository advisories via [GitHub](https://docs.github.com/en/rest/security-advisories/repository-advisories),
the [CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog),
[FIRST EPSS](https://api.first.org/epss/) and community lifecycle data from
[endoflife.date](https://endoflife.date/docs/api/v1/). Automatic upstream
support dates are used for upstream applications and application trees with
unknown origin; verify the latter against the actual vendor's support policy.
Distribution and third-party package backports need confirmation from the
applicable package vendor. Application version queries send public product
identifiers and versions to the advisory services, and EPSS queries send CVE
identifiers.

Priority is based on affected version, CVSS network attack vector, critical
severity (including CVSS 3 base vectors), required privileges, user
interaction, exposure, KEV and EPSS. `URGENT` highlights critical
unauthenticated network exposures or known exploitation of exposed network
vulnerabilities. `HIGH` includes other critical network cases and exposed
end-of-support releases. `MEDIUM`, `LOW` and `UNKNOWN` remain in the
local report. EPSS ranks otherwise comparable priority findings. A possible
public exposure or an external package match is a reason to verify
applicability promptly.

The concise report selects up to eight urgent/high exposed actions, including
component, installed version, advisory, remediation and source. Summary mail
includes up to three priority actions. Detailed records and uncertainty
about source coverage are kept in the private audit log. Urgent findings are
repeated even when mail deduplication is enabled, and previous urgent findings
are retained when advisory coverage for the same component becomes incomplete.
Full mail attachments omit the detailed preventive and package CVE inventory.

An empty result does not establish vendor coverage. Unknown versions, missing
or stale KEV/EPSS/support information, unsupported advisory ranges, source
failures and lookup limits are reported explicitly. OSV repository/tag and
GitHub advisory coverage varies by project, and this is not a complete vendor
advisory crawler. The scanner can evaluate common numeric GitHub advisory
ranges and uses OSV's affected-version queries. For unindexed software, verify
the vendor's security notices separately. CVE enrichment respects
`CVE_TIMEOUT`; a stale configured local KEV catalog requires refreshing
it or removing the override to use the online catalog. The online catalog has
an [official CISA GitHub mirror](https://github.com/cisagov/kev-data) as fallback.

Containers, vendored dependencies, installation-specific configuration and
software without reliable version metadata may require separate scanners.
For a priority finding, confirm reachability and the vendor's applicable fix,
apply the verified update through normal maintenance or restrict public
access until a fix is available.

## Email notifications and logs

Configure a single recipient in the active configuration.

```ini
MAIL_TO=admin@example.org
MAIL_ATTACH=0
MAIL_REPEAT=0
MAIL_MODE=summary
MAIL_FORMAT=text
MAIL_DAILY=0
```

A working local sendmail-compatible mail transfer agent (such as Postfix) is
required. An empty `MAIL_TO` disables email. With `MAIL_REPEAT=0`, unchanged
alerts are suppressed separately for quick and full scans until their
warning/error/diff content changes or the scan returns to a clear state.
Set `MAIL_REPEAT=1` to receive every alerting scan.

| `MAIL_MODE` | Message contents |
|---|---|
| `summary` | Status, counts, review checklist and local log path (default) |
| `findings` | Grouped console report with critical findings, errors and warning examples |
| `full` | Summary plus the current scan report as a text attachment |

Set `MAIL_DAILY=1` to also send the first clean full scan of each UTC day.
This uses existing scan schedules. Quick scans with no findings stay silent.
The configurator asks about attachments, HTML email and daily delivery.
`MAIL_FORMAT=html` sends both plain-text and HTML versions of the same
message. A mail client can choose the version it supports. The optional
attachment stays plain text.
The local mail transfer agent sets the sender address. If your relay requires
a specific sender, see [Configure Postfix sender rewriting](INSTALL.md#optional-postfix-sender-rewriting)
for a `sender_canonical_maps` example.

Email contains the hostname, scan mode, exit status and local report path.
By default, detailed results stay on the host. Set `MAIL_ATTACH=1` to attach
the current scan report as a `.txt` file in any mode. Earlier audit log
entries are excluded. Reports may contain sensitive data, so enable this
only for a trusted mailbox and mail route.

Mail acceptance by the local MTA does not guarantee delivery.

### HTML reports

Local reports and HTML email are independent and disabled by default.
For grouped HTML email and private local reports, edit the existing keys
in `/etc/security-check/security.ini`. Add missing keys once on upgrades.

```ini
MAIL_TO=admin@example.org
MAIL_FORMAT=html
MAIL_MODE=findings
MAIL_ATTACH=0
HTML_REPORT=1
HTML_REPORT_DIR=/var/log/security-check/reports
HTML_RETENTION_DAYS=30
```

Every quick or full scan writes its grouped English report, including clean
scans and scans whose email is suppressed. Open `latest-quick.html` or
`latest-full.html` in the report directory. Each page contains the scan status,
a review checklist when applicable and grouped findings. Pages are
self-contained and require no scripts, external stylesheets or web server.

Use a dedicated directory outside web roots and monitored trees. The scanner
creates the last component if missing. It must be root-owned with mode
`0700`. Reports use mode `0600`. Never publish them in a public directory.
Each scan also archives a timestamped HTML copy. During subsequent scans,
the scanner expires its own archives older than `HTML_RETENTION_DAYS`
(a positive integer) after verifying their names, generator marker and
content hashes. The latest reports and audit log are retained independently.
Disabling local reports stops both generation and expiry.

Validate your settings and run a scan before relying on scheduled delivery.

```bash
sudo security-check.sh --check-config /etc/security-check/security.ini
sudo security-check.sh --quick
sudo ls -l /var/log/security-check/reports/
```

### Installed files and logs

The installer uses the following locations.

| Location | Purpose |
|---|---|
| `/usr/local/sbin/security-check.sh` | Scanner |
| `/usr/local/sbin/security-check-configure` | Configuration wizard |
| `/etc/security-check/security.ini` | Active configuration |
| `/etc/logrotate.d/security-check` | Audit log rotation |
| `/var/lib/security-check/` | Private state, candidates and update backups |
| `/var/log/security-check/audit.log` | Scan results and approvals |

The following command displays the latest results.

```bash
sudo tail -n 100 /var/log/security-check/audit.log
```

The audit log is created on the first scan or approval. Logrotate rotates it
weekly, retaining 12 compressed rotations (with delayed compression). Keep the
root-owned state and log directories at mode `0700`. Reports contain sensitive metadata such as
accounts, paths, IP addresses and file hashes. Consider forwarding results to
an independent monitoring host and monitoring scan availability there.

## Updating security-check

Obtain and inspect the new source release or commit. Before upgrading,
preserve independent copies of the existing configuration, approved baseline
and program files, and ensure manual scans have finished.

Run the updater from the new source directory.

```bash
sudo ./update.pl --dry-run
sudo ./update.pl
```

The updater checks for the same HTML dependency as the installer. If it is
missing, `--dry-run` reports the package without installing it. A real update
runs APT before replacing program files, including a dependency check when
the release files already match. Program rollback does not undo APT changes.

The updater validates the source, release version and compatibility of the
existing configuration. It takes the scan lock and creates a private rollback
backup before replacing the scanner, configurator and logrotate configuration.
It preserves the active configuration, crontab, baselines, candidates and logs.
If the lock is busy, retry after the current scan or update finishes.
On failure the updater attempts to restore the previous program files.

Backups are retained under `/var/lib/security-check/update-backups/`.

| Option | Behavior |
|---|---|
| `--dry-run` | Validate and display the update plan |
| `--force` | Reinstall identical files or allow a downgrade |

At the same version, changed files are installed and identical files are
reported as up to date. Downgrades require `--force`. Check the audit log
and the next scheduled scan after updating.

Review new options in the supplied `security.ini` and merge the desired
settings into your active configuration. Run both scan modes and review any
scope or integrity differences before approving a replacement baseline.

## Security model and limitations

security-check is an observation and reporting tool. It reads host and
application information and writes its own private state, temporary files,
baselines, reports and optional notification state. System configuration,
application data, packages, processes and network access remain under the
administrator's control.

A trusted baseline is essential. Capturing the current state of a compromised
host can preserve malicious changes as expected state. An attacker with root
access can modify the scanner, its configuration, package metadata, baselines,
logs and notifications. Keep approved hashes and relevant logs independently
of the monitored host.

If a compromise is suspected, follow your incident response procedure first.
Preserve relevant evidence and use trusted external or offline inspection and
recovery methods where appropriate. Running scripts and installing software
on a potentially compromised system can change evidence.

The following limitations also affect coverage.

- File integrity checks omit ACLs, extended attributes, file capabilities and
  open handles. Symlinks are inventoried by their target hashes during scans.
  Filesystem changes during traversal can create inconsistent observations.
- Process and socket checks are point-in-time observations. Short-lived
  processes, interpreter-based payloads, in-memory malware and kernel rootkits
  may evade detection.
- SSH and application log checks depend on logging configuration and
  lookback limits. Rotated logs and older events may fall outside the scan.
- PHP and upload checks use heuristic patterns and bounded content scans.
  Obfuscation, unsupported languages and content beyond the scan limits may
  be missed. Legitimate files can trigger warnings.
- Code permission checks use ordinary Unix mode bits and configured accounts.
  ACLs, SELinux, AppArmor, container privileges and permissions of ancestors
  outside the selected root are outside this calculation.
- Package integrity checks use local dpkg metadata. Independent verification
  requires trusted distribution packages or other external evidence.
- `SCAN_TIMEOUT` limits individual traversal and selected package commands,
  rather than every hash operation. Large file trees increase runtime, CPU,
  I/O and report volume.

A scan with zero warnings establishes only that the enabled checks found no
reportable issues during that run. Use the tool alongside patch management,
secure configuration, backups, centralized logging and appropriate incident
response practices.

For more information on incident handling, see the
[CISA Cybersecurity Incident and Vulnerability Response Playbooks](https://www.cisa.gov/sites/default/files/2023-01/federal_government_cybersecurity_incident_and_vulnerability_response_playbooks_508c_5.pdf).

## Testing and support

The source includes an isolated functional test harness. Run it on a trusted
test system with user namespaces enabled or in a disposable test VM/container
with root privileges.

```bash
perl -c security-check.sh
perl -c configure.sh
./security-check.sh --check-config security.ini
perl -c install.pl
perl -c update.pl
bash -n test.sh
./test.sh
```

The tests use temporary fixtures and mock selected host-dependent checks.
See [TEST-RESULTS.md](TEST-RESULTS.md) for tested behavior and limitations.

For usage questions and reproducible non-security bugs, use the project's
[issue tracker](https://github.com/hdijkema/security-check/issues). Follow the
[security policy](SECURITY.md) for private vulnerability reporting.

Please use sanitized examples when sharing results. Production baselines,
logs and configuration can contain sensitive system information.

## License

This project is distributed under the [Apache License 2.0](LICENSE).
