# security-check

**A lightweight Linux security monitoring tool for system administrators.**

security-check monitors changes to important system files, accounts, listening
ports and application code. It also checks for suspicious processes, web
application activity and overdue updates, with optional distribution-specific
vulnerability reporting.

The tool is designed for Debian, Ubuntu and Linux Mint systems using Bash,
systemd and APT. It runs locally as root and can be scheduled with systemd
timers. Findings are reported in a private audit log and, optionally, by email.

The current version is **1.2.1**, licensed under the [Apache License 2.0](LICENSE).

## Contents

- [Getting started](#getting-started)
- [Configuration](#configuration)
- [Creating a trusted baseline](#creating-a-trusted-baseline)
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

- A trusted Debian-family Linux system with Bash, GNU coreutils and findutils,
  systemd, dpkg and APT.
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
less install.sh

sudo apt install bash coreutils findutils grep sed gawk diffutils util-linux iproute2 logrotate
sudo ./install.sh
```

The installer creates the necessary directories, copies the scanner and
configuration wizard, and installs the systemd units and logrotate
configuration. Enable the timers after configuring and approving a baseline.
The installer refuses to overwrite an existing installation. For an
existing installation, use the [update procedure](#updating-security-check).

### 2. Discover and configure the system

Run the interactive configuration wizard. It automatically inventories the
local system and suggests web roots, application files, upload directories,
log locations and service accounts.

```bash
sudo security-check-configure --output /etc/security-check/security-new.conf
sudo less /etc/security-check/security-new.conf
sudo bash -n /etc/security-check/security-new.conf
```

Press Enter at the question about advanced settings to accept the suggested
configuration. You can then optionally enter an email address. Choose
`yes` to customize the settings interactively.

After reviewing the generated configuration, install it as the active
configuration.

```bash
sudo install -o root -g root -m 0600 \
  /etc/security-check/security-new.conf \
  /etc/security-check/security.conf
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

### 4. Establish a baseline

Follow the [baseline approval procedure](#creating-a-trusted-baseline) to
create a candidate inventory, verify its contents and approve its exact digest.

### 5. Enable periodic checks

Once you have approved a trusted baseline, enable the timers.

```bash
sudo systemctl enable --now security-check-quick.timer security-check-full.timer
systemctl list-timers 'security-check-*'
```

The quick check runs every 15 minutes. The full check runs daily at approximately
03:07 local time.

## Configuration

The active configuration is stored in `/etc/security-check/security.conf`.
It is a Bash file executed by a root process. Keep it root-owned with mode
`0600` and restrict its contents to trusted code.

Use the wizard to generate a proposal or edit the existing configuration
directly.

```bash
sudoedit /etc/security-check/security.conf
```

The [example configuration](security.conf) documents the available settings.
For complete defaults, see [security-check.sh](security-check.sh). Arrays can
be assigned with `NAME=(...)` or extended with `NAME+=(...)`. Boolean
settings accept `0` to disable a check or `1` to enable it.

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
| `EXCLUDE_PATHS` | Explicit exclusions from integrity and applicable web scans |
| `UPLOAD_EXCLUDE_PATHS` | Exclusions specific to upload scanning |

For example, an application installed outside the standard system paths may
need these additions.

```bash
APP_PATHS+=(/opt/example-app)
QUICK_APP_PATHS+=(/opt/example-app/config)
```

Prefer stable application code and configuration over entire databases,
repository stores, caches or frequently changing data trees. Missing manifest
paths are recorded as `MISSING`. A missing configured web or upload directory
produces a scan error.

Paths must be absolute. Ordinary scan roots cannot be `/`. File traversal
stays within each configured root's filesystem, so separately mounted
directories need their own entries. For example, include an additional
filesystem in the SUID inventory with `SUID_ROOTS=(/ /data)` if appropriate.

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

## Running checks and reading results

| Command | Purpose |
|---|---|
| `security-check.sh --quick` | Run the frequent security checks |
| `security-check.sh --full` | Run all enabled checks |
| `security-check.sh --candidate` | Create a full candidate inventory |
| `security-check.sh --review ID` | Inspect a candidate or its differences |
| `security-check.sh --approve ID SHA256` | Approve the reviewed candidate |
| `security-check.sh --status` | Show the active baseline and available candidates |
| `security-check.sh --help` | Show the command-line interface |

All commands except `--help` require root. Checks print a report containing
`INFO`, `WARN` and `ERROR` messages followed by a summary.

| Exit status | Meaning |
|---|---|
| `0` | The requested command completed successfully, or a scan reported no findings |
| `1` | The scan completed with warnings that require review |
| `2` | An error or incomplete check, including an invalid or missing baseline |
| `75` | The operation was skipped because another scan holds the lock |

A successful `--review` returns 0 even when differences are present. Systemd
accepts exit statuses 1 and 75 for the scan services, so inspect their reports
as well as their service status.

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

The included systemd timers use the following schedule.

| Timer | Schedule | Random delay |
|---|---|---|
| `security-check-quick.timer` | Every 15 minutes | Up to 30 seconds |
| `security-check-full.timer` | Daily at 03:07 local time | Up to 5 minutes |

Persistent timers catch up on a missed calendar trigger after the system
returns online. The services use a shared lock to avoid overlapping scans.
Quick scans skip immediately if the lock is held, and full scans wait for up
to 15 minutes. The systemd time limits are 45 minutes for quick scans and
6 hours for full scans. Both run with reduced CPU and I/O priority.

Use these commands to inspect timers and run or inspect a service.

```bash
systemctl list-timers 'security-check-*'
sudo systemctl start security-check-quick.service
sudo journalctl -u security-check-quick.service -n 100 --no-pager
sudo journalctl -u security-check-full.service -n 100 --no-pager
```

To pause scheduled checks for maintenance, disable both timers and wait for
any active scan to finish.

```bash
sudo systemctl disable --now security-check-quick.timer security-check-full.timer
```

Re-enable the timers when maintenance is complete. Monitor missed or skipped
runs and service timeouts as part of normal operations.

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
integrity manifest root.

### Accounts, SSH and network activity

Successful root SSH logins are reported. With a non-empty
`ALLOWED_SSH_IPS` array, successful logins from other addresses also produce
warnings. Failed-login detection counts journal messages, with a default
threshold of 20 over the configured lookback window. Check that the configured
`SSH_UNITS` actually contain authentication messages on your system.

An optional established TCP peer check can be enabled once you know which
peers are expected.

```bash
CHECK_OUTBOUND=1
OUTBOUND_MODE=likely-outbound
ALLOWED_REMOTE_IPS=(192.0.2.10 2001:db8::10)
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

```bash
WEB_ROOTS=(/data/www/example/public)
QUICK_APP_PATHS+=(/data/www/example/config)
WEB_CODE_ROOTS=(/data/www/example/src /data/www/example/vendor)
WEB_SERVICE_USERS=(www-data)
UPLOAD_ROOTS=(/data/www/example/public/uploads)

APACHE_LOG_DIRS=(/data/log/apache2)
APACHE_LOGS=(/var/log/apache2/example-access.log)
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

Apache common/combined access-log formats enable additional reporting of
suspicious requests with a 2xx response and excessive 5xx responses. The
default 5xx threshold is 50 per log tail. These patterns indicate activity to
investigate and can also occur during legitimate requests or application
errors. See the [Apache log documentation](https://httpd.apache.org/docs/current/en/logs.html#virtualhost).

The daily PHP scan looks for suspicious use of dynamic execution, request
parameters and obfuscation in PHP-like files. Files above `WEB_MAX_BYTES`
(default 2 MiB) are skipped and counted in the report.

### Upload directories and code permissions

The upload scan checks for script-like names, server control files such as
`.htaccess` and `.user.ini`, executable permission bits, symlinks and PHP
opening tags in the first `UPLOAD_SAMPLE_BYTES` bytes of regular files
(default 64 KiB), including files with non-PHP extensions.

Quick checks sample files whose modification or change time falls within
`UPLOAD_LOOKBACK_MIN` (30 minutes by default). Symlinks are always reported.
Full checks inspect files of all ages. Set `UPLOAD_QUICK=0` if traversing a
large upload tree is too expensive for frequent scans.

If expected upload activity creates too many integrity differences, you can
exclude that specific upload directory from the baseline while keeping its
dedicated scan enabled.

```bash
EXCLUDE_PATHS+=('/data/www/example/public/uploads')
UPLOAD_ROOTS=(/data/www/example/public/uploads)
```

Use `UPLOAD_EXCLUDE_PATHS` only for intentional gaps in upload monitoring.

The daily immutable-code check reports regular files and directories that are
writable through ordinary Unix mode bits by a configured web service account
or everyone. Include only code that should be read-only during normal
operation. Applications may legitimately require writable cache, session and
data directories.

### Gitea

```bash
APP_PATHS+=(/srv/gitea/gitea /srv/gitea/custom/conf)
GITEA_UNITS=(gitea.service)
GITEA_LOGS=(/srv/gitea/log/gitea.log)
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

```bash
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

```bash
CHECK_CVE=1
CVE_BACKEND=auto
CVE_TIMEOUT=300
CVE_MAX_LINES=500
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

The Debian backend uses the release codename in `/etc/os-release`. Ubuntu
requires the Ubuntu Pro Client (`pro`). Distribution-aware tools account for
vendor-specific package versions and backported fixes. Ubuntu's backend
provides package security status, which may omit individual CVE identifiers.
The optional tools may need current external security metadata.

See the [Debian debsecan manual](https://manpages.debian.org/bookworm/debsecan/debsecan.1.en.html)
and the [Ubuntu Pro command reference](https://ubuntu.com/pro-client/docs/en/docs/references/commands/).

Package vulnerability coverage is limited to the supported distribution tools.
Containers, third-party binaries, vendored libraries and dependencies
installed through Composer, npm, pip, Go or Cargo require additional tools.

## Email notifications and logs

Configure a single recipient in the active configuration.

```bash
MAIL_TO=admin@example.org
MAIL_REPEAT=0
```

A working local sendmail-compatible mail transfer agent (such as Postfix) is
required. An empty `MAIL_TO` disables email. With `MAIL_REPEAT=0`, unchanged
alerts are suppressed separately for quick and full scans until their
warning/error/diff content changes or the scan returns to a clear state.
Set `MAIL_REPEAT=1` to receive every alerting scan.

Email contains the hostname, scan mode, exit status and local report path.
The detailed results stay in the private logs. Mail acceptance by the local
MTA does not guarantee delivery.

The installer uses the following locations.

| Location | Purpose |
|---|---|
| `/usr/local/sbin/security-check.sh` | Scanner |
| `/usr/local/sbin/security-check-configure` | Configuration wizard |
| `/etc/security-check/security.conf` | Active configuration |
| `/etc/systemd/system/security-check-{quick,full}.{service,timer}` | Scheduled scans |
| `/etc/logrotate.d/security-check` | Audit log rotation |
| `/var/lib/security-check/` | Private state, candidates and update backups |
| `/var/log/security-check/audit.log` | Scan results and approvals |

The following command displays the latest results.

```bash
sudo tail -n 100 /var/log/security-check/audit.log
```

The audit log is created on the first scan or approval. Logrotate rotates it
weekly, retaining 12 compressed rotations (with delayed compression). Systemd
also captures service output in the journal. Keep the root-owned state and log
directories at mode `0700`. Reports contain sensitive metadata such as
accounts, paths, IP addresses and file hashes. Consider forwarding results to
an independent monitoring host and monitoring scan availability there.

## Updating security-check

Obtain and inspect the new source release or commit. Before upgrading,
preserve independent copies of the existing configuration, approved baseline
and program files, and ensure manual scans have finished.

Run the updater from the new source directory.

```bash
sudo ./update.sh --dry-run
sudo ./update.sh
```

The updater validates the source, systemd units, release version and
compatibility of the existing configuration. It creates a private rollback
backup, stops the scheduled timers, checks for active scan services, and
replaces the scanner, configurator, unit files and logrotate configuration.
It preserves the active configuration, baselines, candidates and logs.
On a failed update it attempts to restore the previous program files and
timer state.

Backups are retained under `/var/lib/security-check/update-backups/`.

| Option | Behavior |
|---|---|
| `--dry-run` | Validate and display the update plan |
| `--force` | Reinstall identical files or allow a downgrade |
| `--leave-stopped` | Keep previously active timers stopped after the update |

At the same version, changed files are installed and identical files are
reported as up to date. Downgrades require `--force`. Check the audit log
and timer status after updating.

Review new options in the supplied `security.conf` and merge the desired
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
for f in security-check.sh configure.sh update.sh install.sh test.sh security.conf; do
    bash -n "$f" || exit
done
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
