# Installing security-check

Use this guide for a **first installation** on Debian, Ubuntu or Linux Mint. You need a terminal and a user account that can run `sudo`.
Already installed? Follow the [update instructions](README.md#updating-security-check).

## 1. Install the program

Open a terminal in the project folder containing `install.pl`. Use a copy
of the project you trust. Run each command separately.

```bash
sudo apt install cron perl bash coreutils findutils grep sed gawk diffutils util-linux iproute2 logrotate less
sudo ./install.pl
```

The installer uses APT to install `libhtml-parser-perl` if Perl cannot load
`HTML::Entities`. No direct CPAN installation is required. Existing systems
receive the same dependency check through `sudo ./update.pl`.

The installer leaves automatic scans off. If it reports an error, stop
and resolve it before continuing.

## 2. Run the setup wizard

```bash
sudo security-check-configure --output /etc/security-check/security-new.ini
```

The wizard looks for websites, upload folders and logs on your computer.
Read the suggestions. Press **Enter** to accept them, or type **yes** to
customize them. Leave the email address blank unless you have set up local
mail delivery.

Choose HTML email to receive a formatted message with a plain-text fallback.
Include grouped findings only when your mailbox is suitable for private
paths and findings. You can also enable local HTML reports without email.
The default directory is `/var/log/security-check/reports`, with 30 days
of archive retention. See [HTML reports](README.md#html-reports) for settings.

The wizard saves a new file. Check it before making it active.

```bash
sudo security-check.sh --check-config /etc/security-check/security-new.ini
sudo less /etc/security-check/security-new.ini
```

Look for **Configuration valid** and check that the paths match your system.
In `less`, press **Space** for the next page and **q** to quit.

Once you are happy with the settings, replace the default configuration.

```bash
sudo install -o root -g root -m 0600 /etc/security-check/security-new.ini /etc/security-check/security.ini
```

### Optional Postfix sender rewriting

If your relay requires an approved sender address, check the local sender
in the mail log (the `from=<...>` entry for the alert) and inspect Postfix:

```sh
sudo postconf sender_canonical_maps
sudo postconf -m | grep -x hash
```

This example assumes an empty `sender_canonical_maps` setting and support
for `hash`. If a map is already configured, update it using its existing
format and rebuild procedure. Preserve existing rules.

Run `sudoedit /etc/postfix/sender_canonical` and add a line like this,
replacing both addresses with the actual local sender and approved sender:

```text
root@server.example.org    alerts@example.org
```

This also affects other mail from the same address. Avoid a broad rule
such as `root` or `@server.example.org`.

Build the lookup table and query it with your local sender address:

```sh
sudo postmap hash:/etc/postfix/sender_canonical
sudo postmap -q 'root@server.example.org' hash:/etc/postfix/sender_canonical
```

If the query returns the approved address, enable the map and reload Postfix:

```sh
sudo postconf -e 'sender_canonical_maps = hash:/etc/postfix/sender_canonical'
sudo postfix check && sudo postfix reload
```

Repeat the build and query after editing the table. Check the sender in
the mail log and the received message on the next alert. See the
[Postfix address rewriting guide](https://www.postfix.org/ADDRESS_REWRITING_README.html)
for other map types and rewriting options.

## 3. Run your first scan

```bash
sudo security-check.sh --full
```

The first scan reports **No approved baseline** and exits with code 2.
This is expected. A baseline is a list of files, accounts and listening
ports that you trust. Future scans use it to spot changes.

Investigate any other errors or warnings before continuing. If you suspect
the computer is compromised, **stop here**. Approving its current state
could make suspicious changes look normal.

## 4. Schedule scans with cron

Cron runs commands at set times. Set it up before approving the baseline
because security-check monitors the schedule itself.

Check that cron is running.

```bash
sudo service cron status
```

If it is stopped, run `sudo service cron start`. Then open the schedule for
the root account.

```bash
sudo crontab -e
```

Choose **nano** if asked to pick an editor. Keep any existing lines. Add
these two lines at the bottom, one per job. Do not add `sudo` or `root`
to either line.

```cron
*/15 * * * * /usr/bin/timeout 45m /usr/bin/nice -n 10 /usr/bin/ionice -c 3 /usr/local/sbin/security-check.sh --quick >/dev/null
7 3 * * * /usr/bin/timeout 6h /usr/bin/nice -n 15 /usr/bin/ionice -c 3 /usr/local/sbin/security-check.sh --full >/dev/null
```

In nano, press **Ctrl+O**, **Enter**, then **Ctrl+X**. Check that both lines
appear when you run this command.

```bash
sudo crontab -l
```

The quick scan runs every 15 minutes. The full scan runs daily at 03:07
local time. Cron skips runs while the computer is off. The commands keep
reports in the private audit log and suppress the copy normally printed
to the terminal. Jobs start as soon as the schedule is saved, so you may
see another missing-baseline message before you finish the next step.

## 5. Review and approve the baseline

Create a proposed baseline.

```bash
sudo security-check.sh --candidate
```

Keep the output handy. Copy the text after `Candidate:` and use it in
place of `CANDIDATE_ID` below.

```bash
sudo security-check.sh --review CANDIDATE_ID | less
```

Compare the list with a trusted backup or your own installation records.
Check that the SHA256 value shown during review matches the one printed
when you created the candidate. See the [baseline guide](README.md#creating-a-trusted-baseline)
for help verifying and saving a copy.

**Only approve a baseline you have verified.** Replace `CANDIDATE_ID` with
the same ID and `REVIEWED_SHA256` with the full 64-character SHA256 value.

```bash
sudo security-check.sh --approve CANDIDATE_ID REVIEWED_SHA256
sudo security-check.sh --status
sudo security-check.sh --quick
```

Check that `Approved:` shows your ID. A clean scan includes
`SUMMARY warnings=0 errors=0`.

## 6. Check the results

After establishing the baseline, run `sudo security-check.sh --full` and
use `sudo security-check.sh --review-findings` to review known findings
by group. Use `D` to inspect file and package changes before accepting them.
Use `A` for current exact matches. The optional `V` action also covers future
entries that meet the displayed runtime profile. Neither changes the baseline.
See [reviewing groups of findings](README.md#reviewing-groups-of-findings)
for selection, time limits and revocation.

After the next quarter hour, look for a new entry with `mode=quick`.
The log uses UTC timestamps. Press **q** to exit.

```bash
sudo less +G /var/log/security-check/audit.log
```

If there is no new entry, check `sudo service cron status` and
`sudo crontab -l`. A quick scan skips its turn if another scan is running.
