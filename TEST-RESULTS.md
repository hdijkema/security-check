# Test results

## 1.6.4

- Perl and Bash syntax checks, configuration validation and the isolated
  functional suite.
- Mocked application version discovery, numeric advisory ranges, public
  listener exposure, remote critical selection, vendor advisory deduplication,
  source outage handling and repeated urgent notifications.
- Recursive directory review count, explicit baseline confirmation, previous
  baseline retention and failure without changing the active baseline.
- Advisory network responses in the regression suite were mocked. Separate
  read-only public example requests successfully reached OSV, GitHub vendor
  advisories, FIRST EPSS, endoflife.date and the CISA KEV catalog and its
  official mirror. A public Gitea version query followed GitHub cursor
  pagination and explicitly reported unsupported advisory ranges.
  No live assessment of an installed application was performed.

## Earlier results (1.2.1)

Uitgevoerd in een Debian 13 (trixie) geïsoleerde werkomgeving
op 21 december 2026.

- Perl syntax checks passed for security-check.sh, configure.sh, install.pl
  and update.pl. Bash syntax passed for test.sh. The scanner accepted security.ini.
- Functionaliteit: test.sh via unshare -Ur (tijdelijke testdirectory,
  geen echte host-root, geen wijziging productieconfig).
  - Geen approved baseline: check exit 2.
  - Candidate wordt niet automatisch vertrouwd.
  - Review, verkeerde digest weigeren, juiste digest expliciet goedkeuren.
  - Quick/full ongewijzigd: exit 0.
  - Gewijzigde sleutel, nieuwe socket, SUID-bestand en PHP-pattern detecteren.
  - Filenames met spatie en newline, symlink en uitgesloten cache in fixtures.
  - Nieuwe kandidaat laat oude approval intact.
  - Gewijzigde kandidaat of approved baseline wordt afgewezen.
  - Fout in socketinventaris: geen incomplete kandidaat accepteren.
  - Onveilige configuratiepermissions: afwijzen.
  - Configurator: defaults genereren als mode 0600 en bestaand doel weigeren.
  - Configurator: read-only discovery genereert een syntactisch geldige config;
    allowlists en exclusions worden niet automatisch afgeleid.
  - Configurator: synthetische Apache/nginx-documentroots, enabled-configsymlink,
    paden met spaties, dubbele documentroots, uploadmap en aanvullende
    /opt/www- en /data/www-locaties getest.
  - Fixture tests passed for a fresh installation, overwrite protection,
    version comparison, dry run, downgrade refusal, scan locking, rollback
    after a simulated audit failure and preservation of local settings.
  - Pakketupdate- en CVE-controles zijn in de geïsoleerde functionaliteitstest
    uitgeschakeld; geen echte APT-repositories, debsecan-feed of Ubuntu Pro API
    bevraagd.
  - 1.1: allowlisted IPv4/IPv6 en inkomende verbinding op listener worden
    overgeslagen; niet-toegestane likely-outbound peer gemeld (mock ss).
  - 1.1: Apache logdirectory discovery, pad-deduplicatie, probe met 2xx en
    5xx-drempel gedetecteerd (synthetische common/combined logregels).
  - 1.1: ongescand vhost-logpad gesignaleerd; standaard APACHE_LOG_DIR-pad
    correct gekoppeld aan gescand logbestand.
  - 1.1: PHP-tag in .jpg, scriptnaam, .user.ini en symlink gemeld ondanks
    baseline-exclusion van de uploadroot; gewone upload ongemoeid.
  - 1.1: world-writable productiecode gemeld.
- Both cron entries in INSTALL.md passed `crontab -n`. No jobs were installed.

Beperkingen: socketinventaris en hostafhankelijke proces/accountchecks zijn
gemockt in functionaliteitstest; geen echte SSH/Gitea/Apache logs, live MTA,
cron-job, dpkg-scan of installatie op een productieserver getest. ShellCheck was
niet geïnstalleerd. Geen formele security-audit of penetratietest.
Ubuntu/Mint compatibiliteit gebaseerd op de gebruikte GNU/Bash/systemd
interfaces, niet afzonderlijk op die distributies getest.
