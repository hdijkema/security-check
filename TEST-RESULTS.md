# Testresultaten 1.2.1

Uitgevoerd in een Debian 13 (trixie) geïsoleerde werkomgeving
op 21 december 2026.

- Bash parsing: security-check.sh, configure.sh, update.sh, install.sh, test.sh en security.conf.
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
  - Updatescript: helpinterface en Bash-syntax; geen live installatie/update
    uitgevoerd in de geïsoleerde test.
  - Updatescript: bestandvergelijking bij dezelfde versie, ontbrekend bestand
    en versievergelijking met 1.2.1 getest.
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
- systemd-analyze calendar: beide timers geparset.
- systemd-analyze verify: beide services en timers, met tijdelijke kopieën en
  ExecStart aangepast naar het bestaande testscriptpad (geen live systemd
  gestart of geïnstalleerd).

Beperkingen: socketinventaris en hostafhankelijke proces/accountchecks zijn
gemockt in functionaliteitstest; geen echte SSH/Gitea/Apache logs, live MTA,
productietimer, dpkg-scan of installatie op een productieserver getest. ShellCheck was
niet geïnstalleerd. Geen formele security-audit of penetratietest.
Ubuntu/Mint compatibiliteit gebaseerd op de gebruikte GNU/Bash/systemd
interfaces, niet afzonderlijk op die distributies getest.
