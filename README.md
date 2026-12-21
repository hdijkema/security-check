# Linux security-check 1.2.1

Herbruikbare, lokale detectiescanner voor Debian, Ubuntu en Linux Mint met Bash,
GNU coreutils/findutils, systemd en dpkg. Het pakket installeert geen agents,
quarantaineert niets, stopt geen processen en wijzigt geen applicatiegegevens.
Het schrijft wel eigen private werkbestanden, baselines, logs en, indien
ingeschakeld, notificatiestatus. Het verwijdert uitsluitend zijn eigen tijdelijke
werkbestanden. Logrotate roteert het eigen logbestand.

**Dit is een signaleringsmiddel, geen garantie dat een systeem schoon is.**

## Snel overzicht

`security-check.sh` maakt een inventaris van beveiligingsrelevante bestanden,
accounts, groepen en luisterende poorten en vergelijkt die met een handmatig
goedgekeurde baseline. Daarnaast voert het heuristische controles uit op onder
meer processen, SSH-, Apache- en Gitea-logs, uploads, PHP-code, SUID/SGID-files
en lokale dpkg-metadata. De scanner signaleert alleen; de beheerder onderzoekt
en handelt zelf.

De normale levenscyclus is:

1. Installeer en configureer op een aantoonbaar vertrouwde host.
2. Maak met `--candidate` een volledige kandidaatbaseline.
3. Beoordeel die met `--review` en bij voorkeur ook op een aparte beheerhost.
4. Keur exact het beoordeelde digest goed met `--approve`.
5. Draai `--quick` ieder kwartier en `--full` dagelijks via de timers.
6. Onderzoek exitcode 1; behandel exitcode 2 als een onvolledige controle.

Belangrijkste bestanden in deze bronmap:

| Bestand | Functie |
|---|---|
| `security-check.sh` | Scanner, baselinebeheer en command-line-interface |
| `configure.sh` | Veilige configurator die uitsluitend een nieuw bestand maakt |
| `update.sh` | Gecontroleerde update met private back-up en automatische rollback |
| `security.conf` | Voorbeeldconfiguratie; wordt als vertrouwde Bash gesourced |
| `install.sh` | Eenmalige, niet-overschrijvende installatie |
| `systemd/` | Quick/full services en timers |
| `security-check.logrotate` | Rotatie van het private auditlog |
| `test.sh` | Geïsoleerde functionele test met tijdelijke fixtures |
| `TEST-RESULTS.md` | Vastgelegde testdekking en beperkingen |
| `SECURITY.md` | Privé meldproces en ondersteunde versies |

Documentnavigatie: [incidentrespons](#1-bij-een-vermoedelijk-incident),
[installatie](#2-installatie-op-een-vertrouwde-server),
[configuratie](#3-configuratie), [baseline](#4-eerste-gebruik-en-baseline),
[periodiek gebruik](#5-periodieke-uitvoering), [controledekking](#7-controleverdeling),
[exitcodes](#8-exitcodes), [testen](#9-testen-en-updates) en
[publiceren op GitHub](#11-publiceren-op-github).

## 1. Bij een vermoedelijk incident

Installeer of voer dit pakket niet zomaar uit op een systeem waarop nog een
onderzoek moet plaatsvinden. Beperk eerst de blootstelling via een vertrouwd
beheerkanaal, bewaar relevante externe logs, schijf- en zo nodig vluchtige
gegevens volgens je incidentprocedure. Installeren, lezen en draaien van
processen kan sporen veranderen. Gebruik bij vermoedelijke root-compromittering
een vertrouwde offline herstelomgeving, vergelijk software met authentieke
distributiepakketten en overweeg herinstallatie/herstel vanaf vertrouwde bronnen.
Roteer relevante geheimen vanaf een schoon systeem na de containment.

De huidige toestand vastleggen als kandidaat is **niet** hetzelfde als haar
vertrouwen. Een hash van een reeds gemanipuleerd bestand blijft een geldige hash.
Bewaar de goedgekeurde manifesten, kandidaat-ID en SHA-256 extern op een
afzonderlijk beveiligde beheerhost; kopieer ook de logs naar centrale opslag.
Een aanvaller met rootrechten kan alle lokale controles, hashes, logboeken,
executables en e-mailnotificaties manipuleren. Maak geen automatische baseline
van een verdachte host.

Bronnen:
- CISA, Are You Compromised? https://www.cisa.gov/sites/default/files/FactSheets/NCCIC%20ICS_FactSheet_AreYouCompromised_S508C.pdf
- CISA, Cybersecurity Incident & Vulnerability Response Playbooks:
  https://www.cisa.gov/sites/default/files/2023-01/federal_government_cybersecurity_incident_and_vulnerability_response_playbooks_508c_5.pdf
- Debian dpkg-hulpmiddelen: lokaal pakketmetadata is geen onafhankelijke
  betrouwbaarheidsbron; zie ook https://manpages.debian.org/stretch/debsums/debsums.1.en.html

## 2. Installatie op een vertrouwde server

Pak het archief uit als gewone gebruiker, inspecteer de broncode en voer de
installatie uit als root vanuit de uitgepakte directory:

    tar -xzf security-check-1.2.1.tar.gz
    cd security-check
    less security-check.sh
    sudo -i

Ga na sudo -i terug naar de uitgepakte directory (gebruik het werkelijke pad):

    cd /pad/naar/security-check
    apt install bash coreutils findutils grep sed gawk diffutils util-linux iproute2 logrotate
    ./install.sh

Op een al verdachte server geldt paragraaf 1: geen pakketinstallatie vóór
evidence preservation. Er worden geen timers gestart door het installatiescript.
De installer weigert bestaande destinations te overschrijven. Bij een onderbroken
installatie eerst de gedeeltelijke installatie inspecteren; niet blind opnieuw
uitvoeren.

Geïnstalleerd:

    /usr/local/sbin/security-check.sh
    /usr/local/sbin/security-check-configure
    /etc/security-check/security.conf
    /etc/systemd/system/security-check-{quick,full}.{service,timer}
    /etc/logrotate.d/security-check
    /var/lib/security-check/
    /var/log/security-check/audit.log   (ontstaat bij eerste controle/approval)

De configuratie is een door root beheerd Bash-bestand (0600); schrijf hier alleen
vertrouwde code. De state- en logdirectories zijn root-owned 0700. De uitvoer
kan gevoelige metadata bevatten (IP's, accountnamen, bestandsnamen en hashes).
Maak logdirectory noch baseline publiek toegankelijk.

## 3. Configuratie

    vi /etc/security-check/security.conf

In de meegeleverde configuratie staan alle voorbeelden als commentaar. Stel de
werkelijke paden in voordat je een kandidaat maakt.

Je kunt ook interactief een nieuwe configuratie laten genereren. De configurator
overschrijft nooit een bestaand bestand en wijzigt de actieve configuratie niet:

    security-check-configure --output /tmp/security.conf.new
    less /tmp/security.conf.new
    bash -n /tmp/security.conf.new
    sudo install -o root -g root -m 0600 /tmp/security.conf.new /etc/security-check/security.conf

Vanuit de bronmap gebruik je `./configure.sh` in plaats van
`security-check-configure`. De interactieve wizard inventariseert standaard de
omgeving en toont de gevonden paden. Druk op Enter bij de vraag over
het aanpassen van geavanceerde instellingen om de voorgestelde instellingen te
gebruiken. Daarna kun je een optioneel e-mailadres opgeven. Kies `yes` om extra
paden en opties handmatig in te stellen. Met `--no-discover` sla je de
inventarisatie over. Met `--defaults` wordt zonder vragen een conservatief
sjabloon gemaakt, bijvoorbeeld voor geautomatiseerde tests. Controleer altijd de
paden, accounts, IP-allowlists en mailinstelling vóór installatie. Een nieuwe
configuratie verandert de gescande scope en vereist daarom een nieuwe, handmatig
beoordeelde kandidaatbaseline; keur nooit automatisch opnieuw goed.

`--discover` doet een read-only inventarisatie van lokaal aantoonbare Apache- en
nginx-documentroots, gangbare webdirectories onder `/var/www`, `/srv/www`,
`/opt/www` en `/data/www`,
bestaande gebruikelijke uploaddirectories, Apache-logpaden,
Gitea-configuratie/logs/unit en Apache/PHP-FPM-serviceaccounts. De wizard leest
`/etc/apache2/apache2.conf`, `sites-enabled` en `conf-enabled`, ook de
alternatieve locatie `/etc/apache/sites_enabled`, en
`/etc/nginx/nginx.conf`, `sites-enabled` en `conf.d`. De expliciete
`DocumentRoot`- en `root`-directieven krijgen voorrang boven geschatte paden
uit gangbare webdirectories. De wizard toont beide groepen afzonderlijk en
vermijdt overlappende directoryvoorstellen. Symlink-documentroots worden
naar hun bestaande doel vertaald. Bestaande `/etc/nginx` en `/etc/apache`
worden voorgesteld voor de snelle integriteitscontrole. Het leest alleen
letterlijke paden uit configuratietekst en voert Apache-, nginx- of Gitea-config
niet uit. Gevonden waarden zijn voorstellen: controleer of alle vhosts, aliases,
containers, afzonderlijke mounts en afwijkende paden werkelijk gedekt zijn.
Ook inactieve sites kunnen bij de gangbare webdirectories worden gevonden.
De automatische logdetectie is gericht op Apache-logbestanden.

De configurator leidt bewust geen SSH- of netwerkallowlists af uit historische
of actieve verbindingen, maakt geen automatische exclusions en bestempelt geen
directory vanzelf als immutable code. Zulke conclusies vereisen een bewuste
trustbeslissing en kunnen bij automatisch invullen een aanval legitimeren of
dekking uitschakelen. `--discover --defaults` maakt zonder vragen een bestand met
alleen de veilig inventariseerbare voorstellen.

### Gitea

    APP_PATHS+=(/srv/gitea/gitea /srv/gitea/custom/conf)
    GITEA_UNITS=(gitea.service)

Verifieer de unitnaam, binary, config en logpaden met:

    systemctl cat gitea.service
    systemctl status gitea.service
    journalctl -u gitea.service -n 50

Als Gitea naar een afzonderlijk bestand logt, voeg het echte pad toe:

    GITEA_LOGS=(/srv/gitea/log/gitea.log)

Dit laatste is een voorbeeld, geen vastgesteld pad. Voeg eventuele
custom templates/hookdirectories expliciet toe aan APP_PATHS. Voeg niet blind
de hele repository-, upload-, database- of backupdirectory toe: die zijn groot
en veranderen voortdurend. De scanner leest geen Gitea-database of API,
controleert geen PAT's of gebruikersrechten op applicatieniveau. Controleer
Gitea-admins, SSH keys, tokenlijsten, repositoryrechten en auditgegevens apart
via een vertrouwde beheeromgeving.

### Apache/PHP

    apache2ctl -S
    grep -R -E '^[[:space:]]*(DocumentRoot|CustomLog|ErrorLog)' /etc/apache2

Vul daarna per server bijvoorbeeld in:

    WEB_ROOTS=(/var/www/html /data/www/example)
    APACHE_LOGS=(/var/log/apache2/access.log /var/log/apache2/example-access.log)

Neem relevante vhost access- en errorlogs op als dat zinvol is. /etc/apache2 en
/etc/php worden standaard via /etc in de dagelijkse baseline opgenomen.
Lege WEB_ROOTS/APACHE_LOGS betekenen dat desbetreffende controle niet actief is.
De scanner bepaalt de webroots niet automatisch: virtual hosts, aliases en
reverse proxies hebben per server verschillende opbouw. In 1.1 worden
/etc/apache2 en /etc/php daarnaast standaard in de snelle baseline opgenomen.
Actieve logs in /var/log/apache2 worden automatisch gezocht. Controleer alle
vhosts, inclusief afwijkende loglocaties, handmatig tegen de configuratie.

### Overige applicaties

    APP_PATHS+=(/opt/example-app /srv/example-app/config)

Gebruik bestaande code-/configpaden, geen volledige datadirectories.
QUICK_PATHS kan uitgebreid worden met kritieke bestanden die sneller gecontroleerd
moeten worden. Ontbrekende paden worden als MISSING geregistreerd, dus controleer
of dat verwacht is vóór goedkeuring. WEB_ROOTS die ontbreken leveren ERROR op.

### Exclusions

    EXCLUDE_PATHS=('/var/www/html/cache' '/var/www/html/uploads/thumbnails')

Dit zijn GNU find -path patronen, geen reguliere expressies. Een exact
directorypad snoeit de gehele subtree bij manifest- en webshellscans.
Gebruik geen uitsluitingen voor schrijfbare PHP-code of uploads waarin PHP
kan worden uitgevoerd. Voor de tijdelijke executable-scan worden alleen
gelijkwaardige padpatronen toegepast op gevonden bestanden: gebruik daar
'/tmp/bekende-cache/*' indien noodzakelijk. Privileged file scan wordt niet
door deze exclusions beperkt. Uitsluitingen verlagen de dekking.

Symlinks worden niet gevolgd door find; target en metadata worden geregistreerd.
Geef het werkelijke doelpad apart op als het onderzocht moet worden.
Find blijft per root binnen één bestandssysteem (-xdev); voor afzonderlijke
mountpoints expliciet een extra root toevoegen, bijvoorbeeld:

    SUID_ROOTS=(/ /data)

Neem ook afzonderlijk gemounte webroots en codepaden expliciet op. Bind mounts
op hetzelfde bestandssysteem kunnen wél worden bezocht.

## 4. Eerste gebruik en baseline

Eerst heuristieken draaien (zonder baseline verwacht exit 2, maar controles
vinden wel plaats):

    security-check.sh --quick
    security-check.sh --full

Maak pas na eigen onderzoek een kandidaat:

    security-check.sh --candidate

Dit levert bijvoorbeeld (fictieve waarden) een ID en SHA-256 op.
Gebruik de werkelijke waarden uit de uitvoer. Inspecteer de kandidaat:

    security-check.sh --review KANDIDAAT_ID | less

Vergelijk bij de eerste kandidaat de manifesten met vertrouwde software,
configuratiebeheer en documentatie/backups uit een aantoonbaar schone periode.
Een afwezigheid van heuristische waarschuwingen is geen goedkeuring.

Bewaar de kandidaat extern via een vertrouwde beheerhost; controleer de
bestandshashes en het bundeldigest op een schoon systeem. Het bundeldigest is
SHA-256 van de zes vaste manifest-/metadatafiles plus accounts.tsv, in deze
volgorde en met GNU sha256sum bestandsregels:

    cd /var/lib/security-check/candidates/KANDIDAAT_ID
    sha256sum host config.sha256 quick.tsv ports.tsv accounts.tsv full.tsv privileged.tsv | sha256sum

Als je de kandidaat echt vertrouwt, keur precies deze versie goed:

    security-check.sh --approve KANDIDAAT_ID SHA256_UIT_REVIEW
    security-check.sh --status
    security-check.sh --quick
    security-check.sh --full

De goedkeuring schrijft atomair de actieve kandidaat-ID en het gecontroleerde
digest. De oude kandidaten blijven staan. Er is geen auto-approve, ook niet
na een pakketupgrade. Elke kandidaat is hostgebonden via /etc/machine-id.
Het configuratiebestand wordt gehasht; gewijzigde configuratie na het maken
van een kandidaat verhindert goedkeuring. Pas configuratie dus niet midden
in een controle aan.

Bij geplande updates: eerst controle, dan update, controle opnieuw, maak pas
na verificatie een nieuwe kandidaat, review de diff en keur die expliciet
goed. Leg vast wat de reden is. Verwijder verouderde kandidaten desgewenst
handmatig na externe archivering; er is geen automatische retentie van baselines.
Bij een beschadigde actieve baseline: onderzoek eerst; herstel een gecontroleerde
externe kandidaat of keur expliciet een eerder onafhankelijk vertrouwde
kandidaat met het juiste digest en de juiste configuratie goed.

## 5. Periodieke uitvoering

Na acceptatie van de configuratie en baseline:

    systemctl enable --now security-check-quick.timer security-check-full.timer
    systemctl list-timers 'security-check-*'
    systemctl start security-check-quick.service
    journalctl -u security-check-quick.service -n 100 --no-pager
    tail -n 100 /var/log/security-check/audit.log

Quick: ieder kwartier met maximaal 30 seconden spreiding.
Full: dagelijks om 03:07 lokale servertijd met maximaal vijf minuten spreiding.
Persistent=true haalt een gemiste kalendertrigger in; het voert niet alle
gemiste triggers opnieuw uit. Beide gebruiken flock tegen overlap. Full
wacht maximaal 15 minuten op een bestaande check, quick slaat direct over.
Controleer gemiste/overgeslagen runs of time-outs in journal/systemd.
De systemd-services draaien met lage CPU-/I/O-prioriteit; geen sandboxing die
/netlink, /proc of de te inspecteren filesystems afschermt.

Timers tijdelijk uitzetten voor onderhoud:

    systemctl disable --now security-check-quick.timer security-check-full.timer

Dit stopt alleen de timers, niet noodzakelijk een al lopende scan.

## 6. E-mail en logging

Configureer één ontvanger in security.conf:

    MAIL_TO=beheer@example.org
    MAIL_REPEAT=0

Er is een lokaal sendmail-compatibel MTA nodig (bijvoorbeeld reeds aanwezige
Postfix). Het script configureert deze niet. Test je mailroute apart, vanaf een
vertrouwd systeem. Voor een verdachte host gebruik liever out-of-band monitoring
en communicatie. MAIL_TO leeg = uitschakelen.

Mail wordt gestuurd bij exit 1 of 2. Bij MAIL_REPEAT=0 wordt dezelfde reeks
waarschuwingsregels en diffregels per quick/full-run niet opnieuw gemaild
tot de meldingen veranderen of de controle groen wordt; MAIL_REPEAT=1 stuurt
iedere afwijkende run. De digest kan veranderen door dynamische meldingen
(bijvoorbeeld proces-PID of veranderend aantal aanvallen). De lokale logs
bevatten iedere controle, ook herhaalde bevindingen. Mail bevat alleen host,
modus, status en het logpad; niet de details. Een succesvolle sendmail-aanroep
betekent geaccepteerd door de lokale MTA, niet gegarandeerd afgeleverd.

Logrotate: wekelijks, twaalf rotaties, gecomprimeerd. Er blijft één root-only
audit.log plus rotaties. De systemd-service schrijft ook stdout/stderr naar het
journal. Gebruik een centrale collector en monitor ontbrekende heartbeat/runs,
want het script kan zichzelf niet betrouwbaar bewaken.

## 7. Controleverdeling

| Controle | Quick | Full |
|---|---|---|
| Accounts en groepen (zonder passwordvelden), onverwachte UID 0 | ja | ja |
| Hash/metadata passwd/shadow, sudo, PAM, SSH keys en config | ja | ja |
| Cron, systemd lokale units en run/systemd/system, init scripts | ja | ja |
| Nieuwe/gewijzigde luisterende TCP/UDP endpoints | ja | ja |
| Optionele TCP-peerallowlist, process context, likely-outbound | ja | ja |
| Process executable uit tmp, deleted, memfd | ja | ja |
| Uitvoerbare bestanden in tmp / var/tmp / dev/shm | ja | ja |
| SSH en Gitea journal | 20 min | 25 uur |
| Apache/Gitea tekstlogs, Apache standaardlogdetectie en 2xx/5xx heuristiek | laatste 2.000 regels | laatste 2.000 regels |
| /etc/apache2, /etc/php en QUICK_APP_PATHS | ja | ja |
| Uploads (scripts, PHP-tag, control files, executable bits, symlinks) | recent, symlinks altijd | alle |
| Schrijfbaarheid van immutable WEB_CODE_ROOTS | nee | ja |
| /etc, /usr/local, /boot, vendor-systemd, applicatiecode | nee | ja |
| SUID/SGID bestanden per SUID_ROOTS | nee | ja |
| PHP-patternscan | nee | ja |
| dpkg -V | nee | ja |
| Achterstallige APT-updates, stale index en reboot-required | nee | ja |
| Optionele vendor-aware CVE-/security-statuscontrole | nee | ja |

Hashes zijn SHA-256. Manifest registreert bestandstype, modus, numerieke
eigenaar/groep, escaped pad, hash bij normaal bestand en hash van symlinkdoel.
Directory-mtime wordt bewust niet opgenomen. Bestanden die tijdens het hashen
wijzigen leiden waar gedetecteerd tot ERROR. Diff toont toegevoegd/verwijderd/
gewijzigd; configuratiewijzigingen en normale systeemupdates veroorzaken ook
meldingen. Account/group inventory bevat geen password hashes. Het script
bewaart geen inhoud van gescande bestanden in baseline of auditlog. Tijdelijke
root-only werkbestanden bevatten wel logtails en uploadprefixen tijdens de scan.

SSH: standaard alarmering bij root-login, en bij overige succesvolle logins
buiten de allowlist als die is ingevuld. Andere geslaagde logins worden als
INFO vastgelegd. De drempel telt **logregels**, niet unieke loginpogingen;
gebruik bijvoorbeeld fail2ban voor realtime blokkering (niet onderdeel van
dit read-only pakket). De dagelijkse drempel geldt ook over 25 uur; pas hem
indien gewenst aan in een eigen configuratie. Journal lookbacks overlappen,
en een niet-gelogde login is niet detecteerbaar. Controleer of SSH werkelijk
in de genoemde journal-units logt; bij syslog-only omgevingen is aanvullende
auth.log-analyse nodig.

Apache/Gitea: heuristische patroonherkenning, geen exploitvalidatie. HTTP
scanrequests kunnen door de server gewoon zijn afgewezen. Geconfigureerde
logbestanden worden op hun laatste N regels gescand (geen datumfilter/rotaties);
een hoge request-rate kan oude gebeurtenissen aan het zicht onttrekken.
Gitea-journalpatronen zijn illustratief en versie-/logniveauafhankelijk.
Geen volwaardige auditlogcorrelatie.

PHP: heuristische patronen voor mogelijk dynamisch uitvoeren van user input en
obfuscatie. Extensies .php/.phpN/.phtml/.phar/.inc/.pht en .php.* worden
bekeken, maximaal WEB_MAX_BYTES per bestand; grote bestanden worden geteld als
overgeslagen. Legitieme code kan matchen; gemaskeerde of niet-standaard scripts
kunnen onopgemerkt blijven. Geen antivirus of YARA-engine.

Netwerk: stabiele bindadressen + protocol (geen PID of queue) worden
vergeleken; een proces dat een bestaande poort overneemt wordt niet zo
gedetecteerd. CHECK_OUTBOUND=1 vergelijkt established TCP-peers met een
exacte IP-allowlist. OUTBOUND_MODE=all (default, behoudt 1.0-gedrag) omvat
inkomende connecties. OUTBOUND_MODE=likely-outbound laat een connectie buiten
beschouwing wanneer haar lokale poort ook luisterend voorkomt in de snapshot.
Dat is een richtingheuristiek, geen werkelijke netwerkflowclassificatie;
legitieme verbindingen of aanvallen kunnen verkeerd worden geclassificeerd.
Process context wordt indien beschikbaar door ss getoond. Geen DNS,
IPv6-normalisatie, UDP-verkeershistorie of CIDR. De optie staat uit om
ruis op servers te voorkomen. Gebruik voor nader onderzoek bijvoorbeeld:

    ss -lntup
    ss -ntp state established
    ps -eo user,pid,ppid,comm

Procescontrole is momentopname van /proc/PID/exe; kernelthreads, kortlevende
processen en ontoegankelijke exe-links vallen buiten die controle. Scripts
gestart via een normale interpreter, in-memory malware en kernelrootkits
worden niet betrouwbaar herkend.

Bestandscontrole volgt geen ACL's, file capabilities, xattrs of open handles;
SUID/SGID-inventaris is pad en metadata, niet een hash van ieder gevonden
privileged bestand tenzij dit ook onder een manifestroot valt. Dpkg -V
controleert beschikbare lokale pakketchecksums, inclusief passende
configuratieverschillen; niet alle bestanden hebben checksums. Geen
onafhankelijke verificatie tegen ondertekende pakketarchieven.

Pakketupdates: `CHECK_UPDATES=1` (standaard) voert tijdens de full scan een
read-only `apt-get -s dist-upgrade` uit tegen de reeds aanwezige APT-indexen.
Het meldt vermoedelijke security/ESM-updates, overige upgrades, voorgestelde
removals, een stale/lege index en `/var/run/reboot-required`. Het voert bewust
geen `apt update` uit: repositorytoegang en onderhoudsvensters horen bij regulier
patchbeheer. Een recente index is dus noodzakelijk voor een bruikbare uitslag.
De herkomstclassificatie is gebaseerd op APT-simulatietekst en blijft een
heuristiek; beoordeel de volledige pakketregels. Stel de maximale indexleeftijd
in met `APT_MAX_INDEX_AGE_HOURS`.

CVE-status: zet `CHECK_CVE=1` alleen nadat de passende distributietool aanwezig
en getest is. `CVE_BACKEND=auto` gebruikt op Debian `debsecan` met de codenaam
uit `/etc/os-release`; installeer dit desgewenst vooraf met `apt install
debsecan`. Op Ubuntu gebruikt het `pro security-status`. Beide kunnen actuele
externe securitymetadata nodig hebben. De controle installeert of repareert
niets. Debsecan rapporteert CVE-regels voor geïnstalleerde distributiepakketten;
Ubuntu Pro rapporteert security-updates en supportdekking, niet noodzakelijk een
volledige CVE-lijst. Vendor backports worden zo beter verwerkt dan met een eigen
upstream-versievergelijking.

Automatische backendselectie geldt alleen wanneer `/etc/os-release` exact Debian
of Ubuntu vermeldt. Voor Linux Mint en andere afgeleiden weigert `auto` bewust:
hun pakketversies en securitystatus mogen niet zonder meer als Debian of Ubuntu
worden beoordeeld. De APT-update-, indexleeftijd- en rebootcontrole blijft daar
wel beschikbaar. Gebruik voor CVE-status op een afgeleide distributie een door
die distributie ondersteunde feed/tool of een apart gevalideerde scanner.

Deze controle dekt geen containers, handmatig geïnstalleerde binaries, vendored
libraries of dependencies uit bijvoorbeeld Composer, npm, pip, Go of Cargo.
Gebruik daarvoor passende SBOM-/lockfile-scanners en correleer resultaten met de
werkelijke runtime en vendoradvisories. Een lege CVE-uitvoer is geen bewijs dat
de gehele omgeving vrij van bekende kwetsbaarheden is.

SCAN_TIMEOUT begrenst per find-opdracht en dpkg -V; niet elk individueel
hashproces. Systemd begrenst de totale looptijd (45 min / 6 uur).
Systeemwijzigingen tijdens een scan kunnen een inconsistente momentopname
opleveren. Grote trees verhogen CPU-tijd, I/O en logvolume.

## 8. Exitcodes

- 0: succesvol, geen gemelde waarschuwingen bij een check.
- 1: waarschuwingen; check voltooid. Systemd beschouwt dit bewust als succes
  van de uitvoering, niet als schone server.
- 2: fout/incomplete controle (inclusief ontbrekende baseline of mailfout).
- 75: overgeslagen wegens lock; systemd beschouwt dit niet als crash.

--review toont afwijkingen maar retourneert 0 als de review technisch slaagt.
--status toont de actieve baseline-ID en beschikbare kandidaten.
Een exitcode 0 is geen veiligheidscertificaat.

## 9. Testen en updates

Voer de geïsoleerde test op een vertrouwde testmachine uit:

    for f in security-check.sh configure.sh update.sh install.sh test.sh; do bash -n "$f"; done
    ./test.sh

Voor niet-root gebruikt het testscript unshare -Ur, als user namespaces zijn
toegestaan. Anders alleen in een disposable test-VM/container als root.
Het maakt tijdelijke fixtures, mockt socketinventaris en bepaalde hostchecks,
en verstuurt geen echte e-mail. Zie TEST-RESULTS.md voor uitgevoerde tests
en beperkingen.

Voer een update uit vanuit een uitgepakte en vooraf gecontroleerde release:

    sudo ./update.sh --dry-run
    sudo ./update.sh

Het updatescript controleert Bash-syntax, systemd-units, versienummer en de
compatibiliteit van de bestaande configuratie. Het stopt alleen de timers,
weigert door te gaan zolang een scanservice actief is en vervangt scanner,
configurator, units en logrotate-configuratie atomair. De actieve configuratie,
state, kandidaten, baseline en logs worden niet vervangen. Vooraf wordt onder
`/var/lib/security-check/update-backups/` een private rollback-back-up gemaakt;
bij een fout worden de vorige bestanden automatisch teruggezet.

Bij een gelijk versienummer vergelijkt de updater de bronbestanden met de
geïnstalleerde bestanden. Verschillen worden geïnstalleerd en een identieke
installatie wordt als actueel gemeld. Een downgrade wordt standaard geweigerd.
Met `--force` kun je identieke bestanden opnieuw installeren of een downgrade
uitvoeren na expliciete review. Met `--leave-stopped` blijven eerder actieve timers na
een geslaagde update uit. Controleer na iedere update `--quick` en `--full` tegen
de bestaande baseline. Baselineformaten kunnen in een toekomstige versie
wijzigen; maak en keur nooit automatisch een vervangende baseline goed.

## 10. Voorbeeldprofiel en webcontroles uit 1.1

Gebruik hetzelfde script op iedere host, maar stel lokale paden en accounts in.
Hieronder staan uitsluitend fictieve voorbeeldpaden:

    vi /etc/security-check/security.conf

    WEB_ROOTS=(/data/www/example)
    APP_PATHS+=(/opt/example-app)
    QUICK_APP_PATHS+=(/data/www/example/config)
    WEB_CODE_ROOTS=(/data/www/example/src /data/www/example/vendor)
    WEB_SERVICE_USERS=(www-data)
    UPLOAD_ROOTS=(/data/www/example/uploads)
    EXCLUDE_PATHS+=('/data/www/example/uploads' '/data/www/example/cache')
    APACHE_LOG_DIRS=(/data/log/apache2)
    CHECK_OUTBOUND=1
    OUTBOUND_MODE=likely-outbound
    ALLOWED_REMOTE_IPS=(192.0.2.10 2001:db8::10)

Vervang alle voorbeelden door werkelijke paden, serviceaccounts en IP-adressen.
Gebruik voor applicaties zoals EspoCRM de werkelijk geïnstalleerde code-,
config-, data-, upload- en cachedirectories; sommige applicaties moeten in
delen van de installatiedirectory kunnen schrijven. Zet uitsluitend de
directories die runtime niet schrijfbaar horen te zijn in WEB_CODE_ROOTS.

**Apache:** APACHE_AUTO_LOGS=1 (default) zoekt gewone actieve logbestanden onder
/var/log/apache2. Voeg APACHE_LOG_DIRS toe voor andere directories en
APACHE_LOGS voor specifieke afwijkende bestandsnamen. Dubbelen met hetzelfde
pad worden binnen een run uitgesloten. File discovery is op naam gebaseerd
(.log, _log, access, error) en gebruikelijke genummerde/gecomprimeerde
rotaties worden genegeerd. Geen garantie dat alle custom lognamen,
datumrotaties, piped logs, journald-only vhosts of symlinklogs worden gevonden.
Het script leest daarnaast standaard de .conf-bestanden in
/etc/apache2/sites-enabled (plus APACHE_VHOST_DIRS), inclusief vertrouwde
root-owned doelen van symlinks. Het meldt expliciete absolute logpaden
die niet daadwerkelijk gescand zijn; de gebruikelijke ${APACHE_LOG_DIR}
wordt vertaald via APACHE_DEFAULT_LOG_DIR. Piped/relatieve/overige variabelen
vereisen handmatige controle; geen volledige Apache-parser, includes,
conditionele secties, overrides en multiline directives worden niet geëvalueerd.
Het script opent geen willekeurige logpaden alleen omdat een config ze noemt.
Controleer met apache2ctl -S en de CustomLog/ErrorLog-directieven op een
vertrouwde host of alle vhosts gedekt zijn. Actieve symlinks als logpad
worden niet gevolgd; configureer het werkelijke doelpad. Bij common/combined
logformaat: een probe met 2xx response krijgt een aparte melding en een
hoog aantal 5xx responses wordt gemeld (APACHE_5XX_THRESHOLD, default 50
over de laatste LOG_TAIL_LINES per log). 2xx betekent niet dat een exploit
geslaagd is, 5xx kan een gewone applicatiefout zijn. Niet-standaard
logformaten worden wel op patronen gescand, maar statusanalyse kan ontbreken.
De oorspronkelijke logregels worden niet in auditlog of e-mail gezet.
Apache schrijft per-vhost logs alleen als dat in de configuratie is ingesteld:
https://httpd.apache.org/docs/current/en/logs.html#virtualhost

**Uploads:** de uploadscanner gebruikt eigen UPLOAD_EXCLUDE_PATHS, niet de
normale EXCLUDE_PATHS. Voeg uploads eventueel aan EXCLUDE_PATHS toe om
legitieme mutaties niet elke dag als baselineverschil te zien. Toch controleert
UPLOAD_ROOTS dan op scriptachtige namen, uitvoerrechten, .htaccess/.user.ini/
php.ini/web.config, symlinks en PHP-openingstags in het eerste aantal
UPLOAD_SAMPLE_BYTES (64 KiB standaard) van *elk* normaal bestand,
ongeacht extensie. Het script voert niets uit. In quick mode wordt inhoud
bekeken van bestanden met mtime of ctime in de afgelopen UPLOAD_LOOKBACK_MIN
(30 min); symlinks worden altijd gemeld. De dagelijkse scan kijkt naar alle
bestanden, onafhankelijk van tijdstempels. Een PHP-tag kan legitieme
geüploade broncode zijn; een tag voorbij de samplegrens, andere interpreters
of obfuscatie kunnen ongedetecteerd blijven. Geen volledige malwareanalyse.
Quick uitschakelen bij grote uploadtrees: UPLOAD_QUICK=0. Een quick scan
doorloopt nog steeds alle entries om recente bestanden te vinden.
Vervang symlinkroots door werkelijke directorypaden. Onderliggende andere
filesystems afzonderlijk configureren. TOCTOU-races op actief gewijzigde
directories zijn niet volledig uitgesloten; op een verdachte host blijft
offline inspectie aangewezen.

**Immutable code:** WEB_CODE_ROOTS wordt dagelijks meegenomen in zowel
integriteitsmanifest als Unix-modebit-controle. Als een geselecteerd bestand
of directory schrijfbaar is door een geconfigureerde webaccount (owner-
of groepsrechten) of iedereen, verschijnt een waarschuwing. WEB_SERVICE_USERS
moet de werkelijke Apache/PHP-FPM pool accounts bevatten. ACL's, SELinux,
AppArmor, containers, privileges en de schrijfbaarheid van bovenliggende
directories buiten de root worden niet geëvalueerd. Dit is een aanwijzing
voor een zwakke scheiding tussen runtime en code, geen bewijs van een aanval.

**Netwerk:** CHECK_OUTBOUND=1 met likely-outbound is handig voor webservers
om de vele inkomende HTTP-connecties niet standaard te melden. Stel een
expliciete allowlist per host samen. Lege lijst betekent alle niet-loopback
peers in deze modus melden; er worden geen verbindingen geblokkeerd.
Dit blijft een socketmomentopname, geen firewall of flow-log. Zie voor
ss-opties https://manpages.debian.org/bookworm/iproute2/ss.8.en.html.

**Upgrade van 1.0:** de baseline-bundelformaat en de commandosyntax zijn
ongewijzigd. De snelle scope is wel uitgebreider en de script-hash verandert.
Maak vóór de upgrade een externe kopie van de oude goedgekeurde baseline,
configuratie en script. Stop timers, wacht op lopende services, installeer
uitsluitend het nieuwe script; de bestaande install.sh is voor nieuwe hosts:

    systemctl disable --now security-check-quick.timer security-check-full.timer
    systemctl status security-check-quick.service security-check-full.service
    install -o root -g root -m 0755 security-check.sh /usr/local/sbin/security-check.sh
    vi /etc/security-check/security.conf

Voeg de gewenste opties uit de meegeleverde security.conf toe, overschrijf
niet de bestaande hostspecifieke configuratie. De systemd units zijn niet
gewijzigd. Voer eerst --quick en --full uit tegen de bestaande baseline,
verifieer de verschillen, maak dan een kandidaat, review die en keur pas
expliciet goed nadat je de wijzigingen vertrouwt. Daarna timers heractiveren.

Alle nieuwe functies signaleren uitsluitend. Er is geen wijziging aan
Apache/PHP-configuratie, geen verwijdering van uploads en geen blokkering
van netwerkverkeer. Bij mogelijk gecompromitteerde servers blijft de
incidentprocedure in paragraaf 1 leidend.

## 11. Publiceren op GitHub

Ja, de broncode is geschikt om op GitHub te delen als transparant en
controleerbaar beheerhulpmiddel, maar nog niet als breed ondersteund
securityproduct. De expliciete trust boundaries, handmatige baselinegoedkeuring,
tests en uitgebreide beperkingen zijn daarvoor goede uitgangspunten. Publicatie
maakt het script niet automatisch veilig of geaudit.

Doe vóór een publieke release minimaal het volgende:

- Controleer vóór publicatie op interne host-, project- en organisatienamen.
  Controleer daarbij ook de volledige Git-historie; alleen de huidige bestanden
  opschonen is onvoldoende.
- Kies en voeg een `LICENSE` toe. Voor dit project is **Apache License 2.0** een
  passende eerste keuze: permissief, met expliciete patentlicentie en behoud van
  copyright-/licentieteksten. MIT is korter en eenvoudiger als die patentclausules
  niet gewenst zijn. GPLv3 past beter als afgeleide distributies ook hun broncode
  onder dezelfde voorwaarden beschikbaar moeten stellen. De rechthebbende moet
  deze keuze zelf bevestigen; daarom is nog geen licentietekst toegevoegd.
- `SECURITY.md` is toegevoegd. Schakel vóór publicatie GitHub Private
  Vulnerability Reporting in of vervang de tijdelijke instructie door een ander
  werkelijk beheerd privé meldkanaal.
- Leg in de repositorybeschrijving kort vast: Linux/Debian-family, root vereist,
  detectie zonder automatische remediation en geen vervanging voor incident
  response, EDR of een onafhankelijke security-audit.
- Laat `bash -n`, `test.sh` en bij voorkeur ShellCheck automatisch uitvoeren bij
  pull requests. Test daarnaast op de distributies die je publiek als ondersteund
  noemt; Ubuntu en Mint zijn nu niet afzonderlijk getest.
- Publiceer nooit echte `security.conf`-bestanden, auditlogs, baselines, diffs of
  testfixtures uit productie. Die kunnen paden, gebruikersnamen, IP-adressen,
  software-inventaris en hashes prijsgeven.
- Maak een eerste release met een vaste versie/tag en checksum. Geef duidelijk
  aan dat `main` of een download-URL geen stabiele supply-chainbron is voor een
  root-script; gebruikers moeten een specifieke release inspecteren en pinnen.
- Vraag vóór claims als “veilig”, “gehard” of “production ready” om onafhankelijke
  review. `TEST-RESULTS.md` is transparant, maar is geen security-audit.

Voor een besloten repository gelden dezelfde regels voor geheimen en
productiedata: privé op GitHub betekent toegangsbeperkt, niet risicoloos. Deze
map is op dit moment nog geen lokale Git-repository; publiceren vereist dus nog
bewust initialiseren, reviewen en committen. Voeg geen gegenereerde logs of
baselinebestanden aan de repository toe.
