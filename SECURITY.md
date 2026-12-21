# Securitybeleid

## Ondersteunde versies

Alleen de meest recente gepubliceerde 1.x-release ontvangt beveiligingsupdates.
Versies uit branches, forks, losse commits en lokale wijzigingen zijn niet
automatisch ondersteund.

| Versie | Ondersteund |
|---|---|
| Meest recente 1.x-release | Ja |
| Oudere releases | Nee |

## Een kwetsbaarheid privé melden

Gebruik bij voorkeur GitHub Private Vulnerability Reporting via de tab
**Security** en vervolgens **Report a vulnerability**. Neem minimaal op:

- de betrokken versie of commit;
- het verwachte en waargenomen gedrag;
- reproduceerbare stappen of een minimale proof of concept;
- de mogelijke impact en relevante platforminformatie;
- eventuele voorgestelde oplossing, als die er is.

Maak geen publiek issue voor een nog niet opgeloste kwetsbaarheid. Voeg geen
productiegeheimen, echte credentials, private keys, auditlogs, baselines of
persoonsgegevens toe. Gebruik geminimaliseerde en geanonimiseerde voorbeelden.

Als Private Vulnerability Reporting niet beschikbaar is, moet de
repository-eigenaar vóór publieke publicatie hier een actueel privé meldkanaal
toevoegen. Zonder privé meldkanaal kan vertrouwelijke afhandeling niet worden
gegarandeerd.

## Verwachtingen

Ontvangst wordt waar mogelijk binnen zeven dagen bevestigd. Er wordt eerst
geprobeerd impact en reproduceerbaarheid vast te stellen. Publicatie en een
eventuele CVE-aanvraag worden afgestemd nadat een oplossing of mitigerende
maatregel beschikbaar is. Er kan geen vaste oplostermijn worden gegarandeerd.

Deze scanner draait met rootrechten en verwerkt beveiligingsgevoelige metadata.
Een root-compromittering valt buiten zijn lokale trustmodel: een aanvaller met
rootrechten kan script, configuratie, baselines, logs en meldingen manipuleren.
