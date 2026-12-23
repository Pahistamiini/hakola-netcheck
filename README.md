# Hakola NetCheck

Kevyt Windows-työpöytäsovellus (CustomTkinter) porttitarkistukseen, salasanavuotojen hakuun, TLS/HTTPS-varmennusten tarkistukseen sekä tiedostojen SHA-256-eheyden varmistamiseen.

**Versio:** `v0.3.6`

## Ominaisuudet

- **Portit (oletusvälilehti):** Rinnakkainen TCP-porttiskannaus (`OPEN`, `CLOSED`, `FILTERED / STEALTH?`), porttilistat ja -välit sekä aikakatkaisun säätö.
- **Salasanatarkistus (HIBP Pwned Passwords):** Tarkistaa k-anonymity-periaatteella (vain SHA-1-tiivisteen 5 ensimmäistä merkkiä lähetetään), esiintyykö salasana vuotoaineistoissa.
- **TLS- ja otsikkotarkistus:** Selvittää DNS-haun, TLS-version, varmenteen voimassaolon, Subject/Issuer-tiedot, SAN-nimet sekä perusotsikot (`Strict-Transport-Security`, `X-Content-Type-Options`, `Content-Security-Policy`).
- **SHA-256-laskenta ja vertailu:** Laskee paikallisen tiedoston SHA-256-tiivisteen ja vertaa sitä halutessasi julkaisijan ilmoittamaan summaan.
- **Sähköposti (selain):** Avaa Have I Been Pwnedin verkkosivun selaimessa (ei maksullista API-hakua).
- **Paikallinen historia ja vienti:** Tallentaa lokin SQLite-tietokantaan (`%APPDATA%\HakolaNetCheck\history.db`) ilman salasanoja sekä mahdollistaa kopioinnin, TXT-viennin ja JSON-viennin.

## Käyttö (valmis Windows-paketti)

1. Lataa **Releases**-osiosta `Hakola_NetCheck_v0.3.6-win64.zip` (ja halutessasi `SHA256SUMS.txt`).
2. Pura paketti ja käynnistä `.exe`.
3. Tee porttiskannaukset vain luvalla omiin laitteisiin, verkkoihin tai palvelimiin.

## Eheyden tarkistus (SHA-256)

`Get-FileHash .\Hakola_NetCheck_v0.3.6-win64.zip -Algorithm SHA256`

Vertaa tulosta `SHA256SUMS.txt`-tiedostoon.
