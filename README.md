# Hakola NetCheck

Kevyt Windows-työpöytäsovellus (CustomTkinter) salasanavuotojen, TLS/HTTPS-varmennusten sekä tiedostojen SHA-256-eheyden tarkistamiseen.

**Versio:** `v0.3.5`

## Ominaisuudet

- **Salasanatarkistus (HIBP Pwned Passwords):** Tarkistaa k-anonymity-periaatteella (vain SHA-1-tiivisteen 5 ensimmäistä merkkiä lähetetään), esiintyykö salasana vuotoaineistoissa.
- **TLS- ja otsikkotarkistus:** Selvittää DNS-haun, TLS-version, varmenteen voimassaolon, Subject/Issuer-tiedot, SAN-nimet sekä perusotsikot (`Strict-Transport-Security`, `X-Content-Type-Options`, `Content-Security-Policy`).
- **SHA-256-laskenta ja vertailu:** Laskee paikallisten tiedostojen SHA-256-tiivisteen ja vertaa sitä halutessasi julkaisijan ilmoittamaan summaan.
- **Sähköposti (selain):** Avaa Have I Been Pwnedin verkkosivun suoraan selaimessa (ei maksullista API-hakua).
- **Paikallinen historia ja vienti:** Tallentaa tarkistuslokin SQLite-tietokantaan (`%APPDATA%\HakolaNetCheck\history.db`) ilman salasanoja ja mahdollistaa tulosten kopioinnin sekä TXT- ja JSON-viennin.

## Käyttö (valmis Windows-paketti)

1. Lataa julkaisun `Hakola_NetCheck_v0.3.5-win64.zip` (ja halutessasi `SHA256SUMS.txt`) **Releases**-osiosta.
2. Jos lataat koko `--onedir`-paketin `.zip`-tiedostona, pura koko kansio (sisältää `.exe`-tiedoston ja `_internal`-riippuvuuskansion).
3. Käynnistä sovellus (`Hakola_NetCheck_v0.3.5.exe`).

> Huom: `--onedir`-paketissa `.exe` tarvitsee rinnalleen `_internal`-kansion. Jos jaat tai siirrät pelkän `.exe`-tiedoston muualle, varmista että se on käännetty/testattu sellaisenaan tai pidä `_internal` mukana.

### Eheyden tarkistus (SHA-256)

Laske ladatun `.zip`-paketin tiiviste PowerShellissä ja vertaa sitä julkaisun `SHA256SUMS.txt`-tiedostoon:

```powershell
Get-FileHash .\Hakola_NetCheck_v0.3.5-win64.zip -Algorithm SHA256
