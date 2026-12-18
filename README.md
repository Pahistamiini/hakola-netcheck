# Hakola NetCheck



Kevyt Windows-työpöytäsovellus (CustomTkinter) salasanavuotojen, TLS/HTTPS-varmennusten sekä tiedostojen SHA-256-eheyden tarkistamiseen.



**Versio:** `v0.3.5`



## Ominaisuudet



**Salasanatarkistus (HIBP Pwned Passwords):** Tarkistaa k-anonymity-periaatteella (vain SHA-1-tiivisteen 5 ensimmäistä merkkiä lähetetään), esiintyykö salasana vuotoaineistoissa.
**TLS- ja otsikkotarkistus:** Selvittää DNS-haun, TLS-version, varmenteen voimassaolon, Subject/Issuer-tiedot, SAN-nimet sekä perusotsikot (`Strict-Transport-Security`, `X-Content-Type-Options`, `Content-Security-Policy`).
**SHA-256-laskenta ja vertailu:** Laskee paikallisten tiedostojen SHA-256-tiivisteen ja vertaa sitä halutessasi julkaisijan ilmoittamaan summaan.
**Sähköposti (selain):** Avaa Have I Been Pwnedin verkkosivun suoraan selaimessa (ei maksullista API-hakua).
**Paikallinen historia ja vienti:** Tallentaa tarkistuslokin SQLite-tietokantaan (`%APPDATA%\HakolaNetCheck\history.db`) ilman salasanoja ja mahdollistaa tulosten kopioinnin sekä TXT- ja JSON-viennin.


## Käyttö (valmis Windows-paketti)



Lataa julkaisun `.zip`-paketti **Releases**-osiosta.
Pura koko kansio (sisältää `.exe`-tiedoston ja `_internal`-riippuvuuskansion).
Käynnistä sovellus suoraan kansiosta (esim. `Hakola_NetCheck_v0.3.5.exe`).


> Huom: `--onedir`-paketissa `.exe` tarvitsee rinnalleen `_internal`-kansion. Jos siirrät pelkän `.exe`-tiedoston muualle, se ei käynnisty.



## Eheyden tarkistus (SHA-256)



Laske ladatun paketin tiiviste PowerShellissä ja vertaa sitä julkaisun `SHA256SUMS.txt`-tiedostoon:



```powershell

Get-FileHash .\Hakola_NetCheck_v0.3.5.exe -Algorithm SHA256

```



## Kehitys ja paketointi



Riippuvuudet:



`customtkinter`
`requests`
`certifi`


Kääntäminen PyInstallerilla (`--onedir`, kuvake `icon.ico` mukana):



```powershell

& C:\Tools\PyInstaller\.venv\Scripts\pyinstaller.exe --noconfirm --clean --onedir --windowed --name "Hakola_NetCheck_v0.3.5" --icon ".\icon.ico" --add-data "icon.ico;." --collect-all customtkinter --collect-all certifi .\hakola_darkweb_check.py

```



## Tietosuoja ja rajoitteet



Tarkistushistoria säilytetään vain paikallisesti tällä koneella.
Kelvollinen TLS-varmenne kertoo salatusta yhteydestä, ei siitä etteikö sivusto voisi olla huijaus- tai kalastelusivusto.


## Lisenssi



Lisää tähän projektisi lisenssi (esim. MIT).
