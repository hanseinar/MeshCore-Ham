# Flashe MeshCore-Ham på ESP32-kort fra Windows

Gjelder T-Beam (SX1262) og LilyGo T3 V1.6.x (T-LoRa V2.1-1.6). Ikke T-Echo (den bruker `.uf2`-fil, se nederst).
Alt som ligger på kortet fra før (Meshtastic, vanlig MeshCore, innstillinger, nøkler) slettes.

## 1. Filer

Last ned fra **https://github.com/hanseinar/MeshCore-Ham/releases/tag/ham-beta** (ingen innlogging). Siden har alltid siste testversjon.

Legg firmwarefila i `C:\mc433`. Bruk fila som slutter på **`-merged.bin`** (bootloader, partisjoner og firmware i én fil).

| Kort | Bruk | Fil (navnet starter med) |
|---|---|---|
| T-Beam SX1262 | repeater | `Tbeam_SX1262_repeater_ham` |
| T-Beam SX1262 | companion, Bluetooth | `Tbeam_SX1262_companion_radio_ble_ham` |
| T3 V1.6.x | companion, Bluetooth | `LilyGo_TLora_V2_1_1_6_companion_radio_ble_ham` |
| T3 V1.6.x | companion, USB | `LilyGo_TLora_V2_1_1_6_companion_radio_usb_ham` |

## 2. Python og esptool (én gang)

Åpne PowerShell og kjør:

    winget install -e --id Python.Python.3.12

Lukk PowerShell og åpne et nytt vindu. Deretter:

    python -m pip install --upgrade esptool pyserial

Kontroll:

    python -m esptool version

Hvis `python` ikke finnes: installer Python fra python.org og huk av for «Add python.exe to PATH».

## 3. Finn COM-porten

Kjør dette **uten** kortet tilkoblet, koble til kortet med USB-kabel, og kjør det igjen:

    python -m serial.tools.list_ports -v

Porten som dukker opp andre gang, er kortet (for eksempel `COM7`). Bytt ut `COMxx` med den i stegene under.

Dukker ingen ny port opp:
- Prøv en annen kabel. Mange USB-kabler er bare for lading.
- Kortet trenger driver for USB-brikken. T-Beam og T3 har som regel CH9102 (driver «CH343SER» fra WCH) eller CP210x (driver fra Silicon Labs). Se i Enhetsbehandling under «Andre enheter» om det står en ukjent enhet.

## 4. Kontroller kontakt med kortet

    python -m esptool --port COMxx flash-id

Svaret skal vise brikketype (ESP32) og flashstørrelse. Feiler det med «Failed to connect», se «Feil» under.

## 5. Slett alt på kortet

    python -m esptool --port COMxx erase-flash

Tar 10 til 60 sekunder.

## 6. Skriv ny firmware

    cd C:\mc433
    python -m esptool --port COMxx --baud 460800 write-flash 0x0 FILNAVN-merged.bin

Bytt ut `FILNAVN-merged.bin` med hele filnavnet. Tips: skriv starten av navnet og trykk Tab.
Kortet starter på nytt når skrivingen er ferdig.

## 7. Etter flashing

Kortet sender **ingenting** før det har fått et navn med gyldig kallesignal.

**Repeater (T-Beam):** åpne seriellkonsollen:

    python -m serial.tools.miniterm --rts 0 --dtr 0 COMxx 115200

(`--rts 0 --dtr 0` hindrer at kortet starter på nytt eller går i nedlastingsmodus. Avslutt med `Ctrl+]`.)
Skriv kommandoene og trykk Enter etter hver:

    set name LA8DKA-4 Stedsnavn
    ham status

`ham status` skal vise `TX on`. Bruk ditt eget kallesignal og en node-ID (tallet etter bindestreken, 1–15).

Klokka: kjør `clkreboot`, koble til konsollen igjen, og send `time <epoch>`. Epoch får du i et eget PowerShell-vindu:

    [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()

**Companion:** koble til med MeshCore-appen (Bluetooth) eller web-appen app.meshcore.nz (USB). Sett navn med kallesignal først, for eksempel `LA8DKA-7 Hans`. Radio: velg **EU 433 (Narrow)**. T3: sendeeffekt maks 20 dBm.

## Feil

- **«Failed to connect»:** hold inne BOOT-knappen (IO0) på kortet, trykk og slipp RST, slipp BOOT, og kjør kommandoen på nytt. Ikke alle kort har BOOT-knapp; prøv da først en annen kabel eller USB-port.
- **Skrivingen stopper midt i:** kjør steg 6 igjen med `--baud 115200`.
- **«Access denied» / porten er opptatt:** lukk alt annet som bruker porten (miniterm, web-flasher, Arduino, Cura og lignende).
- **Ingen tekst i konsollen:** trykk Enter én gang. Sjekk at det er riktig COM-port og 115200.

## T-Echo

T-Echo bruker ikke esptool. Dobbeltklikk reset-knappen raskt: kortet dukker opp som en USB-disk. Kopier `.uf2`-fila (`LilyGo_T-Echo_…_ham`) til disken. Kortet starter på nytt av seg selv.
