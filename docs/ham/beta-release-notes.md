**Testfirmware for benk og prøvedrift. Ikke for faste repeatere.**
Bygget automatisk fra grenen `ham` (commit i tittelen) etter at alle tester var grønne. Erstattes ved neste push.

- Krever amatørlisens. Noden sender ingenting før navnet inneholder et gyldig kallesignal (f.eks. `LA8DKA-4 Benk`).
- Ingen kryptering. Alt innhold kan leses av alle (kallesignal i hver pakke).
- Låst til 433,600–434,000 MHz. Standard radio: EU 433 (Narrow), 433,650 MHz / 62,5 kHz / SF8 / CR8.
- Mangler fortsatt: vakthund, sendetidstak og fjernstopp (§ 7). Derfor ikke på faste repeatere.
- Protokolldokumentet er ikke publisert ennå.

**Hvilken fil?**

| Kort | Bruk | Fil |
|---|---|---|
| T-Beam SX1262 | repeater | `Tbeam_SX1262_repeater_ham-…-merged.bin` |
| T-Beam SX1262 | companion BLE | `Tbeam_SX1262_companion_radio_ble_ham-…-merged.bin` |
| T3 V1.6.x | companion BLE / USB | `LilyGo_TLora_V2_1_1_6_companion_radio_ble_ham-…-merged.bin` / `…_usb_ham-…-merged.bin` |
| T-Echo | repeater / companion BLE / USB | `LilyGo_T-Echo_…_ham-….uf2` |

ESP32 (T-Beam, T3): bruk `-merged.bin` ved ny installasjon (sletter alt). Veiledning for Windows: [docs/ham/flashing-windows.md](https://github.com/hanseinar/MeshCore-Ham/blob/ham/docs/ham/flashing-windows.md).
T-Echo: dobbeltklikk reset, kopier `.uf2` til USB-disken.
Kontroll av filer: `SHA256SUMS.txt`.

---
*English:* Ham radio (70 cm, Norway) test firmware for MeshCore, bench use only. Unencrypted VER_4 packets with callsigns. Requires an amateur licence and a callsign in the node name. Not for fixed repeaters yet (no watchdog/stop functions).
