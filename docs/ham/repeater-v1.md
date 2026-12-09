# Ham mode repeater, version 1 (bench test)

Firmware targets: `LilyGo_T-Echo_repeater_ham`, `Tbeam_SX1262_repeater_ham`.
Built by CI (`.github/workflows/ham-ci.yml`, job `firmware-ham`); the files are in the
workflow artifact with the same name (`.uf2`/`.zip` for T-Echo, `.bin`/`-merged.bin` for T-Beam).

Version 1 is for the bench and trial use, **not for fixed mountain repeaters** (stop and
watchdog, spec chapter 5, come in version 2).

## What differs from a normal repeater

| Area | Ham mode V1 |
|---|---|
| Packets | VER_4 only, no encryption, OP and STN callsign blocks (spec 1) |
| Callsign | first whole word in the node name that is a valid callsign, e.g. `LA8DKA-4 Test`. Must be within the part of the name the advert sends (23 chars if the advert can carry a position, else 31). Without it the node transmits **nothing** |
| STN | every frame the node sends, own or forwarded, carries its own callsign as STN |
| Radio | default 433.650 MHz, 62.5 kHz, SF8, CR8 (the "EU 433 (Narrow)" preset in the MeshCore apps). The whole signal must be inside 433.600–434.000 MHz with 5 kHz margin. Checked at start, in `set radio`, `set freq`, `tempradio`, and before every transmission. Outside: TX blocked, receive still works |
| Admin | **only locally over USB/serial**. CLI commands received over radio are answered with `Err - remote CLI off (ham V1: USB only)` |
| Login | no password. ANON_REQ type `0x00`: key in the access list gets its stored role, unknown key becomes a temporary guest (status, neighbours, owner info, battery telemetry). Password text is refused |
| Passwords | `password`, `set/get guest.password`, `set/get ro.password` give an error |

## First start

Serial terminal at 115200 baud. The node prints at start:

    HAM-NO: WAITING: no callsign, call -, 433.65 MHz 62.5 kHz, seg 433600-434000 kHz, ...

Set a name with a callsign (no reboot needed):

    set name LA8DKA-4 Bench A
    ham status

`ham status` shows: state, callsign with node id, active frequency and bandwidth, segment,
and counters `rej rx` (frames refused by the receive filter), `tx a/b/c/d` (blocked by radio
check / no callsign / too long with own STN / too long to forward), `login` (refused ANON_REQ).

Add an admin key locally (for later versions and for role tests):

    setperm <pubkey-hex> 3

## Radio commands

    set radio 433.800,125,8,5     (local only, reboot to apply)
    set freq 433.775              (local only, reboot to apply)
    tempradio 433.700,62.5,8,5,10 (checked, reverts after 10 min)

Allowed bandwidths: 7.8, 10.4, 15.6, 20.8, 31.25, 41.7, 62.5, 125 kHz. Edges with margin:
125 kHz 433.6675–433.9325, 62.5 kHz 433.63625–433.96375 MHz.

## Norsk sammendrag

Repeater for benk og prøvedrift, ikke faste fjellrepeatere. Kallesignal i nodenavnet
(`set name LA8DKA-4 Benk A`), ellers sender noden ingenting. Låst til 433,600–434,000 MHz med
hele signalet og 5 kHz margin. Administrasjon bare over USB. Innlogging uten passord: kjent
nøkkel får rollen i tilgangslisten, ukjent nøkkel blir gjest. `ham status` viser tilstand og
tellere.
