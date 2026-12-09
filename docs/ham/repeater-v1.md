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
| Admin | locally over USB/serial, and over radio from a key with the admin role (from M7, see "Remote administration") |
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

## Remote administration (M7, spec 4.4, 4.5, 2.3)

An admin sends CLI commands from the app's remote console after login. Command and reply go in
clear text with an HMAC; anyone listening can read both.

1. Add the admin key locally: `setperm <pubkey-hex> 3` (full 64 hex chars). Recommended: at
   least two admins per repeater. More admins, or `setperm <key> 0` to remove one, can then also
   be done by an admin over radio.
2. Log in from the app (any password or none; it is not sent). The role comes from the list.
3. Use the remote console as with a normal repeater.

Replay protection, per admin key:

| Command timestamp | Result |
|---|---|
| higher than the last accepted | executed; the timestamp is written to flash (`/ham_admin_ts`) **before** the command runs |
| same, same text | retry: ACK only, not executed, no reply |
| same, other text | rejected |
| lower, or 0 | rejected |

The stored timestamp survives restarts, so a recorded command cannot be replayed later. The
app sets its clock from the phone, so the admin's phone clock must be right. If a key has sent
a timestamp far in the future, later commands from it are rejected: remove and re-add the key
locally does **not** reset this (the stored value is kept on purpose); the file can be removed
with `erase` (local) or by formatting. If the file is corrupt at start, every admin's floor is
set to the repeater's current clock and a line is printed on serial.

Not allowed over radio (error reply, local only): `set prv.key`, `get prv.key`, `set radio`,
`set freq`, `erase`, `get acl`, `log`; passwords and bridge settings are refused everywhere.
`tempradio` over radio is checked against the segment and reverts by itself. A remote command
that would remove the callsign from the advert name (`set name`, `set advert.loc`) is undone
with an error, because the node would go silent and could only be reached over USB.

HMAC failure lockout (RAM only, cleared by a restart):

- 10 wrong HMACs from the same sender prefix within 10 minutes: packets from that prefix are
  ignored for 10 minutes (not checked, not processed, still forwarded).
- More than 30 wrong HMACs from all senders within 10 minutes: logins, requests and admin
  commands are not checked for 10 minutes. This also locks out real admins for that time.
- Both events are printed on serial (`HAM-NO: ...`). `ham auth` shows the counters:

      auth fail N badkey N, blocks N (now N), pauses N (active), ignored N, admin rej N retry N storefail N

## Radio commands

    set radio 433.800,125,8,5     (local only, reboot to apply)
    set freq 433.775              (local only, reboot to apply)
    tempradio 433.700,62.5,8,5,10 (checked, reverts after 10 min)

Allowed bandwidths: 7.8, 10.4, 15.6, 20.8, 31.25, 41.7, 62.5, 125 kHz. Edges with margin:
125 kHz 433.6675–433.9325, 62.5 kHz 433.63625–433.96375 MHz.

## Norsk sammendrag

Repeater for benk og prøvedrift, ikke faste fjellrepeatere. Kallesignal i nodenavnet
(`set name LA8DKA-4 Benk A`), ellers sender noden ingenting. Låst til 433,600–434,000 MHz med
hele signalet og 5 kHz margin. Administrasjon lokalt over USB, og fra M7 over radio fra nøkkel
med adminrolle (`setperm <nøkkel> 3` lokalt først). Gjentakelsesvern per adminnøkkel med
tidsstempel lagret i flash; hemmeligheter og `set radio`/`set freq` bare lokalt; kommando som
fjerner kallesignalet fra navnet over radio, angres. HMAC-feilsperre: 10 feil fra samme prefiks
på 10 min gir 10 min sperre for prefikset, over 30 feil totalt gir 10 min pause for innlogging,
forespørsler og admin. `ham status` og `ham auth` viser tilstand og tellere. Innlogging uten
passord: kjent nøkkel får rollen i tilgangslisten, ukjent nøkkel blir gjest.
