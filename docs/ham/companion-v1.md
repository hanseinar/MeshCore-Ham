# Ham mode companion, version 1 (bench test)

Firmware targets: `LilyGo_T-Echo_companion_radio_ble_ham`, `LilyGo_T-Echo_companion_radio_usb_ham`,
`Tbeam_SX1262_companion_radio_ble_ham`. Built by CI (`.github/workflows/ham-ci.yml`, job
`firmware-ham`); the files are in the workflow artifact with the same name.

Works with the ordinary MeshCore apps (official app, MeshCore Open). The companion protocol
over BLE/USB is unchanged; everything ham specific happens in the firmware.

## What differs from a normal companion

| Area | Ham mode V1 |
|---|---|
| Packets | VER_4 only, no encryption, OP and STN callsign blocks (spec 1) |
| Callsign | first whole word in the node name that is a valid callsign, e.g. `LA8DKA-7 Hans`. Must be within the part of the name the advert sends (23 chars if the advert can carry a position, else 31). The factory name (key hex) is never a callsign: a new node is **silent** until it has a name with a callsign |
| Set name | `CMD_SET_ADVERT_NAME` (app) and `set name` (CLI) **refuse** a name without a valid callsign; the name is not stored. A location setting that would push the callsign out of the advert part is refused too |
| Radio | default 433.650 MHz, 62.5 kHz, SF8, CR8 (the "EU 433 (Narrow)" preset in the MeshCore apps). Can be changed from the app (`CMD_SET_RADIO_PARAMS`): the whole signal must be inside 433.600–434.000 MHz with 5 kHz margin, otherwise the app gets an error and nothing is stored. Checked at start and before every transmission. Client repeat only inside the segment |
| Login | "Log in" in the app works. The password the app sends is **dropped in the firmware** and never sent on air; the login is ANON_REQ with type `0x00` (spec 4.2, 6.4). The repeater gives the role stored for this key, or guest |
| ANON_REQ | app data is translated to the explicit type field: login (blank or password text) becomes `0x00`, regions/owner/clock (`0x01`–`0x03`) are sent unchanged, other values are refused |
| Refused commands | `CMD_SEND_RAW_DATA` (25) and `CMD_SEND_RAW_PACKET` (65): `ERR_CODE_UNSUPPORTED_CMD` |
| Without callsign or with radio outside the segment | every command that would transmit (messages, adverts, login, requests, trace, discovery, share contact) gets `ERR_CODE_BAD_STATE`, so the app shows an error instead of a message that never goes out |
| Remote CLI | CLI commands from a contact with remote CLI allowed are answered with `Err - remote CLI off (ham V1: USB only)` |
| DM length | with an 11 character callsign (`JWX/LA1ABCD`) a 160 byte DM is one byte too long; the text is cut to 159 bytes at a UTF-8 boundary (spec 1.6). Channel messages always fit |
| Contact export | the node's own advert is exported with its own STN, so another ham companion can import it. Only VER_4 adverts can be imported |
| Device info | the board name field reads e.g. `LilyGo T-Echo HAM-NO` (spec 6.6); `ver` in the CLI shows `HAM-NO` |

## Radio preset

The default is the same as the app preset **EU 433 (Narrow)**: 433.650 MHz, 62.5 kHz, SF8, CR8
(chosen 2026-12-09, so new operators can pick it in the app's setup wizard). The other app
presets (EU 869.618, US, ...) are outside the segment and are refused. Note: ordinary MeshCore
users on 433 MHz licence-free (SRD) use the same preset. Their VER_1 packets are refused by ham
nodes (counter `rej rx`), but both nets share the channel's airtime.

## CLI (USB rescue CLI or `CMD_RUN_CLI_COMMAND`)

    set name LA8DKA-7 Hans
    ham status
    set radio 433.800,125,8,5
    ver

`ham status` shows: state (`TX on`, `WAITING: no callsign`, `WAITING: frequency outside
segment`), callsign with node id, stored frequency and bandwidth, segment, and counters
`rej rx` (frames refused by the receive filter), `tx a/b/c` (blocked by radio check / no
callsign / too long with own STN), `auth` (addressed to us, HMAC did not match), `cmd`
(app commands refused by the ham filter).

## Not in V1

- Transmit power limit for an external PA (`ham.pa.gain`, `ham.max.out`, spec 6.2). Without a PA the SX1262 gives at most 22 dBm (0.16 W).
- Room server login with `sync_since`: room servers are not built in ham mode yet.

## Norsk sammendrag

Companion for benk og prøvedrift, brukes med vanlige MeshCore-apper. Kallesignal i nodenavnet
(`LA8DKA-7 Hans`); navn uten gyldig kallesignal avvises i appen og lagres ikke, og uten
kallesignal sender noden ingenting. Radio kan endres fra appen, men bare innenfor
433,600–434,000 MHz med hele signalet og 5 kHz margin; ellers feil i appen. «Logg inn» virker,
men passordet forkastes i firmware og sendes aldri. Råpakker avvises. `ham status` viser
tilstand og tellere.
