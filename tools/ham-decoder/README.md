# MeshCore amateur mode (VER_4): reference decoder and test vectors

Open reference decoder for MeshCore amateur radio mode (payload version VER_4, 70 cm,
433.6–434.0 MHz). Nothing in VER_4 is encrypted. The decoder reads every VER_4 packet
without keys and shows all content, including both callsigns: **OP** (the node that made
the packet) and **STN** (the station that put it on the air). Authentication tags are shown
as "not checked" unless a key is given.

License: MIT, as MeshCore.

## Files

| File | Content |
|---|---|
| `ham_decode.py` | Decoder. Python 3, standard library only for decoding |
| `testvectors.json` | Keys, derived keys and example packets with expected decoded result |
| `gen_vectors.py` | Makes `testvectors.json` and `test/test_ham_vectors/vectors.inc` from the specification, independent of firmware and decoder (needs `cryptography`) |
| `test_decoder.py` | Decoder tests against `testvectors.json` |

The firmware test `test/test_ham_vectors` uses the same example packets: the firmware must
parse them, create identical payloads, accept their tags and signatures, and drop the
rejected examples.

## Use

```
python3 ham_decode.py c9017e164c4139525054464c4138444b41cd0388201408a6bc0000006500486569
python3 ham_decode.py -f packets.txt          # one hex packet per line, '#' starts a comment
python3 ham_decode.py --raw packet.bin        # raw LoRa payload, one packet per file
some_sdr_tool | python3 ham_decode.py -       # hex lines on standard input
python3 ham_decode.py --json ...              # JSON output, a list with one object per packet
```

Hex may contain spaces or `:`. Exit code 0 when every packet was accepted, 2 when at least one
was discarded or not readable.

Example output:

```
TXT_MSG FLOOD  OP LA8DKA-4  STN LA9RPT-1  (33 bytes, hash a399efaf940dfd9e)
  path 1 x 1 byte: 7e
  dest         cd
  src          03
  timestamp    2023-09-12T06:06:56Z (1694498816)
  txt_type     0x00 plain
  attempt      0
  text         Hei
  HMAC-6       88201408a6bc  not checked (no key)
```

### Keys (optional, all repeatable)

| Option | Effect |
|---|---|
| `--secret HEX` | shared secret S of a node pair (32 bytes): checks HMAC on REQ, RESPONSE, TXT_MSG, PATH, ANON_REQ |
| `--seed HEX` + `--peer HEX` | own node seed and peer public keys: S is computed (ECDH). `--seed` alone checks ANON_REQ to that node |
| `--psk HEX` | channel PSK (16 bytes) |
| `--channel NAME` | hashtag channel, e.g. `#test` |
| `--region NAME` | region for transport codes, e.g. `rogaland` |

The Public channel is always known. Status values: `ok`, `fail` (key for that pair or channel
is known and the tag does not match), `no_matching_key` (keys given, none matched),
`not_checked` (no key).

### Optional package

`cryptography` (tested with 50.0.1) adds the Ed25519 signature check on ADVERT and ECDH for
`--seed`. Without it every packet is still decoded in full.

## Tests

```
python3 -m unittest -v tools/ham-decoder/test_decoder.py
python3 tools/ham-decoder/gen_vectors.py --check     # generated files are up to date
```

Both run in CI (`.github/workflows/ham-ci.yml`, job `decoder-python`).

## Example packets

`testvectors.json`, key `packets`: one or more for every packet type (node A = `LA8DKA-4`,
node B = `LB1XX`, repeater `LA9RPT-1`, timestamp `0x65000000`). Includes a frame with transport
code, and a 255-byte frame with the longest valid callsign (11 characters). Key `rejected`:
frames a VER_4 node discards (VER_1, RAW_CUSTOM, unknown type, missing or invalid STN/OP,
truncated, reserved path mode, over 255 bytes), with the reason.

## Norsk sammendrag

Åpen referansedekoder for MeshCore amatørmodus (VER_4). Leser alle pakker uten nøkler og viser
alt innhold, også OP (operatør) og STN (stasjon). HMAC og kanal-MAC vises som «not checked» når
nøkkel mangler. Dekoding bruker bare Pythons standardbibliotek; `cryptography` er valgfritt og
gir kontroll av ADVERT-signatur og ECDH fra nodens frø. Eksempelpakkene i `testvectors.json`
brukes både av dekodertestene og av firmwaretesten `test/test_ham_vectors`.
