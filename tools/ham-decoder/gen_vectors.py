#!/usr/bin/env python3
"""Generate test vectors for MeshCore amateur mode (VER_4).

Independent of MeshCore code and of the decoder: frames are built here from the
specification (chapter 1, 2 and 1a) with Python 'cryptography' and the standard library.

Writes:
  tools/ham-decoder/testvectors.json        keys, derived keys, example packets with expected result
  test/test_ham_vectors/vectors.inc         the same example packets as C++ data for the firmware test

  python3 gen_vectors.py           write both files
  python3 gen_vectors.py --check   exit 1 if the files in the repo differ from what this script makes

Everything is deterministic (fixed seeds, fixed timestamps, fixed "random" bytes; Ed25519 is
deterministic), so the output is identical on every run.
"""
import base64, hashlib, hmac, json, os, struct, sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives import serialization as ser

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
JSON_OUT = os.path.join(HERE, "testvectors.json")
INC_OUT = os.path.join(ROOT, "test", "test_ham_vectors", "vectors.inc")

P = 2**255 - 19

# ---------------------------------------------------------------- crypto (spec 1a.2)

def ed_pub(seed):
    return Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)

def mc_prv(seed):
    h = bytearray(hashlib.sha512(seed).digest())
    h[0] &= 248; h[31] &= 63; h[31] |= 64
    return bytes(h)

def ed_to_x(pub):
    y = int.from_bytes(pub, 'little') & ((1 << 255) - 1)
    return ((1 + y) * pow(1 - y, P - 2, P) % P).to_bytes(32, 'little')

def shared(prv, peer_pub):
    return X25519PrivateKey.from_private_bytes(prv[:32]).exchange(X25519PublicKey.from_public_bytes(ed_to_x(peer_pub)))

def hm(k, m): return hmac.new(k, m, hashlib.sha256).digest()
def sha(*parts): return hashlib.sha256(b"".join(parts)).digest()

seedA = bytes(range(32)); seedB = bytes(range(0x80, 0xA0))
pubA, pubB = ed_pub(seedA), ed_pub(seedB)
prvA, prvB = mc_prv(seedA), mc_prv(seedB)
S = shared(prvA, pubB)
assert S == shared(prvB, pubA)
K_dm = hm(S, b"MC-HAM-1 dm")

public_psk = base64.b64decode("izOH6cXN6mrJ5e26oRXNcg==")
hashtag_psk = hashlib.sha256(b"#test").digest()[:16]

def k_chan(psk): return hm(psk, b"MC-HAM-1 chan")

# ---------------------------------------------------------------- frame (spec 1.2, 1.3)

TYPES = ["REQ", "RESPONSE", "TXT_MSG", "ACK", "ADVERT", "GRP_TXT", "GRP_DATA", "ANON_REQ",
         "PATH", "TRACE", "MULTIPART", "CONTROL"]
T = {n: i for i, n in enumerate(TYPES)}
ROUTES = ["TRANSPORT_FLOOD", "FLOOD", "DIRECT", "TRANSPORT_DIRECT"]
R = {n: i for i, n in enumerate(ROUTES)}

def hdr(route, ptype, ver=3): return (ver << 6) | (ptype << 2) | route

def block(call, ssid=0): return bytes([(ssid << 4) | len(call)]) + call.encode()

def call_text(call, ssid): return call if ssid == 0 else "%s-%d" % (call, ssid)

def frame(header, path, stn, payload, path_len=None, transport=None):
    if path_len is None: path_len = len(path)
    f = bytes([header])
    if transport is not None: f += struct.pack("<HH", *transport)
    return f + bytes([path_len]) + path + stn + payload

def tag(key, header, before, after, n):
    return hm(key, bytes([header & 0xFC]) + before + after)[:n]

def packet_hash(ptype, payload, path_len):
    return sha(bytes([ptype]), bytes([path_len]) if ptype == T["TRACE"] else b"", payload)[:8]

def transport_code(region, ptype, payload):
    name = region if region[:1] == "#" else "#" + region
    key = sha(name.encode())[:16]
    c = struct.unpack("<H", hm(key, bytes([ptype]) + payload)[:2])[0]
    return 1 if c == 0 else (0xFFFE if c == 0xFFFF else c)

TS = 0x65000000            # timestamp used in all examples: 2023-09-12T06:06:56Z
TS_B = struct.pack("<I", TS)
OP_A = ("LA8DKA", 4)       # node A
OP_B = ("LB1XX", 0)        # node B
RPT = ("LA9RPT", 1)        # a repeater in between

packets = []    # accepted examples
firmware = []   # C++ data

def add(name, header, path, stn, payload, fields, auth, note, path_len=None, transport=None,
        create=None, auth_with_keys=None):
    """create: how the firmware test rebuilds the payload with Mesh (None = not rebuilt)."""
    f = frame(header, path, block(*stn), payload, path_len, transport)
    assert len(f) <= 255
    ptype = (header >> 2) & 0x0F
    pl = path_len if path_len is not None else len(path)
    hs = (pl >> 6) + 1
    exp = {
        "ok": True,
        "header": {"version": 3, "route": ROUTES[header & 3], "type": TYPES[ptype]},
        "transport_codes": list(transport) if transport is not None else None,
        "path": {"hash_size": hs, "hash_count": pl & 63, "bytes": path.hex()},
        "stn": call_text(*stn),
        "op": None,
        "packet_hash": packet_hash(ptype, payload, pl).hex(),
        "fields": fields,
        "auth": auth,
    }
    op_len = payload[0] & 15
    exp["op"] = call_text(payload[1:1 + op_len].decode(), payload[0] >> 4)
    item = {"name": name, "note": note, "frame": f.hex(), "expected": exp}
    if auth_with_keys is not None:
        item["expected_auth_with_keys"] = auth_with_keys
    packets.append(item)
    firmware.append({"name": name, "frame": f, "payload": payload, "create": create})

def dm_payload(ptype, op, dest, src, data, header):
    before = block(*op) + bytes([dest[0], src[0]])
    t = tag(K_dm, header, before, data, 6)
    return before + t + data, t

def ts_field(): return {"value": TS, "utc": "2023-09-12T06:06:56Z"}

# 1. REQ A -> B, direct over two hops, get stats
h = hdr(R["DIRECT"], T["REQ"])
data = TS_B + b"\x01"
pl, t = dm_payload(T["REQ"], OP_A, pubB, pubA, data, h)
add("REQ", h, bytes([0x7e, 0xcd]), OP_A, pl,
    {"dest": "cd", "src": "03", "timestamp": ts_field(), "req_type": {"value": 1, "name": "get stats"}, "req_data": ""},
    {"kind": "HMAC-6", "tag": t.hex(), "status": "not_checked"},
    "Request A->B sent direct over path 7e,cd. STN = OP: A sends its own packet.",
    create={"fn": "datagram", "type": T["REQ"], "data": data},
    auth_with_keys={"status": "ok", "key": "S_AB"})

# 2. RESPONSE B -> A, flood, after one hop
h = hdr(R["FLOOD"], T["RESPONSE"])
data = TS_B + bytes.fromhex("0a0b0c0d")
pl, t = dm_payload(T["RESPONSE"], OP_B, pubA, pubB, data, h)
add("RESPONSE", h, bytes([0x7e]), RPT, pl,
    {"dest": "03", "src": "cd", "tag": TS, "content": "0a0b0c0d"},
    {"kind": "HMAC-6", "tag": t.hex(), "status": "not_checked"},
    "Response B->A, flood, forwarded once by LA9RPT-1 (STN), OP stays B.",
    create={"fn": "datagram", "type": T["RESPONSE"], "data": data},
    auth_with_keys={"status": "ok", "key": "S_AB"})

# 3. TXT_MSG A -> B, the M1d fixed vector, forwarded once
h = hdr(R["FLOOD"], T["TXT_MSG"])
data = TS_B + b"\x00" + b"Hei"
pl, t = dm_payload(T["TXT_MSG"], OP_A, pubB, pubA, data, h)
assert pl.hex() == "464c4138444b41cd0388201408a6bc0000006500486569"
add("TXT_MSG", h, bytes([0x7e]), RPT, pl,
    {"dest": "cd", "src": "03", "timestamp": ts_field(), "txt_type": {"value": 0, "name": "plain"}, "attempt": 0, "text": "Hei"},
    {"kind": "HMAC-6", "tag": t.hex(), "status": "not_checked"},
    "Direct message A->B 'Hei' (M1d fixed vector), forwarded once by LA9RPT-1.",
    create={"fn": "datagram", "type": T["TXT_MSG"], "data": data},
    auth_with_keys={"status": "ok", "key": "S_AB"})

# 4. ACK from B for message 3: SHA-256(timestamp || flags || text || sender pubkey)[0..3] + attempt + random
ack = sha(TS_B + b"\x00" + b"Hei", pubA)[:4] + bytes([0x00, 0x5a])
pl = block(*OP_B) + ack
add("ACK", hdr(R["FLOOD"], T["ACK"]), b"", OP_B, pl,
    {"ack_hash": ack[:4].hex(), "attempt": 0, "random": "5a"},
    {"kind": "none"},
    "ACK from B for message 'Hei': hash 4 + attempt + 1 random byte (6 bytes).",
    create={"fn": "ack", "data": ack})

# 5. ADVERT from A, the M1d fixed vector (signature covers OP)
app = bytes([0x81]) + b"LA8DKA-4 Test"
before_sig = block(*OP_A) + pubA + TS_B
sig = Ed25519PrivateKey.from_private_bytes(seedA).sign(before_sig + app)
pl = before_sig + sig + app
add("ADVERT", hdr(R["FLOOD"], T["ADVERT"]), b"", OP_A, pl,
    {"pubkey": pubA.hex(), "timestamp": ts_field(),
     "app_data": {"flags": 0x81, "node_type": "chat", "name": "LA8DKA-4 Test"}},
    {"kind": "Ed25519", "signature": sig.hex(), "status": "ok"},
    "Advert from A (M1d fixed vector). Signed message = OP || pubkey || timestamp || app_data.",
    create={"fn": "advert", "data": app})

# 6. ADVERT from B as repeater with location, zero hop
app = bytes([0x92]) + struct.pack("<ii", 59234500, 6123400) + b"LB1XX Test"
before_sig = block(*OP_B) + pubB + TS_B
sig = Ed25519PrivateKey.from_private_bytes(seedB).sign(before_sig + app)
pl = before_sig + sig + app
add("ADVERT_LOCATION", hdr(R["FLOOD"], T["ADVERT"]), b"", OP_B, pl,
    {"pubkey": pubB.hex(), "timestamp": ts_field(),
     "app_data": {"flags": 0x92, "node_type": "repeater", "lat": 59.2345, "lon": 6.1234, "name": "LB1XX Test"}},
    {"kind": "Ed25519", "signature": sig.hex(), "status": "ok"},
    "Advert from B as repeater with location (flags 0x92).",
    create={"fn": "advert", "data": app})

# 7. GRP_TXT on Public, the M1d fixed vector
h = hdr(R["FLOOD"], T["GRP_TXT"])
data = TS_B + b"\x00" + b"LA8DKA: Hei"
before = block(*OP_A) + sha(public_psk)[:1]
after = pubA[:2] + data
mac = tag(k_chan(public_psk), h, before, after, 2)
pl = before + mac + after
assert pl.hex() == "464c4138444b4111255003a100000065004c4138444b413a20486569"
add("GRP_TXT", h, b"", OP_A, pl,
    {"channel_hash": "11", "channel": "Public", "sender": "03a1", "timestamp": ts_field(),
     "txt_type": {"value": 0, "name": "plain"}, "attempt": 0, "text": "LA8DKA: Hei"},
    {"kind": "channel MAC-2", "tag": mac.hex(), "status": "ok"},
    "Channel message on Public (M1d fixed vector). The decoder knows the Public PSK.",
    create={"fn": "group", "type": T["GRP_TXT"], "psk": public_psk, "data": data})

# 8. GRP_DATA on #test, data type FF00 (testing range)
h = hdr(R["FLOOD"], T["GRP_DATA"])
data = struct.pack("<H", 0xFF00) + bytes([3]) + bytes.fromhex("010203")
before = block(*OP_B) + sha(hashtag_psk)[:1]
after = pubB[:2] + data
mac = tag(k_chan(hashtag_psk), h, before, after, 2)
pl = before + mac + after
add("GRP_DATA", h, b"", OP_B, pl,
    {"channel_hash": "d9", "channel": None, "sender": "cd14", "data_type": 0xFF00, "data_len": 3, "data": "010203"},
    {"kind": "channel MAC-2", "tag": mac.hex(), "status": "not_checked"},
    "Channel data on hashtag channel #test, data type 0xFF00.",
    create={"fn": "group", "type": T["GRP_DATA"], "psk": hashtag_psk, "data": data},
    auth_with_keys={"status": "ok", "channel": "#test"})

# 9. ANON_REQ A -> B, login (type 0x00, no password, spec 1.4 / 6.4)
h = hdr(R["FLOOD"], T["ANON_REQ"])
data = TS_B + b"\x00"
before = block(*OP_A) + pubB[:1] + pubA
t = tag(K_dm, h, before, data, 6)
pl = before + t + data
add("ANON_REQ", h, b"", OP_A, pl,
    {"dest": "cd", "pubkey": pubA.hex(), "timestamp": ts_field(), "req_type": {"value": 0, "name": "login"}, "req_data": ""},
    {"kind": "HMAC-6", "tag": t.hex(), "status": "not_checked"},
    "Anonymous request A->B: login without password (type 0x00).",
    create={"fn": "anon", "data": data},
    auth_with_keys={"status": "ok", "key": "S_AB"})

# 10. PATH B -> A, carrying the ACK of message 3
h = hdr(R["FLOOD"], T["PATH"])
data = bytes([0x02, 0x7e, 0x55, 0x03]) + ack[:4]
pl, t = dm_payload(T["PATH"], OP_B, pubA, pubB, data, h)
add("PATH", h, b"", OP_B, pl,
    {"dest": "03", "src": "cd", "path_len": 2, "path": "7e55", "extra_type": {"value": 3, "name": "ACK"}, "extra": ack[:4].hex()},
    {"kind": "HMAC-6", "tag": t.hex(), "status": "not_checked"},
    "Returned path B->A (path 7e,55) carrying an ACK.",
    create={"fn": "path", "path": bytes([0x7e, 0x55]), "path_len": 2, "extra_type": 3, "extra": ack[:4]},
    auth_with_keys={"status": "ok", "key": "S_AB"})

# 11. PATH without extra: extra_type 0xFF and 4 random bytes
h = hdr(R["FLOOD"], T["PATH"])
data = bytes([0x00, 0xFF]) + bytes.fromhex("a1b2c3d4")
pl, t = dm_payload(T["PATH"], OP_A, pubB, pubA, data, h)
add("PATH_EMPTY", h, b"", OP_A, pl,
    {"dest": "cd", "src": "03", "path_len": 0, "path": "", "extra_type": {"value": 0xFF, "name": "none"}, "extra": "a1b2c3d4"},
    {"kind": "HMAC-6", "tag": t.hex(), "status": "not_checked"},
    "Returned path without content: extra_type 0xFF and 4 random bytes (unique packet hash).",
    auth_with_keys={"status": "ok", "key": "S_AB"})

# 12. TRACE from A, direct, path hashes 7e,cd, one SNR byte collected (10.0 dB)
tr = struct.pack("<II", 0x12345678, 0x9abcdef0) + b"\x00" + bytes([0x7e, 0xcd])
pl = block(*OP_A) + tr
add("TRACE", hdr(R["DIRECT"], T["TRACE"]), bytes([0x28]), RPT, pl,
    {"trace_tag": 0x12345678, "auth_code": 0x9abcdef0, "flags": 0, "hash_size": 1, "hashes": ["7e", "cd"], "snr_db": [10.0]},
    {"kind": "none"},
    "Trace from A over 7e,cd. The packet path holds SNR*4 per hop (0x28 = 10.0 dB), forwarded by LA9RPT-1.",
    create={"fn": "trace", "tag": 0x12345678, "auth": 0x9abcdef0, "flags": 0, "hashes": bytes([0x7e, 0xcd])})

# 13. MULTIPART ACK from B, one more to come
pl = block(*OP_B) + bytes([(1 << 4) | 3]) + ack[:4]
add("MULTIPART", hdr(R["DIRECT"], T["MULTIPART"]), bytes([0x03]), OP_B, pl,
    {"remaining": 1, "inner_type": {"value": 3, "name": "ACK"}, "data": ack[:4].hex(), "ack_hash": ack[:4].hex()},
    {"kind": "none"},
    "Multipart ACK from B, one more part to come.",
    create={"fn": "multiack", "data": ack[:4], "remaining": 1})

# 14. CONTROL DISCOVER_REQ, zero hop
ctl = bytes([0x80, 0x04]) + struct.pack("<II", 0xdeadbeef, 0)
pl = block(*OP_A) + ctl
add("CONTROL", hdr(R["DIRECT"], T["CONTROL"]), b"", OP_A, pl,
    {"sub_type": {"value": 8, "name": "DISCOVER_REQ"}, "prefix_only": False, "type_filter": 4, "tag": 0xdeadbeef, "since": 0},
    {"kind": "none"},
    "Zero-hop discovery request from A for repeaters (type filter bit 2).",
    create={"fn": "control", "data": ctl})

# 15. GRP_TXT with transport code for region #rogaland
h = hdr(R["TRANSPORT_FLOOD"], T["GRP_TXT"])
data = TS_B + b"\x00" + b"LB1XX: Test"
before = block(*OP_B) + sha(hashtag_psk)[:1]
after = pubB[:2] + data
mac = tag(k_chan(hashtag_psk), h, before, after, 2)
pl = before + mac + after
code = transport_code("rogaland", T["GRP_TXT"], pl)
add("GRP_TXT_REGION", h, b"", OP_B, pl,
    {"channel_hash": "d9", "channel": None, "sender": "cd14", "timestamp": ts_field(),
     "txt_type": {"value": 0, "name": "plain"}, "attempt": 0, "text": "LB1XX: Test"},
    {"kind": "channel MAC-2", "tag": mac.hex(), "status": "not_checked"},
    "Channel message on #test, flood limited to region #rogaland (transport code).",
    transport=(code, 0),
    create={"fn": "group", "type": T["GRP_TXT"], "psk": hashtag_psk, "data": data},
    auth_with_keys={"status": "ok", "channel": "#test", "region": "#rogaland"})

# 16. Longest legal frame: 2-byte path hashes 31 x 2 = 62 bytes, longest callsign as STN
op_long = ("JWX/LA1ABCD", 15)
h = hdr(R["FLOOD"], T["GRP_TXT"])
path = bytes(range(0xA0, 0xA0 + 62))
stn = op_long
fixed = 1 + 1 + 62 + 12   # header, path_len, path, STN
data_len = 255 - fixed - (12 + 1 + 2 + 2)
text = (b"JWX/LA1ABCD: " + b"x" * 200)[:data_len - 5]
data = TS_B + b"\x00" + text
before = block(*op_long) + sha(public_psk)[:1]
after = pubA[:2] + data
mac = tag(k_chan(public_psk), h, before, after, 2)
pl = before + mac + after
add("MAX_FRAME", h, path, stn, pl,
    {"channel_hash": "11", "channel": "Public", "sender": "03a1", "timestamp": ts_field(),
     "txt_type": {"value": 0, "name": "plain"}, "attempt": 0, "text": text.decode()},
    {"kind": "channel MAC-2", "tag": mac.hex(), "status": "ok"},
    "255-byte frame: 31 two-byte path hashes, longest valid callsign (11 chars) as OP and STN.",
    path_len=(1 << 6) | 31)
assert len(bytes.fromhex(packets[-1]["frame"])) == 255

# ---------------------------------------------------------------- rejected frames (spec 1.5)

good = bytes.fromhex(packets[2]["frame"])   # TXT_MSG
txt_payload = firmware[2]["payload"]
rejected = [
    {"name": "VER_1", "frame": (bytes([0x09]) + good[1:]).hex(), "reason": "version"},
    {"name": "RAW_CUSTOM", "frame": frame(hdr(R["FLOOD"], 0x0F), b"", block(*OP_A), block(*OP_A) + b"\x01").hex(), "reason": "type"},
    {"name": "UNKNOWN_TYPE", "frame": frame(hdr(R["FLOOD"], 0x0C), b"", block(*OP_A), block(*OP_A) + b"\x01").hex(), "reason": "type"},
    {"name": "NO_STN", "frame": frame(hdr(R["FLOOD"], T["TXT_MSG"]), b"", b"\x00", txt_payload).hex(), "reason": "stn"},
    {"name": "STN_INVALID_SYNTAX", "frame": frame(hdr(R["FLOOD"], T["TXT_MSG"]), b"", block("LAXDKA"), txt_payload).hex(), "reason": "stn"},
    {"name": "OP_LOWERCASE", "frame": frame(hdr(R["FLOOD"], T["TXT_MSG"]), b"", block(*OP_A), b"\x06la8dka" + txt_payload[7:]).hex(), "reason": "op"},
    {"name": "OP_TRUNCATED", "frame": frame(hdr(R["FLOOD"], T["ACK"]), b"", block(*OP_A), b"\x06LA8").hex(), "reason": "op"},
    {"name": "NO_PAYLOAD", "frame": frame(hdr(R["FLOOD"], T["ACK"]), b"", block(*OP_A), b"").hex(), "reason": "payload"},
    {"name": "PATH_TRUNCATED", "frame": (bytes([hdr(R["FLOOD"], T["ACK"]), 0x05, 0x01, 0x02])).hex(), "reason": "path"},
    {"name": "PATH_LEN_RESERVED", "frame": frame(hdr(R["FLOOD"], T["ACK"]), b"", block(*OP_A), block(*OP_A) + b"\x01\x02\x03\x04", path_len=0xC1).hex(), "reason": "path"},
    {"name": "TOO_LONG", "frame": (good + b"\x00" * (256 - len(good))).hex(), "reason": "length"},
]

# ---------------------------------------------------------------- output

v = {
  "description": "MeshCore amateur mode (VER_4) test vectors. Generated by gen_vectors.py with Python cryptography, independent of the firmware and the decoder.",
  "ecdh": {"seedA": seedA.hex(), "pubA": pubA.hex(), "prvA": prvA.hex(),
           "seedB": seedB.hex(), "pubB": pubB.hex(), "prvB": prvB.hex(),
           "S": S.hex(), "K_dm": K_dm.hex()},
  "channels": [{"name": "Public", "psk": public_psk.hex(), "hash": sha(public_psk)[0], "k_chan": k_chan(public_psk).hex()},
               {"name": "#test", "psk": hashtag_psk.hex(), "hash": sha(hashtag_psk)[0], "k_chan": k_chan(hashtag_psk).hex()}],
}
hdr0 = 0xC9
part1 = bytes.fromhex("06") + b"LA8DKA" + bytes([pubB[0], pubA[0]])
part2 = bytes.fromhex("6542ab12") + b"\x00" + b"Hei fra LA8DKA"
v["hmac_tag"] = {"key": "K_dm", "hdr": hdr0, "part1": part1.hex(), "part2": part2.hex(),
                 "tag6": hm(K_dm, bytes([hdr0 & 0xFC]) + part1 + part2)[:6].hex()}
v["decoder_keys"] = {
  "note": "Keys given to the decoder for 'expected_auth_with_keys': --secret S_AB --channel '#test' --region rogaland",
  "secrets": {"S_AB": S.hex()}, "channels": ["#test"], "regions": ["rogaland"]}
v["nodes"] = {"A": {"seed": seedA.hex(), "pub": pubA.hex(), "op": "LA8DKA-4"},
              "B": {"seed": seedB.hex(), "pub": pubB.hex(), "op": "LB1XX"},
              "repeater": {"stn": "LA9RPT-1"}}
v["packets"] = packets
v["rejected"] = rejected

def json_text():
    return json.dumps(v, indent=2, ensure_ascii=False) + "\n"

def c_bytes(b):
    if not b: return "{ 0 }"
    return "{ " + ", ".join("0x%02x" % x for x in b) + " }"

def inc_text():
    out = ["// Generated by tools/ham-decoder/gen_vectors.py. Do not edit.",
           "// Example packets from tools/ham-decoder/testvectors.json, as C++ data.",
           "// create: how test_ham_vectors rebuilds the payload with Mesh (CREATE_NONE = only parsed).", ""]
    for i, p in enumerate(firmware):
        out.append("static const uint8_t VF%d[] = %s;" % (i, c_bytes(p["frame"])))
        out.append("static const uint8_t VP%d[] = %s;" % (i, c_bytes(p["payload"])))
        c = p["create"] or {"fn": "none"}
        d = c.get("data", b"")
        out.append("static const uint8_t VD%d[] = %s;" % (i, c_bytes(d)))
        ex = c.get("hashes", b"") if c["fn"] == "trace" else (c.get("path", b""))
        out.append("static const uint8_t VX%d[] = %s;" % (i, c_bytes(ex)))
        extra = c.get("extra", b"")
        out.append("static const uint8_t VE%d[] = %s;" % (i, c_bytes(extra)))
        psk = c.get("psk", b"")
        out.append("static const uint8_t VK%d[] = %s;" % (i, c_bytes(psk)))
    out.append("")
    out.append("static const HamVector VECTORS[] = {")
    for i, p in enumerate(firmware):
        c = p["create"] or {"fn": "none"}
        fn = "CREATE_" + c["fn"].upper()
        a = c.get("type", c.get("path_len", c.get("remaining", 0)))
        b = c.get("extra_type", c.get("flags", 0))
        u1 = c.get("tag", 0); u2 = c.get("auth", 0)
        out.append('  { "%s", VF%d, %d, VP%d, %d, %s, %d, %d, %uu, %uu, VD%d, %d, VX%d, %d, VE%d, %d, VK%d, %d },' % (
            p["name"], i, len(p["frame"]), i, len(p["payload"]), fn, a, b, u1, u2,
            i, len(c.get("data", b"")), i, len(c.get("hashes", b"") if c["fn"] == "trace" else c.get("path", b"")),
            i, len(c.get("extra", b"")), i, len(c.get("psk", b""))))
    out.append("};")
    out.append("")
    for i, r in enumerate(rejected):
        out.append("static const uint8_t RF%d[] = %s;" % (i, c_bytes(bytes.fromhex(r["frame"]))))
    out.append("")
    out.append("static const HamRejected REJECTED[] = {")
    for i, r in enumerate(rejected):
        out.append('  { "%s", RF%d, %d },' % (r["name"], i, len(bytes.fromhex(r["frame"]))))
    out.append("};")
    return "\n".join(out) + "\n"

def main():
    files = {JSON_OUT: json_text(), INC_OUT: inc_text()}
    if "--check" in sys.argv:
        bad = [p for p, t in files.items() if not os.path.exists(p) or open(p, encoding="utf-8").read() != t]
        for p in bad: print("out of date:", os.path.relpath(p, ROOT))
        sys.exit(1 if bad else 0)
    for p, t in files.items():
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as f: f.write(t)
        print("wrote", os.path.relpath(p, ROOT))

if __name__ == "__main__":
    main()
