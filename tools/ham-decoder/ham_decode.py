#!/usr/bin/env python3
"""Reference decoder for MeshCore amateur mode (VER_4) packets.

Reads every VER_4 packet without keys and shows all content. Nothing in VER_4 is encrypted.
Authentication tags are shown as "not_checked" unless a key is given.

Decoding uses only the Python standard library. The optional package 'cryptography' adds:
  - Ed25519 signature check on ADVERT
  - ECDH (shared secret S) from a node seed (--seed), needed for ANON_REQ and for --seed/--peer
HMAC check with a known shared secret (--secret) or channel (--psk, --channel) needs no extra
package.

Input (one packet per line or per argument):
  ham_decode.py c9017e...                    hex on the command line (spaces and ':' allowed)
  ham_decode.py -f packets.txt               file with one hex packet per line ('#' = comment)
  ham_decode.py --raw packet.bin             raw LoRa payload (one packet per file, repeatable)
  some_sdr_tool | ham_decode.py -            hex lines on standard input

Keys (all repeatable):
  --secret HEX     shared secret S of a node pair (32 bytes)
  --seed HEX       32-byte seed of a node you own (needs 'cryptography')
  --peer HEX       public key of a peer; with --seed gives S for each pair
  --psk HEX        channel PSK (16 bytes)
  --channel NAME   hashtag channel, e.g. '#test' (PSK = SHA-256(name)[0..15])
  --region NAME    region name for transport codes, e.g. 'rogaland' or '#rogaland'
The Public channel is always known.

Output: readable text, or JSON with --json (one object per packet, as a list).

Specification: MeshCore amateur mode, chapter 1 (frame and payloads), 2 (authentication) and
1a (open protocol). License: MIT.
"""
import argparse, base64, datetime, hashlib, hmac, json, struct, sys

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey, Ed25519PrivateKey
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
    from cryptography.exceptions import InvalidSignature
    HAVE_CRYPTO = True
except ImportError:   # decoding works without it
    HAVE_CRYPTO = False

VERSION_VER4 = 0x03
MAX_FRAME = 255
MAX_PAYLOAD = 184
MAX_PATH = 64

ROUTES = ["TRANSPORT_FLOOD", "FLOOD", "DIRECT", "TRANSPORT_DIRECT"]
TYPES = {0x00: "REQ", 0x01: "RESPONSE", 0x02: "TXT_MSG", 0x03: "ACK", 0x04: "ADVERT",
         0x05: "GRP_TXT", 0x06: "GRP_DATA", 0x07: "ANON_REQ", 0x08: "PATH", 0x09: "TRACE",
         0x0A: "MULTIPART", 0x0B: "CONTROL", 0x0F: "RAW_CUSTOM"}
TXT_TYPES = {0: "plain", 1: "CLI data", 2: "signed plain", 3: "CLI command"}
REQ_TYPES = {1: "get stats", 2: "keepalive", 3: "get telemetry", 4: "get min/max/avg",
             5: "get acl", 6: "get neighbors", 7: "get owner info", 8: "subscribe", 9: "unsubscribe"}
ANON_TYPES = {0: "login", 1: "regions", 2: "owner", 3: "clock"}   # spec 6.4
NODE_TYPES = {1: "chat", 2: "repeater", 3: "room", 4: "sensor"}
CONTROL_TYPES = {8: "DISCOVER_REQ", 9: "DISCOVER_RESP"}

PUBLIC_PSK = base64.b64decode("izOH6cXN6mrJ5e26oRXNcg==")
LABEL_DM = b"MC-HAM-1 dm"
LABEL_CHAN = b"MC-HAM-1 chan"


class Reject(Exception):
    """Frame that a VER_4 node discards (spec 1.5). 'reason' is a short code."""
    def __init__(self, reason, text):
        super().__init__(text)
        self.reason = reason


# ---------------------------------------------------------------- helpers

def hmac256(key, msg):
    return hmac.new(key, msg, hashlib.sha256).digest()

def sha256(*parts):
    return hashlib.sha256(b"".join(parts)).digest()

def u32(b, i): return struct.unpack_from("<I", b, i)[0]
def u16(b, i): return struct.unpack_from("<H", b, i)[0]

def ts_field(v):
    utc = datetime.datetime.fromtimestamp(v, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {"value": v, "utc": utc}

def text_of(b):
    """UTF-8 text up to the first NUL. Invalid bytes are shown as U+FFFD."""
    return b.split(b"\x00", 1)[0].decode("utf-8", errors="replace")


# ---------------------------------------------------------------- callsign (spec 1.2, 3.4)

def _alnum(c): return c.isascii() and (c.isupper() or c.isdigit())

def _valid_base(s):
    for p in (1, 2):                                   # prefix length
        if len(s) < p + 2: continue
        pre = s[:p]
        if not all(_alnum(c) for c in pre) or not any(c.isupper() for c in pre): continue
        if not s[p].isdigit(): continue
        suf = s[p + 1:]
        if not 1 <= len(suf) <= 4 or not all(_alnum(c) for c in suf): continue
        if not suf[-1].isupper(): continue
        return True
    return False

def valid_itu(call):
    """General callsign rule (ITU RR 19.68): [LOC/] PREFIX DIGIT SUFFIX."""
    if not 3 <= len(call) <= 12: return False
    if not all(_alnum(c) or c == "/" for c in call): return False
    if call.count("/") > 1: return False
    if "/" in call:
        loc, base = call.split("/")
        if not 1 <= len(loc) <= 3 or not all(_alnum(c) for c in loc) or not any(c.isupper() for c in loc):
            return False
    else:
        base = call
    return _valid_base(base)

def read_call_block(b, i, what):
    """Returns (callsign dict, block length). Raises Reject."""
    if i >= len(b):
        raise Reject(what, "%s block missing" % what.upper())
    n = b[i] & 0x0F
    ssid = b[i] >> 4
    if n == 0 and what == "stn":
        raise Reject(what, "STN block empty (length 0)")
    if not 3 <= n <= 12:
        raise Reject(what, "%s length %d outside 3-12" % (what.upper(), n))
    if i + 1 + n > len(b):
        raise Reject(what, "%s block truncated" % what.upper())
    raw = b[i + 1:i + 1 + n]
    call = raw.decode("ascii", errors="replace")
    if not all(_alnum(c) or c == "/" for c in call):
        raise Reject(what, "%s has invalid characters: %r" % (what.upper(), raw))
    if not valid_itu(call):
        raise Reject(what, "%s '%s' is not a valid callsign (ITU syntax)" % (what.upper(), call))
    text = call if ssid == 0 else "%s-%d" % (call, ssid)
    return {"call": call, "ssid": ssid, "text": text}, 1 + n


# ---------------------------------------------------------------- keys

class Keys:
    def __init__(self):
        self.secrets = []        # (label, S)
        self.seeds = []          # (label, seed, prv64, pub)
        self.peers = []          # pub
        self.channels = [("Public", PUBLIC_PSK)]
        self.regions = []        # (name, key16)

    def add_secret(self, label, s):
        if len(s) != 32: raise ValueError("secret must be 32 bytes")
        self.secrets.append((label, s))

    def add_seed(self, seed):
        if not HAVE_CRYPTO: raise RuntimeError("--seed needs the Python package 'cryptography'")
        if len(seed) != 32: raise ValueError("seed must be 32 bytes")
        h = bytearray(hashlib.sha512(seed).digest())
        h[0] &= 248; h[31] &= 63; h[31] |= 64
        pub = Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw()
        self.seeds.append(("seed:" + pub[:4].hex(), seed, bytes(h), pub))

    def add_peer(self, pub):
        if len(pub) != 32: raise ValueError("peer public key must be 32 bytes")
        self.peers.append(pub)

    def add_channel(self, name, psk=None):
        if psk is None:
            psk = sha256(name.encode())[:16]
        if len(psk) not in (16, 32): raise ValueError("PSK must be 16 or 32 bytes")
        self.channels.append((name, psk))

    def add_region(self, name):
        name = name if name.startswith("#") else "#" + name
        self.regions.append((name, sha256(name.encode())[:16]))

    def any_dm(self):
        return bool(self.secrets or self.seeds)

    def dm_candidates(self, a_prefix, b_prefix):
        """Shared secrets to try for a packet between node prefixes a and b.
        Returns list of (label, S, relevant): relevant = the key pair matches both prefixes."""
        out = [(label, s, False) for label, s in self.secrets]
        for label, seed, prv, pub in self.seeds:
            for peer in self.peers:
                pair = {pub[0], peer[0]}
                s = ecdh(prv, peer)
                if s is not None:
                    out.append(("%s/peer:%s" % (label, peer[:4].hex()), s, pair == {a_prefix, b_prefix}))
        return out


def ed_to_x25519(pub):
    p = 2**255 - 19
    y = int.from_bytes(pub, "little") & ((1 << 255) - 1)
    return ((1 + y) * pow(1 - y, p - 2, p) % p).to_bytes(32, "little")

def ecdh(prv64, peer_pub):
    """S = X25519(a, u(peer)) (spec 1a.2). None for an invalid key or S = 0."""
    try:
        Ed25519PublicKey.from_public_bytes(peer_pub)     # must be a valid point
        s = X25519PrivateKey.from_private_bytes(prv64[:32]).exchange(
            X25519PublicKey.from_public_bytes(ed_to_x25519(peer_pub)))
    except Exception:
        return None
    return None if s == bytes(32) else s

def k_dm(s): return hmac256(s, LABEL_DM)
def k_chan(psk): return hmac256(psk, LABEL_CHAN)

def calc_tag(key, header, payload, tag_ofs, n):
    m = bytes([header & 0xFC]) + payload[:tag_ofs] + payload[tag_ofs + n:]
    return hmac256(key, m)[:n]


# ---------------------------------------------------------------- frame (spec 1.3, 1.5)

def parse_frame(f):
    """Splits a frame. Applies the receive filter of spec 1.5. Raises Reject."""
    if len(f) > MAX_FRAME:
        raise Reject("length", "frame is %d bytes, max %d" % (len(f), MAX_FRAME))
    if len(f) < 1:
        raise Reject("length", "empty frame")
    header = f[0]
    ver, ptype, route = header >> 6, (header >> 2) & 0x0F, header & 0x03
    d = {"header": {"raw": "%02x" % header, "version": ver, "route": ROUTES[route],
                    "type": TYPES.get(ptype, "UNKNOWN_%02X" % ptype)}}
    if ver != VERSION_VER4:
        raise Reject("version", "payload version %d (VER_%d), only VER_4 accepted" % (ver, ver + 1))
    if ptype > 0x0B:
        raise Reject("type", "payload type 0x%02X not allowed (RAW_CUSTOM and unknown types)" % ptype)
    i = 1
    d["transport_codes"] = None
    if route in (0, 3):
        if i + 4 > len(f): raise Reject("transport", "transport codes truncated")
        d["transport_codes"] = [u16(f, i), u16(f, i + 2)]
        i += 4
    if i >= len(f): raise Reject("path", "path_len missing")
    path_len = f[i]; i += 1
    hs = (path_len >> 6) + 1
    hc = path_len & 63
    if hs == 4: raise Reject("path", "path hash size 4 is reserved")
    if hs * hc > MAX_PATH: raise Reject("path", "path %d bytes, max %d" % (hs * hc, MAX_PATH))
    if i + hs * hc > len(f): raise Reject("path", "path truncated")
    path = f[i:i + hs * hc]; i += hs * hc
    d["path_len"] = path_len
    d["path"] = {"hash_size": hs, "hash_count": hc, "bytes": path.hex()}
    stn, n = read_call_block(f, i, "stn"); i += n
    d["stn"] = stn["text"]
    d["stn_call"] = stn
    payload = f[i:]
    if len(payload) == 0: raise Reject("payload", "no payload")
    if len(payload) > MAX_PAYLOAD: raise Reject("payload", "payload %d bytes, max %d" % (len(payload), MAX_PAYLOAD))
    op, n = read_call_block(payload, 0, "op")
    d["op"] = op["text"]
    d["op_call"] = op
    d["payload"] = payload.hex()
    d["_ptype"], d["_header"], d["_payload"], d["_op_len"] = ptype, header, payload, n
    th = bytes([ptype]) + (bytes([path_len]) if ptype == 0x09 else b"")
    d["packet_hash"] = sha256(th, payload)[:8].hex()
    return d


# ---------------------------------------------------------------- payloads (spec 1.4)

def need(b, i, n, what):
    if i + n > len(b):
        raise ValueError("%s truncated (need %d bytes at offset %d, have %d)" % (what, n, i, len(b)))

def dec_txt(data):
    need(data, 0, 5, "text message")
    flags = data[4]
    t = flags >> 2
    out = {"timestamp": ts_field(u32(data, 0)),
           "txt_type": {"value": t, "name": TXT_TYPES.get(t, "unknown")}, "attempt": flags & 3}
    body = data[5:]
    if t == 2 and len(body) >= 4:
        out["signer_prefix"] = body[:4].hex()
        body = body[4:]
    out["text"] = text_of(body)
    return out

def dec_request(data):
    need(data, 0, 5, "request")
    rt = data[4]
    return {"timestamp": ts_field(u32(data, 0)), "req_type": {"value": rt, "name": REQ_TYPES.get(rt, "unknown")},
            "req_data": data[5:].hex()}

def dec_anon(data):
    need(data, 0, 5, "anonymous request")
    rt = data[4]
    return {"timestamp": ts_field(u32(data, 0)), "req_type": {"value": rt, "name": ANON_TYPES.get(rt, "unknown")},
            "req_data": data[5:].hex()}

def dec_app_data(a):
    if not a: return {}
    flags = a[0]
    out = {"flags": flags, "node_type": NODE_TYPES.get(flags & 0x0F, "unknown(%d)" % (flags & 0x0F))}
    i = 1
    if flags & 0x10:
        need(a, i, 8, "advert location")
        out["lat"] = struct.unpack_from("<i", a, i)[0] / 1e6
        out["lon"] = struct.unpack_from("<i", a, i + 4)[0] / 1e6
        i += 8
    if flags & 0x20:
        need(a, i, 2, "advert feature 1"); out["feature1"] = u16(a, i); i += 2
    if flags & 0x40:
        need(a, i, 2, "advert feature 2"); out["feature2"] = u16(a, i); i += 2
    if flags & 0x80:
        out["name"] = text_of(a[i:])
    elif i < len(a):
        out["extra"] = a[i:].hex()
    return out

def auth_dm(d, keys, tag_ofs, a, b):
    """HMAC-6 with K_dm. a, b: the two node prefixes (dest, src)."""
    p, h = d["_payload"], d["_header"]
    auth = {"kind": "HMAC-6", "tag": p[tag_ofs:tag_ofs + 6].hex(), "status": "not_checked"}
    cands = keys.dm_candidates(a, b)
    if not cands: return auth
    relevant = False
    for label, s, rel in cands:
        relevant |= rel
        if hmac.compare_digest(calc_tag(k_dm(s), h, p, tag_ofs, 6), p[tag_ofs:tag_ofs + 6]):
            auth.update(status="ok", key=label)
            return auth
    auth["status"] = "fail" if relevant else "no_matching_key"
    return auth

def auth_chan(d, keys, out):
    p, h = d["_payload"], d["_header"]
    op = d["_op_len"]
    tag_ofs = op + 1
    auth = {"kind": "channel MAC-2", "tag": p[tag_ofs:tag_ofs + 2].hex(), "status": "not_checked"}
    out["channel"] = None
    found = False
    for name, psk in keys.channels:
        if sha256(psk)[0] != p[op]: continue
        found = True
        if hmac.compare_digest(calc_tag(k_chan(psk), h, p, tag_ofs, 2), p[tag_ofs:tag_ofs + 2]):
            out["channel"] = name
            auth.update(status="ok", channel=name)
            return auth
    if found: auth["status"] = "fail"   # known channel hash, MAC matches none (other channel or altered)
    return auth

def decode_payload(d, keys):
    p, ptype, op = d["_payload"], d["_ptype"], d["_op_len"]
    b = p[op:]
    f = {}
    auth = {"kind": "none"}
    if ptype in (0x00, 0x01, 0x02, 0x08):          # REQ, RESPONSE, TXT_MSG, PATH
        need(b, 0, 9, "dest/src/HMAC")
        f["dest"], f["src"] = "%02x" % b[0], "%02x" % b[1]
        data = b[8:]
        if ptype == 0x00:
            f.update(dec_request(data))
        elif ptype == 0x01:
            need(data, 0, 4, "response")
            f["tag"] = u32(data, 0)
            f["content"] = data[4:].hex()
        elif ptype == 0x02:
            f.update(dec_txt(data))
        else:
            pl = data[0]
            hs, hc = (pl >> 6) + 1, pl & 63
            if hs == 4 or hs * hc > MAX_PATH: raise ValueError("PATH: invalid path_len 0x%02x" % pl)
            need(data, 1, hs * hc + 1, "PATH path/extra_type")
            f["path_len"] = pl
            f["path"] = data[1:1 + hs * hc].hex()
            et = data[1 + hs * hc]
            f["extra_type"] = {"value": et, "name": "none" if et == 0xFF else TYPES.get(et & 0x0F, "unknown")}
            f["extra"] = data[2 + hs * hc:].hex()
        auth = auth_dm(d, keys, op + 2, b[0], b[1])
    elif ptype == 0x07:                              # ANON_REQ
        need(b, 0, 1 + 32 + 6 + 1, "ANON_REQ")
        f["dest"] = "%02x" % b[0]
        sender = b[1:33]
        f["pubkey"] = sender.hex()
        f.update(dec_anon(b[39:]))
        auth = {"kind": "HMAC-6", "tag": b[33:39].hex(), "status": "not_checked"}
        tried = False
        cands = [(l, s) for l, s, _ in keys.dm_candidates(b[0], sender[0])]
        for label, seed, prv, pub in keys.seeds:    # recipient's own seed + sender key from the packet
            if pub[0] == b[0]:
                s = ecdh(prv, sender)
                if s is None:
                    auth["status"] = "invalid_sender_key"
                    break
                cands.append((label, s))
        for label, s in cands:
            tried = True
            if hmac.compare_digest(calc_tag(k_dm(s), d["_header"], p, op + 33, 6), b[33:39]):
                auth.update(status="ok", key=label)
                break
        else:
            if tried and auth["status"] == "not_checked": auth["status"] = "no_matching_key"
    elif ptype in (0x05, 0x06):                      # GRP_TXT, GRP_DATA
        need(b, 0, 6, "channel header")
        f["channel_hash"] = "%02x" % b[0]
        f["sender"] = b[3:5].hex()
        data = b[5:]
        auth = auth_chan(d, keys, f)
        if ptype == 0x05:
            f.update(dec_txt(data))
        else:
            need(data, 0, 3, "GRP_DATA header")
            f["data_type"] = u16(data, 0)
            f["data_len"] = data[2]
            f["data"] = data[3:3 + data[2]].hex()
            if len(data) - 3 != data[2]:
                f["warning"] = "data_len %d, %d bytes present" % (data[2], len(data) - 3)
    elif ptype == 0x04:                              # ADVERT
        need(b, 0, 100, "ADVERT")
        pub, sig, app = b[:32], b[36:100], b[100:]
        f["pubkey"] = pub.hex()
        f["timestamp"] = ts_field(u32(b, 32))
        f["app_data"] = dec_app_data(app)
        auth = {"kind": "Ed25519", "signature": sig.hex(), "status": "not_checked"}
        if HAVE_CRYPTO:
            msg = p[:op] + pub + b[32:36] + app      # OP || pubkey || timestamp || app_data
            try:
                Ed25519PublicKey.from_public_bytes(pub).verify(sig, msg)
                auth["status"] = "ok"
            except (InvalidSignature, ValueError):
                auth["status"] = "fail"
    elif ptype == 0x03:                              # ACK
        need(b, 0, 4, "ACK")
        f["ack_hash"] = b[:4].hex()
        if len(b) >= 6:
            f["attempt"] = b[4]
            f["random"] = b[5:].hex()
    elif ptype == 0x09:                              # TRACE
        need(b, 0, 9, "TRACE")
        f["trace_tag"], f["auth_code"], f["flags"] = u32(b, 0), u32(b, 4), b[8]
        hs = 1 << (b[8] & 3)
        hashes = b[9:]
        f["hash_size"] = hs
        f["hashes"] = [hashes[k:k + hs].hex() for k in range(0, len(hashes), hs)]
        path = bytes.fromhex(d["path"]["bytes"])
        f["snr_db"] = [struct.unpack("b", bytes([x]))[0] / 4 for x in path]
    elif ptype == 0x0A:                              # MULTIPART
        need(b, 0, 1, "MULTIPART")
        t = b[0] & 0x0F
        f["remaining"] = b[0] >> 4
        f["inner_type"] = {"value": t, "name": TYPES.get(t, "unknown")}
        f["data"] = b[1:].hex()
        if t == 0x03 and len(b) >= 5:
            f["ack_hash"] = b[1:5].hex()
    elif ptype == 0x0B:                              # CONTROL
        need(b, 0, 1, "CONTROL")
        st = b[0] >> 4
        f["sub_type"] = {"value": st, "name": CONTROL_TYPES.get(st, "unknown")}
        if st == 8 and len(b) >= 6:
            f["prefix_only"] = bool(b[0] & 1)
            f["type_filter"] = b[1]
            f["tag"] = u32(b, 2)
            f["since"] = u32(b, 6) if len(b) >= 10 else 0
        elif st == 9 and len(b) >= 6:
            f["node_type"] = NODE_TYPES.get(b[0] & 0x0F, "unknown(%d)" % (b[0] & 0x0F))
            f["snr_db"] = struct.unpack("b", b[1:2])[0] / 4
            f["tag"] = u32(b, 2)
            f["pubkey"] = b[6:].hex()
        else:
            f["data"] = b[1:].hex()
    return f, auth

def check_transport(d, keys):
    if d["transport_codes"] is None or not keys.regions: return None
    p = d["_payload"]
    for name, key in keys.regions:
        c = u16(hmac256(key, bytes([d["_ptype"]]) + p)[:2], 0)
        c = 1 if c == 0 else (0xFFFE if c == 0xFFFF else c)
        if c == d["transport_codes"][0]:
            return {"status": "ok", "region": name}
    return {"status": "no_matching_region"}


def decode(frame, keys=None):
    """Decodes one frame (bytes). Returns a dict. 'ok' is False for frames a node discards."""
    keys = keys or Keys()
    try:
        d = parse_frame(frame)
    except Reject as e:
        return {"ok": False, "reason": e.reason, "error": str(e), "frame": frame.hex(), "length": len(frame)}
    d["ok"] = True
    d["length"] = len(frame)
    try:
        d["fields"], d["auth"] = decode_payload(d, keys)
    except (ValueError, struct.error) as e:
        d["fields"], d["auth"] = {}, {"kind": "none"}
        d["warning"] = "payload not complete: %s" % e
    t = check_transport(d, keys)
    if t: d["transport_check"] = t
    for k in [k for k in d if k.startswith("_")]: del d[k]
    return d


# ---------------------------------------------------------------- output

HEX_KEYS = ("tag", "trace_tag", "auth_code", "data_type")

def fmt_value(v, key=None):
    if v is None: return "(unknown)"
    if key in HEX_KEYS and isinstance(v, int): return "0x%04x" % v if key == "data_type" else "0x%08x" % v
    if isinstance(v, dict):
        if "utc" in v: return "%s (%d)" % (v["utc"], v["value"])
        if "name" in v and "value" in v: return "0x%02x %s" % (v["value"], v["name"])
        return ", ".join("%s=%s" % (k, fmt_value(x)) for k, x in v.items())
    if isinstance(v, list): return " ".join(str(x) for x in v)
    if isinstance(v, str) and v == "": return "(empty)"
    return str(v)

def to_text(d):
    if not d["ok"]:
        return "DISCARDED (%s): %s\n  frame %s" % (d["reason"], d["error"], d["frame"])
    h = d["header"]
    lines = ["%s %s  OP %s  STN %s  (%d bytes, hash %s)" % (h["type"], h["route"], d["op"], d["stn"], d["length"], d["packet_hash"])]
    if d["transport_codes"] is not None:
        tc = "transport codes %04x %04x" % tuple(d["transport_codes"])
        if "transport_check" in d: tc += "  region: %s" % fmt_value(d["transport_check"])
        lines.append("  " + tc)
    pth = d["path"]
    lines.append("  path %d x %d byte: %s" % (pth["hash_count"], pth["hash_size"], pth["bytes"] or "(empty)"))
    for k, v in d["fields"].items():
        lines.append("  %-12s %s" % (k, fmt_value(v, k)))
    a = d["auth"]
    if a["kind"] != "none":
        val = a.get("tag", a.get("signature", ""))
        status = {"not_checked": "not checked (no key)", "ok": "OK", "fail": "WRONG",
                  "no_matching_key": "not checked (no matching key)",
                  "invalid_sender_key": "invalid sender key"}.get(a["status"], a["status"])
        if a["status"] == "not_checked" and a["kind"] == "Ed25519": status = "not checked (needs 'cryptography')"
        extra = "" if "key" not in a and "channel" not in a else " [%s]" % a.get("key", a.get("channel"))
        lines.append("  %-12s %s  %s%s" % (a["kind"], val, status, extra))
    if "warning" in d: lines.append("  WARNING: " + d["warning"])
    return "\n".join(lines)


def parse_hex(s):
    s = s.strip().replace(" ", "").replace(":", "").replace("-", "")
    if s.lower().startswith("0x"): s = s[2:]
    return bytes.fromhex(s)

def read_inputs(args):
    """Yields (source, bytes or error text)."""
    for h in args.hex:
        if h == "-":
            for n, line in enumerate(sys.stdin, 1):
                yield from _hex_line("stdin:%d" % n, line)
        else:
            yield from _hex_line("arg", h)
    for path in args.file or []:
        with open(path, encoding="utf-8") as fh:
            for n, line in enumerate(fh, 1):
                yield from _hex_line("%s:%d" % (path, n), line)
    for path in args.raw or []:
        with open(path, "rb") as fh:
            yield path, fh.read()

def _hex_line(src, line):
    line = line.split("#", 1)[0].strip()
    if not line: return
    try:
        yield src, parse_hex(line)
    except ValueError:
        yield src, "not a hex string: %r" % line[:60]

def build_keys(args):
    keys = Keys()
    for s in args.secret or []: keys.add_secret("secret:%s" % s[:8], parse_hex(s))
    for s in args.seed or []: keys.add_seed(parse_hex(s))
    for s in args.peer or []: keys.add_peer(parse_hex(s))
    for s in args.psk or []: keys.add_channel("psk:" + s[:8], parse_hex(s))
    for s in args.channel or []: keys.add_channel(s if s.startswith("#") else "#" + s)
    for s in args.region or []: keys.add_region(s)
    return keys

def main(argv=None):
    ap = argparse.ArgumentParser(description="Decode MeshCore amateur mode (VER_4) packets.")
    ap.add_argument("hex", nargs="*", help="packet as hex string; '-' reads hex lines from stdin")
    ap.add_argument("-f", "--file", action="append", help="file with one hex packet per line")
    ap.add_argument("--raw", action="append", help="file with one raw packet (binary)")
    ap.add_argument("--json", action="store_true", help="JSON output")
    ap.add_argument("--secret", action="append", help="shared secret S (32 bytes hex)")
    ap.add_argument("--seed", action="append", help="own node seed (32 bytes hex), needs 'cryptography'")
    ap.add_argument("--peer", action="append", help="peer public key (32 bytes hex)")
    ap.add_argument("--psk", action="append", help="channel PSK (16 bytes hex)")
    ap.add_argument("--channel", action="append", help="hashtag channel name, e.g. '#test'")
    ap.add_argument("--region", action="append", help="region name for transport codes")
    args = ap.parse_args(argv)
    if not (args.hex or args.file or args.raw):
        ap.error("no input (hex argument, -f, --raw or '-')")
    try:
        keys = build_keys(args)
    except (ValueError, RuntimeError) as e:
        ap.error(str(e))

    results, bad = [], 0
    for src, data in read_inputs(args):
        if isinstance(data, str):
            r = {"ok": False, "reason": "input", "error": data, "frame": ""}
        else:
            r = decode(data, keys)
        r["source"] = src
        bad += 0 if r["ok"] else 1
        results.append(r)
        if not args.json:
            print(to_text(r) if r.get("reason") != "input" else "INPUT ERROR %s: %s" % (src, data))
            print()
    if args.json:
        print(json.dumps(results, indent=2, ensure_ascii=False))
    return 0 if bad == 0 else 2

if __name__ == "__main__":
    sys.exit(main())
