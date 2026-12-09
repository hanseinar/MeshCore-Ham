#!/usr/bin/env python3
"""Tests for ham_decode.py against testvectors.json (spec 1a: decoder reads all example packets).

  python3 -m unittest -v tools/ham-decoder/test_decoder.py
"""
import contextlib, io, json, os, subprocess, sys, tempfile, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import ham_decode as hd

with open(os.path.join(HERE, "testvectors.json"), encoding="utf-8") as fh:
    V = json.load(fh)
PK = {p["name"]: p for p in V["packets"]}


def subset(exp, act, path=""):
    """Every key in 'exp' must be in 'act' with the same value (recursively)."""
    if isinstance(exp, dict):
        if not isinstance(act, dict):
            return ["%s: expected dict, got %r" % (path, act)]
        errs = []
        for k, v in exp.items():
            if k not in act:
                errs.append("%s.%s missing" % (path, k))
            else:
                errs += subset(v, act[k], "%s.%s" % (path, k))
        return errs
    if isinstance(exp, float) or isinstance(act, float):
        return [] if act is not None and abs(exp - act) < 1e-9 else ["%s: %r != %r" % (path, act, exp)]
    return [] if exp == act else ["%s: %r != %r" % (path, act, exp)]


def keys_from_vectors():
    k = hd.Keys()
    for label, s in V["decoder_keys"]["secrets"].items():
        k.add_secret(label, bytes.fromhex(s))
    for c in V["decoder_keys"]["channels"]:
        k.add_channel(c)
    for r in V["decoder_keys"]["regions"]:
        k.add_region(r)
    return k


class ExamplePackets(unittest.TestCase):
    def test_every_type_has_an_example(self):
        types = {p["expected"]["header"]["type"] for p in V["packets"]}
        self.assertEqual(types, set(hd.TYPES[t] for t in range(0x0C)))

    def test_decode_without_keys(self):
        for p in V["packets"]:
            with self.subTest(p["name"]):
                exp = json.loads(json.dumps(p["expected"]))
                if exp["auth"].get("kind") == "Ed25519" and not hd.HAVE_CRYPTO:
                    exp["auth"]["status"] = "not_checked"
                d = hd.decode(bytes.fromhex(p["frame"]))
                self.assertEqual(subset(exp, d), [])
                self.assertNotIn("warning", d)

    def test_decode_with_keys(self):
        keys = keys_from_vectors()
        for p in V["packets"]:
            if "expected_auth_with_keys" not in p:
                continue
            with self.subTest(p["name"]):
                d = hd.decode(bytes.fromhex(p["frame"]), keys)
                e = dict(p["expected_auth_with_keys"])
                region = e.pop("region", None)
                self.assertEqual(subset(e, d["auth"]), [])
                if region:
                    self.assertEqual(d["transport_check"], {"status": "ok", "region": region})

    def test_wrong_region_not_matched(self):
        k = hd.Keys(); k.add_region("vestland")
        d = hd.decode(bytes.fromhex(PK["GRP_TXT_REGION"]["frame"]), k)
        self.assertEqual(d["transport_check"]["status"], "no_matching_region")

    def test_rejected_frames(self):
        for r in V["rejected"]:
            with self.subTest(r["name"]):
                d = hd.decode(bytes.fromhex(r["frame"]))
                self.assertFalse(d["ok"])
                self.assertEqual(d["reason"], r["reason"], d["error"])

    def test_altered_byte_fails_hmac(self):
        f = bytearray.fromhex(PK["TXT_MSG"]["frame"])
        f[-1] ^= 0x01                                      # last text byte
        keys = keys_from_vectors()
        d = hd.decode(bytes(f), keys)
        self.assertTrue(d["ok"])
        self.assertEqual(d["auth"]["status"], "no_matching_key")   # plain --secret: cannot tell which pair

    def test_altered_channel_message_fails_mac(self):
        f = bytearray.fromhex(PK["GRP_TXT"]["frame"])
        f[-1] ^= 0x01
        d = hd.decode(bytes(f))
        self.assertEqual(d["auth"]["status"], "fail")
        self.assertIsNone(d["fields"]["channel"])

    def test_stn_and_path_not_covered(self):
        """HMAC does not cover route type, path or STN (spec 2.3)."""
        keys = keys_from_vectors()
        f = bytes.fromhex(PK["TXT_MSG"]["frame"])
        # same payload, other STN, no path, DIRECT route instead of FLOOD
        g = bytes([(f[0] & 0xFC) | 0x02, 0x00]) + bytes([0x05]) + b"LB1XX" + f[2 + 1 + 7:]
        d = hd.decode(g, keys)
        self.assertTrue(d["ok"], d.get("error"))
        self.assertEqual(d["stn"], "LB1XX")
        self.assertEqual(d["auth"]["status"], "ok")
        self.assertEqual(d["packet_hash"], PK["TXT_MSG"]["expected"]["packet_hash"])

    def test_op_change_changes_hash(self):
        f = bytearray.fromhex(PK["ACK"]["frame"])
        i = f.index(b"LB1XX", 8)                            # OP in payload (after STN)
        f[i + 4] = ord("Y")
        d = hd.decode(bytes(f))
        self.assertNotEqual(d["packet_hash"], PK["ACK"]["expected"]["packet_hash"])

    def test_truncated_payload_gives_warning_not_crash(self):
        f = bytes.fromhex(PK["ADVERT"]["frame"])[:60]
        d = hd.decode(f)
        self.assertTrue(d["ok"])
        self.assertIn("warning", d)

    def test_all_truncations_never_raise(self):
        for p in V["packets"]:
            f = bytes.fromhex(p["frame"])
            for n in range(len(f) + 1):
                hd.decode(f[:n], keys_from_vectors())


@unittest.skipUnless(hd.HAVE_CRYPTO, "needs 'cryptography'")
class SeedKeys(unittest.TestCase):
    def keys(self, peer=True):
        k = hd.Keys()
        k.add_seed(bytes.fromhex(V["nodes"]["B"]["seed"]))
        if peer:
            k.add_peer(bytes.fromhex(V["nodes"]["A"]["pub"]))
        return k

    def test_dm_with_seed_and_peer(self):
        for name in ("REQ", "RESPONSE", "TXT_MSG", "PATH", "PATH_EMPTY"):
            with self.subTest(name):
                d = hd.decode(bytes.fromhex(PK[name]["frame"]), self.keys())
                self.assertEqual(d["auth"]["status"], "ok")

    def test_altered_dm_with_known_pair_is_fail(self):
        f = bytearray.fromhex(PK["TXT_MSG"]["frame"]); f[-1] ^= 1
        self.assertEqual(hd.decode(bytes(f), self.keys())["auth"]["status"], "fail")

    def test_anon_req_with_recipient_seed_only(self):
        d = hd.decode(bytes.fromhex(PK["ANON_REQ"]["frame"]), self.keys(peer=False))
        self.assertEqual(d["auth"]["status"], "ok")

    def test_anon_req_small_order_key(self):
        f = bytearray.fromhex(PK["ANON_REQ"]["frame"])
        i = f.index(bytes.fromhex(V["nodes"]["A"]["pub"]))
        f[i:i + 32] = bytes(32)                             # not a valid sender key
        d = hd.decode(bytes(f), self.keys(peer=False))
        self.assertEqual(d["auth"]["status"], "invalid_sender_key")

    def test_forged_advert(self):
        f = bytearray.fromhex(PK["ADVERT"]["frame"]); f[-1] ^= 1
        self.assertEqual(hd.decode(bytes(f))["auth"]["status"], "fail")

    def test_advert_signature_covers_op(self):
        f = bytearray.fromhex(PK["ADVERT"]["frame"])
        i = f.index(b"LA8DKA", 9)                           # OP in payload
        f[i - 1] = (f[i - 1] & 0x0F) | (5 << 4)             # SSID 4 -> 5
        self.assertEqual(hd.decode(bytes(f))["auth"]["status"], "fail")


class Cli(unittest.TestCase):
    def run_main(self, argv, stdin=None):
        out = io.StringIO()
        old = sys.stdin
        try:
            if stdin is not None:
                sys.stdin = io.StringIO(stdin)
            with contextlib.redirect_stdout(out):
                rc = hd.main(argv)
        finally:
            sys.stdin = old
        return rc, out.getvalue()

    def test_hex_argument_with_spaces(self):
        f = PK["TXT_MSG"]["frame"]
        spaced = " ".join(f[i:i + 2] for i in range(0, len(f), 2))
        rc, out = self.run_main([spaced])
        self.assertEqual(rc, 0)
        self.assertIn("OP LA8DKA-4  STN LA9RPT-1", out)
        self.assertIn("text         Hei", out)
        self.assertIn("not checked (no key)", out)

    def test_file_and_json(self):
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as t:
            t.write("# example\n")
            for p in V["packets"]:
                t.write(p["frame"] + "\n")
        try:
            rc, out = self.run_main(["-f", t.name, "--json"])
        finally:
            os.unlink(t.name)
        self.assertEqual(rc, 0)
        res = json.loads(out)
        self.assertEqual(len(res), len(V["packets"]))
        self.assertTrue(all(r["ok"] for r in res))

    def test_raw_file(self):
        with tempfile.NamedTemporaryFile("wb", suffix=".bin", delete=False) as t:
            t.write(bytes.fromhex(PK["ADVERT_LOCATION"]["frame"]))
        try:
            rc, out = self.run_main(["--raw", t.name, "--json"])
        finally:
            os.unlink(t.name)
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out)[0]["fields"]["app_data"]["name"], "LB1XX Test")

    def test_stdin_and_keys(self):
        rc, out = self.run_main(["-", "--secret", V["ecdh"]["S"], "--channel", "test"],
                                stdin=PK["GRP_DATA"]["frame"] + "\n" + PK["TXT_MSG"]["frame"] + "\n")
        self.assertEqual(rc, 0)
        self.assertIn("OK [#test]", out)
        self.assertIn("OK [secret:41f2b580]", out)

    def test_rejected_gives_exit_code_2(self):
        rc, out = self.run_main([V["rejected"][0]["frame"], "zz"])
        self.assertEqual(rc, 2)
        self.assertIn("DISCARDED (version)", out)
        self.assertIn("INPUT ERROR", out)


class StdlibOnly(unittest.TestCase):
    def test_decodes_without_cryptography(self):
        """Decoding must work with the standard library only (spec 1a.1)."""
        code = ("import sys; sys.modules['cryptography'] = None; sys.path.insert(0, %r)\n"
                "import json, ham_decode as hd\n"
                "assert not hd.HAVE_CRYPTO\n"
                "v = json.load(open(%r))\n"
                "for p in v['packets']:\n"
                "    d = hd.decode(bytes.fromhex(p['frame']))\n"
                "    assert d['ok'] and 'warning' not in d, p['name']\n"
                "    assert d['fields'] == hd.decode(bytes.fromhex(p['frame']))['fields']\n"
                "    if d['auth']['kind'] == 'Ed25519': assert d['auth']['status'] == 'not_checked'\n"
                "print('ok')\n") % (HERE, os.path.join(HERE, "testvectors.json"))
        r = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), "ok")


class VectorsUpToDate(unittest.TestCase):
    @unittest.skipUnless(hd.HAVE_CRYPTO, "needs 'cryptography'")
    def test_generated_files_match(self):
        r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "gen_vectors.py"), "--check"],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
