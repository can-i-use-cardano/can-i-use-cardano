import unittest

import helpers
from helpers import build, key, pool_scope, assemble, payload_bytes
import cbor
import cip88
import check
from cbor import enc


class Revised(unittest.TestCase):
    def test_dup_inside_key_of_excluded_entry(self):
        m = pool_reg = build(2, pool_scope("p0"), 2, ["p0"])
        keymap = bytes.fromhex("a2 01 01 01 02".replace(" ", ""))
        m2 = bytes([m[0] + 1]) + m[1:] + keymap + enc(1)
        self.assertEqual(cip88.validate(m2).reason, "DUPLICATE_MAP_KEY")

    def test_non_map_with_dup(self):
        self.assertEqual(cip88.validate(enc([0]) [:0] + bytes.fromhex("81a2010101 02".replace(" ", ""))).reason, "DUPLICATE_MAP_KEY")
        self.assertEqual(cip88.validate(enc([1])).reason, "REGISTRATION_NOT_MAP")

    def test_negative_nonce(self):
        sc = pool_scope("p0")
        P = enc({1: sc, 2: [], 3: [0], 4: -5})
        self.assertEqual(cip88.validate(build(2, sc, 0, ["p0"], payload=P)).reason, "NONCE_NOT_UINT")

    def test_s_not_below_order(self):
        sc = pool_scope("p0")
        P = payload_bytes(sc, 0, 1)
        k = key("p0")
        sig = k["priv"].sign(cip88.b256(P))
        s = int.from_bytes(sig[32:], "little") + cip88.L_ORDER
        bad = sig[:32] + (s % 2 ** 256).to_bytes(32, "little")
        self.assertEqual(cip88.validate(assemble(2, P, [[k["pub"], bad]])).reason, "SIGNATURE_INVALID")

    def test_variants(self):
        self.assertEqual(check.variants_of([bytes.fromhex("9f01ff")]), ["indefinite-length-array"])
        self.assertEqual(check.variants_of([bytes.fromhex("bf015f4101ffff")]), ["indefinite-length-map", "chunked-byte-string"])
        self.assertEqual(check.variants_of([bytes.fromhex("1800")]), ["non-shortest-head"])
        self.assertEqual(check.variants_of([bytes.fromhex("5801aa")]), ["non-shortest-head"])
        self.assertEqual(check.variants_of([bytes.fromhex("8101")]), [])

    def test_seeded_prior_nonce(self):
        ch = cip88.Chain()
        ch.seed([{"scope": {"type": 1, "id": key("p0")["hash"].hex()}, "highestNonce": "9", "activeStep": 0,
                  "calidus": {"status": "none", "key": None, "id": None}}])
        self.assertEqual(ch.step(0, build(2, pool_scope("p0"), 2, ["p0"], nonce=9)).reason, "NONCE_NOT_INCREASING")
        self.assertIsNone(ch.step(1, build(2, pool_scope("p0"), 2, ["p0"], nonce=10)).reason)


if __name__ == "__main__":
    unittest.main()
