import json
import os
import re
import subprocess
import unittest

import helpers
import bech32
import cip88
from cbor import enc

SPEC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "spec", "cip88")
WORKED = ("a3000201a5018201581c4a930ad12820627500fbd68b071a22ef558acbdfbff53699f21152ce0280038102041a08d0bd7b"
          "07582057758911253f6b31df2a87c10eb08a2c9b8450768cb8dd0d378d93f7c2e220f00281a201a401010327200621582064e7"
          "344b00dcde14e6a498d79d96bfd72d73e2138802c41e6dd9b46662013f3002845829a201276761646472657373581c4a930ad1"
          "2820627500fbd68b071a22ef558acbdfbff53699f21152ce0058209fbfa7da5a94f7de7fd9eb6976a3c72fa39e8d909b10fff8"
          "e83b7a6b238df9e058406b0ee625102b1e254698987f079e51f43585c45f837d408ce23b35619ed97c5a371c52834ba4a588e7"
          "6d02bdccd9d368077a85bbfd7935588730300686ecec06")


def convert(v, is_key=False):
    if isinstance(v, dict):
        return {int(k): convert(x) for k, x in v.items()}
    if isinstance(v, list):
        return [convert(x) for x in v]
    if isinstance(v, str) and v.startswith("0x"):
        return bytes.fromhex(v[2:])
    return v


def load_example():
    try:
        out = subprocess.run(["git", "-C", "/home/adam/crypto2099/CIPs", "show",
                              "5674581:CIP-0088/CIPs/common/CIP88_Master_v2.example.json"],
                             capture_output=True, check=True).stdout
    except (OSError, subprocess.CalledProcessError):
        return None
    return json.loads(out)


class ExampleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ex = load_example()

    def test_example_matches_worked_bytes(self):
        if self.ex is None:
            self.skipTest("CIPs checkout unavailable")
        meta = enc(convert(self.ex["867"]))
        self.assertEqual(meta.hex(), WORKED)
        self.assertEqual(len(meta), 276)

    def test_example_valid_and_calidus_id(self):
        meta = bytes.fromhex(WORKED)
        r = cip88.validate(meta)
        self.assertEqual((r.outcome, r.reason), ("valid", None))
        self.assertEqual(r.record["calidus"]["id"], "calidus15yt3nqapz799tvp2lt8adttt29k6xa2xnltahn655tu4sgcph42p7")
        self.assertEqual(r.record["nonce"], 147897723)
        self.assertEqual(r.record["scope"], {"type": 1, "id": "4a930ad12820627500fbd68b071a22ef558acbdfbff53699f21152ce"})
        self.assertFalse(r.record["calidus"]["revokes"])

    def test_calidus_spec_values(self):
        key = bytes.fromhex("57758911253f6b31df2a87c10eb08a2c9b8450768cb8dd0d378d93f7c2e220f0")
        self.assertEqual(cip88.b224(key).hex(), "171983a1178a55b02afacfd6ad6b516da375469fd7dbcf54a2f95823")
        self.assertEqual(cip88.calidus_id(key), "calidus15yt3nqapz799tvp2lt8adttt29k6xa2xnltahn655tu4sgcph42p7")

    def test_bech32_bip173_vector(self):
        # BIP-173 test vector: A12UEL5L is a valid empty-data string for hrp "a"
        self.assertEqual(bech32.encode("a", b""), "a12uel5l")

    def test_payload_span_and_hash(self):
        meta = bytes.fromhex(WORKED)
        self.assertEqual(cip88.b256(meta[4:84]).hex(), "9fbfa7da5a94f7de7fd9eb6976a3c72fa39e8d909b10fff8e83b7a6b238df9e0")


class KeyTests(unittest.TestCase):
    def test_example_label(self):
        k = cip88.derive_key("example")
        self.assertEqual(("cip88-conformance:example").encode().hex(), "63697038382d636f6e666f726d616e63653a6578616d706c65")
        self.assertEqual(k["seed"].hex(), "9602ca7cf1b8f5e6e676d49a8513456a8121795e07cc73bd0e09c7a5caa18ef7")
        self.assertEqual(k["pub"].hex(), "5b3c48853f218e90ce6494e188a5a4c7f6243953bafedc79fac5f0fe9ef411e0")
        self.assertEqual(k["hash"].hex(), "2845b792dac38117879fbe224e2791436472bb38b82ce18ca153c98b")
        self.assertEqual(cip88.sign("example", b"\xa0").hex(),
                         "d1a9f2f1d31f2608d20a20954a5e2e1121236a3b1388b1f8fd9a50c36fdcff199a89e5a22d510a32c5dde74babafb7c62db28377ea6fa6c271c0b261ee6d0e0b")


class RulesConsistency(unittest.TestCase):
    def test_md_table_matches_json(self):
        with open(os.path.join(SPEC, "rules.md"), encoding="utf-8") as fh:
            md = fh.read()
        rows = re.findall(r"^\| ([A-Z]{3}-\d{3}) \| .*\| `(invalid|unsupported|ignored|permitted|derive)` \| (?:`([A-Z0-9_]+)`|none) \|$",
                          md, re.M)
        self.assertEqual(len(rows), len(cip88.RULES))
        for rid, outcome, code in rows:
            self.assertEqual(cip88.RULES[rid]["outcome"], outcome, rid)
            self.assertEqual(cip88.RULES[rid]["reasonCode"] or "", code, rid)

    def test_order_matches_md_steps(self):
        self.assertEqual(cip88.RULE_ORDER[0], "DEC-001")
        self.assertEqual(cip88.RULE_ORDER[-1], "NON-001")


if __name__ == "__main__":
    unittest.main()
