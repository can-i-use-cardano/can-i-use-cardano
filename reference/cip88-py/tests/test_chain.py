import os
import unittest

import helpers  # noqa: F401
import chain_verdicts


@unittest.skipUnless(os.path.exists(chain_verdicts.FIXTURE), "mainnet fixture unavailable")
class MainnetTests(unittest.TestCase):
    def test_every_tx_gets_a_verdict_and_file_is_written(self):
        res = chain_verdicts.run()
        self.assertGreater(len(res), 0)
        for r in res:
            self.assertIn(r["verdict"], ("valid", "invalid", "unsupported"))
            self.assertEqual(r["reason"] is None, r["verdict"] == "valid")
        import json
        with open(chain_verdicts.OUT, "w", encoding="utf-8") as f:
            json.dump(res, f, indent=2)
            f.write("\n")

    def test_wrapper_is_unwrapped(self):
        import json
        tx = json.load(open(chain_verdicts.FIXTURE))["txs"][0]
        self.assertTrue(tx["metadatum_cbor_hex"].startswith("a1190363"))
        meta = chain_verdicts.metadatum_of(tx["metadatum_cbor_hex"])
        self.assertEqual(meta.hex(), tx["metadatum_cbor_hex"][8:])


if __name__ == "__main__":
    unittest.main()
