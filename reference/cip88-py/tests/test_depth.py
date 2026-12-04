import unittest

import helpers
from helpers import build, key, native_scope, pool_scope, script_sig
import cbor
import cip88
from cbor import enc

BUDGET = 16155


def nested_script(depth):
    s = script_sig("a")
    for _ in range(depth):
        s = [1, [s]]
    return s


class DepthTests(unittest.TestCase):
    def test_script_filling_budget(self):
        best = None
        lo, hi = 1000, 8000
        while lo <= hi:
            mid = (lo + hi) // 2
            m = build(1, native_scope(nested_script(mid)), 0, ["a"])
            if len(m) <= BUDGET:
                best, lo = (mid, m), mid + 1
            else:
                hi = mid - 1
        depth, m = best
        self.assertGreater(depth, 4900)
        r = cip88.validate(m)
        self.assertEqual((r.outcome, r.reason), ("valid", None), depth)

    def test_key6_array_filling_budget(self):
        sc = pool_scope("p0")
        base = len(build(2, sc, 2, ["p0"], extra={6: {1: []}}))
        depth = BUDGET - base
        nest = b"\x81" * depth + b"\x80"
        P = (b"\xa5" + enc(1) + enc(sc) + enc(2) + enc([]) + enc(3) + enc([2]) + enc(4) + enc(1) + enc(6)
             + b"\xa1" + enc(1) + nest)
        m = build(2, sc, 2, ["p0"], payload=P)
        self.assertLessEqual(len(m), BUDGET)
        self.assertGreater(depth, 15000)
        r = cip88.validate(m)
        self.assertEqual((r.outcome, r.reason), ("valid", None))
        self.assertEqual(r.record["cipDetails"], [1])

    def test_deep_dup_and_equality(self):
        # deep duplicate keys must be found, not crash
        deep = b"\x81" * 12000 + b"\xa2\x01\x01\x01\x02"
        m = b"\xa1\x01" + deep
        self.assertEqual(cip88.validate(m).reason, "DUPLICATE_MAP_KEY")
        a = cbor.decode(b"\x81" * 12000 + b"\x00")
        b = cbor.decode(b"\x81" * 12000 + b"\x00")
        self.assertTrue(cbor.eq(a, b))


if __name__ == "__main__":
    unittest.main()
