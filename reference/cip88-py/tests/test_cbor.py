import unittest

import helpers  # noqa: F401
import cbor
from cbor import CborError, decode


class SpanTests(unittest.TestCase):
    def test_spans(self):
        d = bytes.fromhex("a2 01 83 01 02 03 63 61 62 63 18 2a".replace(" ", ""))
        n = decode(d)
        self.assertEqual((n.start, n.end), (0, len(d)))
        k1, v1 = n.items[0]
        self.assertEqual((k1.start, k1.end, v1.start, v1.end), (1, 2, 2, 6))
        k2, v2 = n.items[1]
        self.assertEqual((k2.start, k2.end), (6, 10))
        self.assertEqual(k2.val, b"abc")
        self.assertEqual((v2.start, v2.end, v2.val), (10, 12, 42))

    def test_indefinite_span_includes_break(self):
        d = bytes.fromhex("bf01 9f0102ff ff".replace(" ", ""))
        n = decode(d)
        self.assertTrue(n.indef)
        self.assertEqual((n.items[0][1].start, n.items[0][1].end), (2, 6))
        self.assertEqual(n.end, len(d))

    def test_non_shortest_head_accepted_and_kept(self):
        n = decode(bytes.fromhex("1800"))
        self.assertEqual(n.val, 0)
        n = decode(bytes.fromhex("1b0000000000000001"))
        self.assertEqual((n.val, n.end), (1, 9))

    def test_chunks_joined(self):
        n = decode(bytes.fromhex("5f410142" + "0203ff"))
        self.assertEqual(n.val, b"\x01\x02\x03")
        self.assertEqual(len(n.chunks), 2)

    def test_negative_ints(self):
        self.assertEqual(decode(bytes([0x20])).val, -1)
        self.assertEqual(decode(bytes.fromhex("3bffffffffffffffff")).val, -(2 ** 64))


class MalformedTests(unittest.TestCase):
    def bad(self, h):
        with self.assertRaises(CborError):
            decode(bytes.fromhex(h))

    def test_malformed(self):
        for h in ["", "18", "82 01", "a1 01", "ff", "1f", "5f 01 ff", "5f 5f ff ff", "7f 41 00 ff",
                  "9f 01", "bf 01 ff", "1c", "01 02", "c0", "5a ffffffff", "9b ffffffffffffffff"]:
            with self.subTest(h=h):
                self.bad(h.replace(" ", ""))

    def test_utf8_per_chunk(self):
        # U+00E9 split across two chunks: each chunk invalid on its own, whole string valid
        n = decode(bytes.fromhex("7f61c361a9ff"))
        self.assertEqual(n.val.decode(), "é")
        self.assertFalse(cbor.text_valid(n))
        self.assertTrue(cbor.text_valid(decode(bytes.fromhex("7f62c3a9ff"))))
        self.assertFalse(cbor.text_valid(decode(bytes.fromhex("61ff"))))


class DuplicateTests(unittest.TestCase):
    def dup(self, h):
        return cbor.has_dup_key(decode(bytes.fromhex(h.replace(" ", ""))))

    def test_int_widths_equal(self):
        self.assertTrue(self.dup("a2 01 01 1801 02"))

    def test_kinds_differ(self):
        self.assertFalse(self.dup("a2 01 01 6131 02"))
        self.assertFalse(self.dup("a2 6131 01 4131 02"))

    def test_text_chunked_equals_plain(self):
        # "ab" as one text string and as two chunks
        self.assertTrue(self.dup("a2 626162 01 7f616161 62ff 02"))

    def test_array_and_map_keys(self):
        self.assertTrue(self.dup("a2 82 01 02 01 82 01 02 02"))
        self.assertTrue(self.dup("a2 a2 01 02 03 04 01 a2 03 04 01 02 02"))
        self.assertFalse(self.dup("a2 82 01 02 01 82 02 01 02"))


if __name__ == "__main__":
    unittest.main()
