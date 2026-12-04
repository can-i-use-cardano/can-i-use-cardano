import unittest

import helpers
from helpers import build, key, native_scope, pool_scope, script_sig, payload_bytes, assemble, cose_witness
import cbor
import cip88
from cbor import enc


def v(meta, hi=None):
    r = cip88.validate(meta, hi)
    return r.outcome, r.reason


def pool_reg(version=2, method=2, nonce=1, signers=("p0",), **kw):
    return build(version, pool_scope("p0"), method, list(signers), nonce=nonce, **kw)


class Basics(unittest.TestCase):
    def test_valid_pool_cose(self):
        self.assertEqual(v(pool_reg()), ("valid", None))

    def test_valid_pool_method0_v2(self):
        self.assertEqual(v(pool_reg(method=0)), ("valid", None))

    def test_v1_native(self):
        m = build(1, native_scope(script_sig("a")), 0, ["a"])
        self.assertEqual(v(m), ("valid", None))

    def test_v1_signs_payload_not_hash(self):
        sc = native_scope(script_sig("a"))
        P = payload_bytes(sc, 0, 1)
        k = key("a")
        m = assemble(1, P, [[k["pub"], k["priv"].sign(cip88.b256(P))]])
        self.assertEqual(v(m), ("invalid", "SIGNATURE_INVALID"))

    def test_v2_native_signs_hash(self):
        sc = native_scope(script_sig("a"))
        self.assertEqual(v(build(2, sc, 0, ["a"])), ("valid", None))
        P = payload_bytes(sc, 0, 1)
        k = key("a")
        m = assemble(2, P, [[k["pub"], k["priv"].sign(P)]])
        self.assertEqual(v(m), ("invalid", "SIGNATURE_INVALID"))

    def test_long_script_chunks_and_threshold(self):
        script = [3, 4, [script_sig("a"), script_sig("b"), script_sig("c"), [4, 5], [5, 99]]]
        sc = native_scope(script, split=17)
        self.assertEqual(v(build(1, sc, 0, ["a", "b"])), ("valid", None))
        self.assertEqual(v(build(1, sc, 0, ["a"])), ("invalid", "SCRIPT_NOT_SATISFIED"))  # 1 key + 2 time locks < 4
        sc2 = native_scope([3, 2, [script_sig("a"), script_sig("b"), script_sig("c")]])
        self.assertEqual(v(build(1, sc2, 0, ["a"])), ("invalid", "SCRIPT_NOT_SATISFIED"))


class Envelope(unittest.TestCase):
    def test_codes(self):
        self.assertEqual(v(b""), ("invalid", "CBOR_MALFORMED"))
        self.assertEqual(v(b"\xa0\x00"), ("invalid", "CBOR_MALFORMED"))
        self.assertEqual(v(bytes.fromhex("c001")), ("invalid", "NOT_METADATUM"))
        self.assertEqual(v(bytes.fromhex("f90000")), ("invalid", "NOT_METADATUM"))
        self.assertEqual(v(enc(b"x" * 65)), ("invalid", "NOT_METADATUM"))
        self.assertEqual(v(enc("x" * 65)), ("invalid", "NOT_METADATUM"))
        self.assertEqual(v(bytes.fromhex("a201010102")), ("invalid", "DUPLICATE_MAP_KEY"))
        self.assertEqual(v(enc([1])), ("invalid", "REGISTRATION_NOT_MAP"))
        self.assertEqual(v(enc({0: "1.0.0"})), ("invalid", "VERSION_NOT_UINT"))
        self.assertEqual(v(enc({0: 3})), ("unsupported", "VERSION_UNSUPPORTED"))
        self.assertEqual(v(enc({0: 0})), ("unsupported", "VERSION_UNSUPPORTED"))
        self.assertEqual(v(enc({0: 2})), ("invalid", "PAYLOAD_MISSING"))
        self.assertEqual(v(enc({0: 2, 1: 5})), ("invalid", "PAYLOAD_NOT_MAP"))
        self.assertEqual(v(enc({0: 2, 1: {1: [1, b""], 2: [], 3: [0]}})), ("invalid", "PAYLOAD_KEY_MISSING"))

    def test_text_keys_are_not_integer_keys(self):
        self.assertEqual(v(enc({"0": 2, "1": {}, "2": []})), ("invalid", "PAYLOAD_MISSING"))
        # text version key: version 1, pool scope unsupported there
        P = payload_bytes(pool_scope("p0"), 0, 1)
        m = enc({"0": 2}) [0:0]
        body = cbor._head(5, 3) + enc("0") + enc(2) + enc(1) + P + enc(2) + enc([[key("p0")["pub"], b"\0" * 64]])
        self.assertEqual(v(body), ("unsupported", "SCOPE_TYPE_UNSUPPORTED"))

    def test_dup_core_vs_noncore(self):
        # duplicate inside the value of an unknown registration key is ignored with it
        m = pool_reg()
        unknown = enc(9) + bytes.fromhex("a201010102")
        # patch: add entry key 9 to the top-level map (count 3 -> 4)
        m2 = bytes([m[0] + 1]) + m[1:] + unknown
        r = cip88.validate(m2)
        self.assertEqual((r.outcome, r.reason), ("valid", None))
        self.assertEqual(r.record["ignored"], [{"path": [9], "reasonCode": "UNKNOWN_REGISTRATION_KEY"}])
        # duplicate unknown top-level key itself is in the core
        m3 = bytes([m[0] + 2]) + m[1:] + enc(9) + enc(1) + enc(9) + enc(1)
        self.assertEqual(v(m3), ("invalid", "DUPLICATE_MAP_KEY"))


class PayloadRules(unittest.TestCase):
    def test_key_order_v2_vs_v1(self):
        sc = pool_scope("p0")
        P = enc({2: [], 1: sc, 3: [0], 4: 1})
        self.assertEqual(v(build(2, sc, 0, ["p0"], payload=P)), ("invalid", "PAYLOAD_KEY_ORDER"))
        sc0 = native_scope(script_sig("a"))
        P1 = enc({2: [], 1: sc0, 3: [0], 4: 1})
        self.assertEqual(v(build(1, sc0, 0, ["a"], payload=P1)), ("valid", None))

    def test_order_ignores_text_keys_and_checks_nested(self):
        sc = pool_scope("p0")
        P = enc({1: sc, 2: [], 3: [0], 4: 1, "9": 1, 6: {2: 1, 1: 1}})
        self.assertEqual(v(build(2, sc, 0, ["p0"], payload=P)), ("invalid", "PAYLOAD_KEY_ORDER"))
        P = enc({"z": 0, 1: sc, "a": 0, 2: [], 3: [0], 4: 1})
        self.assertEqual(v(build(2, sc, 0, ["p0"], payload=P)), ("valid", None))

    def test_field_types(self):
        sc = pool_scope("p0")
        for P, code in [(enc({1: sc, 2: [-1], 3: [0], 4: 1}), "FEATURE_SET_MALFORMED"),
                        (enc({1: sc, 2: [], 3: [0], 4: "1"}), "NONCE_NOT_UINT"),
                        (enc({1: sc, 2: [], 3: [0], 4: 1, 7: b"\0" * 31}), "CALIDUS_KEY_MALFORMED")]:
            self.assertEqual(v(build(2, sc, 0, ["p0"], payload=P)), ("invalid", code))

    def test_key7_in_v1_is_ignored(self):
        sc0 = native_scope(script_sig("a"))
        P = enc({1: sc0, 2: [], 3: [0], 4: 1, 7: b"\1" * 3})
        r = cip88.validate(build(1, sc0, 0, ["a"], payload=P))
        self.assertEqual(r.outcome, "valid")
        self.assertEqual(r.record["calidus"], None)
        self.assertEqual(r.record["ignored"], [{"path": [1, 7], "reasonCode": "UNKNOWN_PAYLOAD_KEY"}])

    def test_drop_oracle_and_details(self):
        sc = pool_scope("p0")
        P = enc({1: sc, 2: [], 3: [0], 4: 1, 5: ["htt", "a"], 6: {"x": 1}})
        r = cip88.validate(build(2, sc, 0, ["p0"], payload=P))
        self.assertEqual(r.outcome, "valid")
        self.assertIsNone(r.record["oracleUri"])
        self.assertEqual([d["reasonCode"] for d in r.record["dropped"]], ["ORACLE_URI_DROPPED", "CIP_DETAILS_DROPPED"])
        P = enc({1: sc, 2: [], 3: [0], 4: 1, 5: ["https", "a/b"], 6: {25: {0: 1}, 68: 3}})
        r = cip88.validate(build(2, sc, 0, ["p0"], payload=P))
        self.assertEqual(r.record["oracleUri"], ["https", "a/b"])
        self.assertEqual(r.record["cipDetails"], [25, 68])

    def test_payload_wrong_order_in_dropped_content_still_invalid(self):
        sc = pool_scope("p0")
        P = enc({1: sc, 2: [], 3: [0], 4: 1, 6: {2: 1, 1: 1}})
        self.assertEqual(v(build(2, sc, 0, ["p0"], payload=P)), ("invalid", "PAYLOAD_KEY_ORDER"))


class ScopeRules(unittest.TestCase):
    def test_scope_codes(self):
        def reg(scope, version=2):
            P = enc({1: scope, 2: [], 3: [0], 4: 1})
            return build(version, scope, 0, ["a"], payload=P)
        s = enc(script_sig("a"))
        h = cip88.b224(b"\x00" + s)
        self.assertEqual(v(reg("x")), ("invalid", "SCOPE_MALFORMED"))
        self.assertEqual(v(reg([])), ("invalid", "SCOPE_MALFORMED"))
        self.assertEqual(v(reg([2, h, [s]])), ("unsupported", "SCOPE_TYPE_UNSUPPORTED"))
        self.assertEqual(v(reg([1, h], 1)), ("unsupported", "SCOPE_TYPE_UNSUPPORTED"))
        self.assertEqual(v(reg([0, h])), ("invalid", "NATIVE_SCOPE_MALFORMED"))
        self.assertEqual(v(reg([0, h, s])), ("invalid", "SCRIPT_CHUNKS_NOT_ARRAY"))
        self.assertEqual(v(reg([0, h, []])), ("invalid", "SCRIPT_CHUNK_MALFORMED"))
        self.assertEqual(v(reg([0, h, [b""]])), ("invalid", "SCRIPT_CHUNK_MALFORMED"))
        self.assertEqual(v(reg([0, h, [s + b"\x00"]])), ("invalid", "SCRIPT_UNDECODABLE"))
        self.assertEqual(v(reg([0, b"\1" * 28, [s]])), ("invalid", "SCRIPT_HASH_MISMATCH"))
        self.assertEqual(v(reg([1, h[:27]])), ("invalid", "POOL_SCOPE_MALFORMED"))

    def test_script_grammar(self):
        k = key("a")["hash"]
        for bad in [[6, 1], [0, k[:27]], [4, -1], [3, [], []], [1, [[4, 1], [0]]], [0, k, 1]]:
            self.assertIsNone(cip88.parse_script(enc(bad)), bad)
        self.assertIsNotNone(cip88.parse_script(enc([3, -5, []])))
        self.assertIsNone(cip88.parse_script(bytes.fromhex("d90102") + enc([1, []])))
        self.assertIsNotNone(cip88.parse_script(bytes.fromhex("9f01" + "9fff" + "ff")))   # indefinite arrays

    def test_evaluation(self):
        a, b = key("a")["hash"], key("b")["hash"]
        t = lambda x: cip88.parse_script(enc(x))
        S = cip88.satisfied
        self.assertTrue(S(t([1, []]), set()))
        self.assertFalse(S(t([2, []]), {a}))
        self.assertTrue(S(t([3, 0, [[0, a]]]), set()))
        self.assertTrue(S(t([3, -3, []]), set()))
        self.assertFalse(S(t([3, 2, [[0, a]]]), {a}))
        self.assertTrue(S(t([3, 2, [[0, a], [0, a]]]), {a}))
        self.assertTrue(S(t([2, [[0, a], [4, 1]]]), set()))
        self.assertFalse(S(t([1, [[0, a], [0, b]]]), {a}))

    def test_no_signature_scripts_refused(self):
        for s in ([1, []], [3, 0, [script_sig("a")]], [2, [script_sig("a"), [5, 10]]]):
            sc = native_scope(s)
            self.assertEqual(v(build(1, sc, 0, ["a"])), ("invalid", "SCRIPT_NEEDS_NO_SIGNATURE"))


class MethodWitness(unittest.TestCase):
    def reg_with(self, method, version=2, witnesses=None, signers=("p0",)):
        sc = pool_scope("p0")
        P = enc({1: sc, 2: [], 3: [method] if not isinstance(method, list) else method, 4: 1})
        if witnesses is None:
            return build(version, sc, method if isinstance(method, int) else 0, list(signers), payload=P)
        return assemble(version, P, witnesses)

    def test_method_codes(self):
        self.assertEqual(v(self.reg_with("x")), ("invalid", "METHOD_MALFORMED"))
        self.assertEqual(v(self.reg_with([])), ("invalid", "METHOD_MALFORMED"))
        self.assertEqual(v(self.reg_with([1, [b"a"]])), ("unsupported", "METHOD_UNSUPPORTED"))
        self.assertEqual(v(self.reg_with([5])), ("unsupported", "METHOD_UNSUPPORTED"))
        self.assertEqual(v(self.reg_with([0, "x"], witnesses=[])), ("invalid", "METHOD_CONTEXT_UNEXPECTED"))

    def test_witness_presence_and_forms(self):
        sc = pool_scope("p0")
        P = payload_bytes(sc, 2, 1)
        body = cbor._head(5, 2) + enc(0) + enc(2) + enc(1) + P
        self.assertEqual(v(body), ("invalid", "WITNESSES_MISSING"))
        self.assertEqual(v(assemble(2, P, [])), ("invalid", "WITNESSES_MALFORMED"))
        k = key("p0")
        self.assertEqual(v(assemble(2, P, [[k["pub"], b"\0" * 64]])), ("invalid", "WITNESS_FORM_MISMATCH"))
        P0 = payload_bytes(sc, 0, 1)
        self.assertEqual(v(assemble(2, P0, [cose_witness("p0", P0)])), ("invalid", "WITNESS_FORM_MISMATCH"))
        self.assertEqual(v(assemble(2, P0, [[k["pub"], b"\0" * 63]])), ("invalid", "V1_WITNESS_MALFORMED"))
        self.assertEqual(v(assemble(2, P0, [[k["pub"][:31], b"\0" * 64]])), ("invalid", "V1_WITNESS_MALFORMED"))

    def cose(self, mutate):
        P = payload_bytes(pool_scope("p0"), 2, 1)
        w = cose_witness("p0", P)
        mutate(w)
        return v(assemble(2, P, [w]))

    def test_cose_codes(self):
        def setk(path, val):
            def f(w):
                o = w
                for p in path[:-1]:
                    o = o[p]
                o[path[-1]] = val
            return f
        self.assertEqual(self.cose(setk([0], "x")), ("invalid", "WITNESS_TYPE_MALFORMED"))
        self.assertEqual(self.cose(setk([0], 1)), ("unsupported", "WITNESS_TYPE_UNSUPPORTED"))
        self.assertEqual(self.cose(setk([5], 1)), ("invalid", "COSE_WITNESS_MALFORMED"))
        self.assertEqual(self.cose(setk([1, 3], -7)), ("invalid", "COSE_KEY_MALFORMED"))
        self.assertEqual(self.cose(setk([1, -1], 7)), ("invalid", "COSE_KEY_MALFORMED"))
        self.assertEqual(self.cose(setk([2], [b"x" * 41, 0, b"x" * 32])), ("invalid", "COSE_SIGN1_MALFORMED"))
        self.assertEqual(self.cose(lambda w: w[2].__setitem__(0, b"\xa0" * 41)), ("invalid", "COSE_PROTECTED_MALFORMED"))
        self.assertEqual(self.cose(lambda w: w[2].__setitem__(1, 1)), ("invalid", "COSE_HASHED_NOT_ZERO"))
        self.assertEqual(self.cose(lambda w: w[2].__setitem__(2, b"\0" * 32)), ("invalid", "COSE_PAYLOAD_MISMATCH"))
        self.assertEqual(self.cose(lambda w: w[2].__setitem__(3, bytes([w[2][3][0] ^ 1]) + w[2][3][1:])), ("invalid", "SIGNATURE_INVALID"))

    def test_cose_address_mismatch_resigned(self):
        P = payload_bytes(pool_scope("p0"), 2, 1)
        w = cose_witness("p0", P, address=b"\1" * 28)
        self.assertEqual(v(assemble(2, P, [w])), ("invalid", "COSE_ADDRESS_MISMATCH"))

    def test_protected_header_either_order(self):
        P = payload_bytes(pool_scope("p0"), 2, 1)
        k = key("p0")
        prot = enc({"address": k["hash"], 1: -8})
        pl = cip88.b256(P)
        msg = b"\x84\x6a" + b"Signature1" + b"\x58\x29" + prot + b"\x40\x58\x20" + pl
        w = {1: {1: 1, 3: -8, -1: 6, -2: k["pub"]}, 2: [prot, 0, pl, k["priv"].sign(msg)]}
        self.assertEqual(v(assemble(2, P, [w])), ("valid", None))

    def test_fail_closed_and_extra_witnesses(self):
        sc = pool_scope("p0")
        P = payload_bytes(sc, 0, 1)
        good = [key("p0")["pub"], key("p0")["priv"].sign(cip88.b256(P))]
        extra = [key("zz")["pub"], key("zz")["priv"].sign(cip88.b256(P))]
        bad = [key("zz")["pub"], b"\0" * 64]
        self.assertEqual(v(assemble(2, P, [good, extra, good])), ("valid", None))
        self.assertEqual(v(assemble(2, P, [good, bad])), ("invalid", "SIGNATURE_INVALID"))
        self.assertEqual(v(assemble(2, P, [extra])), ("invalid", "POOL_COLD_KEY_MISSING"))


class OrderOfEvaluation(unittest.TestCase):
    def test_earlier_rule_wins(self):
        # unsupported method (step 6) hides bad witnesses (step 7)
        sc = pool_scope("p0")
        P = enc({1: sc, 2: [], 3: [1], 4: 1})
        self.assertEqual(v(assemble(2, P, [])), ("unsupported", "METHOD_UNSUPPORTED"))
        # bad signature (step 8) hides missing authority (step 9)
        P = payload_bytes(sc, 0, 1)
        self.assertEqual(v(assemble(2, P, [[key("zz")["pub"], b"\0" * 64]])), ("invalid", "SIGNATURE_INVALID"))

    def test_rule_applies_to_all_items_first(self):
        # witness 0 fails SIGNATURE... but witness 1 has a malformed shape: shape (step 7) comes first
        sc = pool_scope("p0")
        P = payload_bytes(sc, 0, 1)
        w0 = [key("p0")["pub"], b"\0" * 64]
        w1 = [key("p0")["pub"], b"\0" * 10]
        self.assertEqual(v(assemble(2, P, [w0, w1])), ("invalid", "V1_WITNESS_MALFORMED"))


class NonceAndState(unittest.TestCase):
    def test_nonce_sequence(self):
        ch = cip88.Chain()
        regs = [pool_reg(nonce=5), pool_reg(nonce=5), pool_reg(nonce=4), pool_reg(nonce=6),
                pool_reg(nonce=2 ** 64 - 1), pool_reg(nonce=2 ** 64 - 1)]
        res = [ch.step(i, r).reason for i, r in enumerate(regs)]
        self.assertEqual(res, [None, "NONCE_NOT_INCREASING", "NONCE_NOT_INCREASING", None, None, "NONCE_NOT_INCREASING"])
        s = ch.state_json()
        self.assertEqual(s[0]["highestNonce"], "18446744073709551615")
        self.assertEqual(s[0]["activeStep"], 4)

    def test_nonce_zero_first(self):
        self.assertEqual(v(pool_reg(nonce=0)), ("valid", None))

    def test_scopes_separate_and_v1_v2_share(self):
        ch = cip88.Chain()
        a = native_scope(script_sig("p0"))
        self.assertIsNone(ch.step(0, pool_reg(nonce=5)).reason)
        # a policy with the same 28 bytes is a different scope: build one whose id is the pool id is not possible; use distinct
        self.assertIsNone(ch.step(1, build(1, a, 0, ["p0"], nonce=1)).reason)
        self.assertEqual(ch.step(2, build(2, a, 0, ["p0"], nonce=1)).reason, "NONCE_NOT_INCREASING")
        self.assertIsNone(ch.step(3, build(2, a, 0, ["p0"], nonce=2)).reason)

    def test_calidus_state(self):
        ck = key("cal")["pub"]
        ch = cip88.Chain()
        ch.step(0, pool_reg(nonce=1, calidus=ck))
        st = ch.state_json()[0]["calidus"]
        self.assertEqual((st["status"], st["key"]), ("active", ck.hex()))
        self.assertEqual(st["id"], cip88.calidus_id(ck))
        ch.step(1, pool_reg(nonce=2))
        self.assertEqual(ch.state_json()[0]["calidus"]["key"], ck.hex())
        r = ch.step(2, pool_reg(nonce=3, calidus=bytes(32)))
        self.assertEqual(r.record["calidus"], {"key": "00" * 32, "id": None, "revokes": True})
        st = ch.state_json()[0]["calidus"]
        self.assertEqual(st, {"status": "revoked", "key": None, "id": None})
        ch.step(3, pool_reg(nonce=4))
        self.assertEqual(ch.state_json()[0]["calidus"]["status"], "revoked")
        ch.step(4, pool_reg(nonce=5, calidus=ck))
        self.assertEqual(ch.state_json()[0]["calidus"]["status"], "active")

    def test_invalid_changes_nothing(self):
        ch = cip88.Chain()
        ch.step(0, pool_reg(nonce=5, calidus=key("cal")["pub"]))
        ch.step(1, pool_reg(nonce=9, signers=("zz",)))
        self.assertEqual(ch.state_json()[0]["highestNonce"], 5)

    def test_native_calidus_has_no_id(self):
        sc = native_scope(script_sig("a"))
        r = cip88.validate(build(2, sc, 0, ["a"], calidus=key("cal")["pub"]))
        self.assertEqual(r.record["calidus"]["id"], None)
        ch = cip88.Chain()
        ch.step(0, build(2, sc, 0, ["a"], calidus=key("cal")["pub"]))
        self.assertEqual(ch.state_json()[0]["calidus"]["id"], None)
        self.assertEqual(ch.state_json()[0]["calidus"]["status"], "active")


class EncodingVariants(unittest.TestCase):
    def test_indefinite_and_nonshortest_payload_signed_as_received(self):
        sc = pool_scope("p0")
        # indefinite-length payload map and a 4-byte nonce head
        P = (b"\xbf" + enc(1) + enc(sc) + enc(2) + enc([]) + enc(3) + enc([0]) + enc(4) + b"\x1a\x00\x00\x00\x07" + b"\xff")
        self.assertEqual(v(build(2, sc, 0, ["p0"], payload=P)), ("valid", None))
        r = cip88.validate(build(2, sc, 0, ["p0"], payload=P))
        self.assertEqual(r.record["nonce"], 7)


if __name__ == "__main__":
    unittest.main()
