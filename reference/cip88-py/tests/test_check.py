import contextlib
import hashlib
import io
import json
import os
import tempfile
import unittest

import helpers
from helpers import build, key, native_scope, pool_scope, script_sig
import check
import cip88


def dump(o):
    return json.dumps(o, indent=2, ensure_ascii=False) + "\n"


def kinfo(label):
    k = key(label)
    return {"label": label, "publicKeyHex": k["pub"].hex(), "keyHashHex": k["hash"].hex()}


def fixture(keys=(), prior_state=None, prior_steps=None, network="preprod"):
    return {"network": network, "slot": None, "utxo": None, "parameters": None, "ledgerState": None,
            "keys": [kinfo(k) for k in keys], "priorState": prior_state or [], "priorSteps": prior_steps or []}


def step(meta, h=1000, i=0, tx=None):
    return {"blockHeight": h, "blockIndex": i, "slot": 100000000 + h, "txHash": tx, "metadatumHex": meta.hex()}


def expect_of(meta, prior=None):
    ch = cip88.Chain()
    r = ch.step(0, meta)
    return {"outcome": r.outcome, "reasonCode": r.reason, "rules": [r.rule] if r.rule else [], "record": r.record}


def case(cid, kind, feature, intent, expect, fx, derivation=None, onchain=None):
    return {"formatVersion": 1, "id": cid, "feature": feature, "kind": kind, "question": "q?",
            "questions": ["verdict"], "fixture": fx, "intent": intent, "expect": expect,
            "derivation": derivation, "onchain": onchain or []}


DER = {"base": None, "mutation": None, "target": None, "resigned": True, "encodingVariants": []}


def make_index(files):
    ids = sorted(files.items(), key=lambda kv: kv[1]["id"].encode())
    h = hashlib.sha256()
    for _, o in ids:
        h.update(dump(o).encode())
    kinds = {"validate": 0, "sequence": 0, "chain": 0, "produce": 0}
    for _, o in ids:
        kinds[o["kind"]] += 1
    return {"formatVersion": 1, "generator": "t", "reference": "0" * 40, "rulesVersion": 1, "caseCount": len(files),
            "byKind": kinds, "digest": h.hexdigest(),
            "cases": [{"id": o["id"], "kind": o["kind"], "feature": o["feature"], "path": p,
                       "rules": check.case_rules(o), "pending": False}
                      for p, o in ids]}


def run_dir(files):
    if "index.json" not in files and all(isinstance(v, dict) for v in files.values()):
        files = dict(files, **{"index.json": make_index(files)})
    with tempfile.TemporaryDirectory() as d:
        for rel, obj in files.items():
            p = os.path.join(d, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w", encoding="utf-8") as f:
                f.write(obj if isinstance(obj, str) else dump(obj))
        check.PROBLEMS.clear()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = check.main(["check.py", d])
        return rc, out.getvalue()


class CheckTests(unittest.TestCase):
    def make(self):
        pool = build(2, pool_scope("pc"), 2, ["pc"], nonce=7)
        v1 = case("cip88/base/v2-pool", "validate", "cip88.pool", {"steps": [step(pool)]}, expect_of(pool),
                  fixture(["pc"]), DER)
        bad = bytearray(pool)
        bad[-1] ^= 1
        bad = bytes(bad)
        e = expect_of(bad)
        v2 = case("cip88/signature/flip", "validate", "cip88.signature", {"steps": [step(bad)]}, e, fixture(["pc"]),
                  dict(DER, base="cip88/base/v2-pool", mutation="Flip a bit.", target="SIG-002", resigned=False))
        m1 = build(2, pool_scope("pc"), 2, ["pc"], nonce=1)
        m2 = build(2, pool_scope("pc"), 2, ["pc"], nonce=1)
        ch = cip88.Chain()
        rs = [ch.step(0, m1), ch.step(1, m2)]
        seq = case("cip88/nonce/equal", "sequence", "cip88.nonce", {"steps": [step(m1, 1000), step(m2, 1001)]},
                   {"steps": [{"outcome": r.outcome, "reasonCode": r.reason, "rules": [r.rule] if r.rule else [], "record": r.record} for r in rs],
                    "finalState": ch.state_json()}, fixture(["pc"]), dict(DER, target="NON-001"))
        return {"base/v2-pool.json": v1, "signature/flip.json": v2, "nonce/equal.json": seq}

    def test_agreeing_cases_pass(self):
        files = self.make()
        rc, out = run_dir(files)
        self.assertIn("0 disagreements", out, out)
        self.assertEqual(rc, 0)

    def test_disagreement_reported(self):
        files = self.make()
        files["signature/flip.json"]["expect"]["reasonCode"] = "COSE_PAYLOAD_MISMATCH"
        rc, out = run_dir(files)
        self.assertEqual(rc, 1)
        self.assertIn("cip88/signature/flip | expect.reasonCode | expected: COSE_PAYLOAD_MISMATCH | computed: SIGNATURE_INVALID", out)

    def test_state_and_record_diff(self):
        files = self.make()
        files["nonce/equal.json"]["expect"]["finalState"][0]["highestNonce"] = 2
        files["base/v2-pool.json"]["expect"]["record"]["nonce"] = 8
        rc, out = run_dir(files)
        self.assertIn("expect.finalState[0].highestNonce", out)
        self.assertIn("expect.record.nonce", out)

    def test_shape_and_format(self):
        files = self.make()
        del files["base/v2-pool.json"]["derivation"]
        files["nonce/equal.json"] = dump(files["nonce/equal.json"]).replace("  ", "\t", 1)
        rc, out = run_dir(files)
        self.assertEqual(rc, 1)
        self.assertIn("shape:case", out)
        self.assertIn("shape:format", out)

    def test_key_derivation_checked(self):
        files = self.make()
        files["base/v2-pool.json"]["fixture"]["keys"][0]["keyHashHex"] = "00" * 28
        rc, out = run_dir(files)
        self.assertIn("fixture.keys[0].keyHashHex", out)

    def test_big_integers_both_forms(self):
        big = build(2, pool_scope("pc"), 2, ["pc"], nonce=2 ** 64 - 1)
        e = expect_of(big)
        self.assertEqual(e["record"]["nonce"], "18446744073709551615")
        c = case("cip88/nonce/max", "validate", "cip88.nonce", {"steps": [step(big)]}, e, fixture(["pc"]), DER)
        rc, out = run_dir({"nonce/max.json": c})
        self.assertEqual(rc, 0, out)

    def test_index_checked(self):
        files = self.make()
        ix = make_index(files)
        rc, out = run_dir(dict(files, **{"index.json": ix}))
        self.assertEqual(rc, 0, out)
        ix["digest"] = "0" * 64
        rc, out = run_dir(dict(files, **{"index.json": ix}))
        self.assertIn("index | digest", out)

    def test_produce(self):
        s = script_sig("pol")
        sc = native_scope(s)
        from cbor import enc
        sh = enc(s)
        intent = {"version": 1, "scope": {"type": 0, "id": sc[1].hex(), "scriptHex": sh.hex(),
                                          "scriptJson": {"type": "sig", "keyHash": key("pol")["hash"].hex()}, "coldKey": None},
                  "featureSet": [25], "method": 0, "nonce": 5, "oracleUri": None, "cipDetailsHex": None,
                  "calidusKey": None, "signers": ["pol"], "output": "metadatum"}
        rec = {"version": 1, "scope": {"type": 0, "id": sc[1].hex()}, "method": 0, "featureSet": [25], "nonce": 5,
               "oracleUri": None, "cipDetails": None, "calidus": None, "ignored": [], "dropped": []}
        c = case("cip88/produce/v1", "produce", "cip88.native-script", intent,
                 {"outcome": "build", "reference": "valid", "record": rec, "bytes": []}, fixture(["pol"]), DER)
        rc, out = run_dir({"produce/v1.json": c})
        self.assertEqual(rc, 0, out)
        c2 = json.loads(dump(c))
        c2["intent"]["signers"] = []
        rc, out = run_dir({"produce/v1.json": c2})
        self.assertIn("expect.outcome", out)


if __name__ == "__main__":
    unittest.main()
