"""Independent checker: python3 -I reference/cip88-py/check.py <cases-dir>

Reads every case file, computes the outcome from the case's inputs with cip88.py, compares it with
the case's `expect`, and checks the case's shape against spec/cip88/case-format.md.
"""
import copy
import hashlib
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import cip88  # noqa: E402
import cbor  # noqa: E402

MAXJ = 2 ** 53 - 1
HEX = re.compile(r"^([0-9a-f]{2})*$")
ID_RE = re.compile(r"^cip88/[a-z0-9-]+/[a-z0-9-]+$")
FEATURES = {"cip88.envelope", "cip88.native-script", "cip88.pool", "cip88.witness-ed25519",
            "cip88.witness-cose", "cip88.signature", "cip88.calidus", "cip88.nonce"}
FEATURES |= {r["feature"] for r in cip88.RULES.values()}
QUESTIONS = {"verdict", "state", "bytes", "transaction"}

PROBLEMS = []   # (case id, field, expected, computed)


def short(x):
    s = x if isinstance(x, str) else json.dumps(x, ensure_ascii=False, sort_keys=False)
    return s if len(s) <= 220 else s[:217] + "..."


def report(cid, field, exp, got):
    PROBLEMS.append((cid, field, exp, got))


# ------------------------------------------------------------------ shape

class Shape:
    def __init__(self, cid):
        self.cid = cid

    def bad(self, path, msg, got=None):
        report(self.cid, "shape:" + path, msg, got if got is not None else "")

    def obj(self, o, keys, path):
        if not isinstance(o, dict):
            self.bad(path, "object", o)
            return False
        ks = list(o.keys())
        if ks != keys:
            if set(ks) != set(keys):
                self.bad(path, "keys " + ",".join(keys), ",".join(ks))
            else:
                self.bad(path, "key order " + ",".join(keys), ",".join(ks))
            return not (set(keys) - set(ks))
        return True

    def integer(self, x, path, nullable=False, lo=None):
        if x is None and nullable:
            return
        if isinstance(x, bool) or not isinstance(x, (int, str)):
            self.bad(path, "integer", x)
            return
        if isinstance(x, str):
            if not re.fullmatch(r"-?(0|[1-9][0-9]*)", x) or abs(int(x)) <= MAXJ:
                self.bad(path, "integer in its one written form (string only above 2^53-1)", x)
                return
        elif abs(x) > MAXJ:
            self.bad(path, "string form above 2^53-1", x)
        if lo is not None and int(x) < lo:
            self.bad(path, "integer >= %d" % lo, x)

    def hexs(self, x, path, nullable=False, size=None):
        if x is None and nullable:
            return
        if not isinstance(x, str) or not HEX.match(x):
            self.bad(path, "lowercase hex", x)
        elif size is not None and len(x) != size * 2:
            self.bad(path, "hex of %d bytes" % size, x)

    def string(self, x, path, nullable=False):
        if x is None and nullable:
            return
        if not isinstance(x, str):
            self.bad(path, "string", x)

    def arr(self, x, path):
        if not isinstance(x, list):
            self.bad(path, "array", x)
            return False
        return True

    def step(self, s, path):
        if not self.obj(s, ["blockHeight", "blockIndex", "slot", "txHash", "metadatumHex"], path):
            return
        self.integer(s["blockHeight"], path + ".blockHeight", lo=0)
        self.integer(s["blockIndex"], path + ".blockIndex", lo=0)
        self.integer(s["slot"], path + ".slot", lo=0)
        self.hexs(s["txHash"], path + ".txHash", nullable=True, size=32)
        self.hexs(s["metadatumHex"], path + ".metadatumHex")

    def state(self, s, path):
        if not self.obj(s, ["scope", "highestNonce", "activeStep", "calidus"], path):
            return
        if self.obj(s["scope"], ["type", "id"], path + ".scope"):
            self.integer(s["scope"]["type"], path + ".scope.type")
            self.hexs(s["scope"]["id"], path + ".scope.id", size=28)
        self.integer(s["highestNonce"], path + ".highestNonce")
        self.integer(s["activeStep"], path + ".activeStep", lo=0)
        c = s["calidus"]
        if self.obj(c, ["status", "key", "id"], path + ".calidus"):
            if c["status"] not in ("none", "active", "revoked"):
                self.bad(path + ".calidus.status", "none|active|revoked", c["status"])
            self.hexs(c["key"], path + ".calidus.key", nullable=True, size=32)
            self.string(c["id"], path + ".calidus.id", nullable=True)

    def record(self, r, path):
        if not self.obj(r, ["version", "scope", "method", "featureSet", "nonce", "oracleUri", "cipDetails",
                            "calidus", "ignored", "dropped"], path):
            return
        self.integer(r["version"], path + ".version")
        if self.obj(r["scope"], ["type", "id"], path + ".scope"):
            self.integer(r["scope"]["type"], path + ".scope.type")
            self.hexs(r["scope"]["id"], path + ".scope.id", size=28)
        self.integer(r["method"], path + ".method")
        if self.arr(r["featureSet"], path + ".featureSet"):
            for i, x in enumerate(r["featureSet"]):
                self.integer(x, "%s.featureSet[%d]" % (path, i))
        self.integer(r["nonce"], path + ".nonce")
        if r["oracleUri"] is not None and self.arr(r["oracleUri"], path + ".oracleUri"):
            for i, x in enumerate(r["oracleUri"]):
                self.string(x, "%s.oracleUri[%d]" % (path, i))
        if r["cipDetails"] is not None and self.arr(r["cipDetails"], path + ".cipDetails"):
            for i, x in enumerate(r["cipDetails"]):
                self.integer(x, "%s.cipDetails[%d]" % (path, i))
        c = r["calidus"]
        if c is not None and self.obj(c, ["key", "id", "revokes"], path + ".calidus"):
            self.hexs(c["key"], path + ".calidus.key", size=32)
            self.string(c["id"], path + ".calidus.id", nullable=True)
            if not isinstance(c["revokes"], bool):
                self.bad(path + ".calidus.revokes", "boolean", c["revokes"])
        for f in ("ignored", "dropped"):
            if self.arr(r[f], path + "." + f):
                for i, e in enumerate(r[f]):
                    p = "%s.%s[%d]" % (path, f, i)
                    if self.obj(e, ["path", "reasonCode"], p):
                        self.string(e["reasonCode"], p + ".reasonCode")
                        if self.arr(e["path"], p + ".path"):
                            for j, sg in enumerate(e["path"]):
                                if isinstance(sg, dict):
                                    if list(sg.keys()) not in (["text"], ["cborHex"]):
                                        self.bad("%s.path[%d]" % (p, j), "{text} or {cborHex}", sg)
                                else:
                                    self.integer(sg, "%s.path[%d]" % (p, j))

    def verdict(self, e, path):
        if not self.obj(e, ["outcome", "reasonCode", "rules", "record"], path):
            return
        if e["outcome"] not in ("valid", "invalid", "unsupported"):
            self.bad(path + ".outcome", "valid|invalid|unsupported", e["outcome"])
        self.string(e["reasonCode"], path + ".reasonCode", nullable=True)
        if self.arr(e["rules"], path + ".rules"):
            for x in e["rules"]:
                if x not in cip88.RULES:
                    self.bad(path + ".rules", "a rule id of rules.json", x)
        if e["record"] is not None:
            self.record(e["record"], path + ".record")


def check_shape(case, kind_expected_by_path, path_id):
    S = Shape(case.get("id", path_id) if isinstance(case, dict) else path_id)
    top = ["formatVersion", "id", "feature", "kind", "question", "questions", "fixture", "intent", "expect",
           "derivation", "onchain"]
    if not S.obj(case, top, "case"):
        return S
    if case["formatVersion"] != 1:
        S.bad("formatVersion", "1", case["formatVersion"])
    if not (isinstance(case["id"], str) and ID_RE.match(case["id"])):
        S.bad("id", "cip88/<group>/<name>", case["id"])
    if case["id"] != path_id:
        S.bad("id", "id equal to the file path " + path_id, case["id"])
    if case["feature"] not in FEATURES:
        S.bad("feature", "a feature row of rules.json", case["feature"])
    if case["kind"] not in ("validate", "sequence", "chain", "produce"):
        S.bad("kind", "validate|sequence|chain|produce", case["kind"])
    S.string(case["question"], "question")
    if S.arr(case["questions"], "questions"):
        if not case["questions"] or any(q not in QUESTIONS for q in case["questions"]):
            S.bad("questions", "non-empty subset of verdict,state,bytes,transaction", case["questions"])
    fx = case["fixture"]
    if S.obj(fx, ["network", "slot", "utxo", "parameters", "ledgerState", "keys", "priorState", "priorSteps"], "fixture"):
        if fx["network"] not in ("mainnet", "preprod", "preview"):
            S.bad("fixture.network", "mainnet|preprod|preview", fx["network"])
        S.integer(fx["slot"], "fixture.slot", nullable=True)
        if fx["ledgerState"] is not None:
            S.bad("fixture.ledgerState", "null", fx["ledgerState"])
        if case["kind"] != "produce":
            for f in ("utxo", "parameters", "slot"):
                if fx[f] is not None:
                    S.bad("fixture." + f, "null outside produce cases", fx[f])
        if S.arr(fx["keys"], "fixture.keys"):
            for i, k in enumerate(fx["keys"]):
                p = "fixture.keys[%d]" % i
                if S.obj(k, ["label", "publicKeyHex", "keyHashHex"], p):
                    S.hexs(k["publicKeyHex"], p + ".publicKeyHex", size=32)
                    S.hexs(k["keyHashHex"], p + ".keyHashHex", size=28)
        if S.arr(fx["priorState"], "fixture.priorState"):
            for i, s in enumerate(fx["priorState"]):
                S.state(s, "fixture.priorState[%d]" % i)
        if S.arr(fx["priorSteps"], "fixture.priorSteps"):
            for i, s in enumerate(fx["priorSteps"]):
                S.step(s, "fixture.priorSteps[%d]" % i)
    kind, it, ex = case["kind"], case["intent"], case["expect"]
    if kind in ("validate", "sequence", "chain"):
        if S.obj(it, ["steps"], "intent") and S.arr(it["steps"], "intent.steps"):
            for i, s in enumerate(it["steps"]):
                S.step(s, "intent.steps[%d]" % i)
            if kind == "validate" and len(it["steps"]) != 1:
                S.bad("intent.steps", "exactly one step", len(it["steps"]))
            if kind != "validate" and not it["steps"]:
                S.bad("intent.steps", "at least one step", 0)
    if kind == "validate":
        S.verdict(ex, "expect")
    elif kind in ("sequence", "chain"):
        if S.obj(ex, ["steps", "finalState"], "expect"):
            if S.arr(ex["steps"], "expect.steps"):
                for i, e in enumerate(ex["steps"]):
                    S.verdict(e, "expect.steps[%d]" % i)
            if S.arr(ex["finalState"], "expect.finalState"):
                for i, e in enumerate(ex["finalState"]):
                    S.state(e, "expect.finalState[%d]" % i)
    elif kind == "produce":
        want = ["version", "scope", "featureSet", "method", "nonce", "oracleUri", "cipDetailsHex", "calidusKey",
                "signers", "output"]
        if S.obj(it, want, "intent"):
            S.integer(it["version"], "intent.version")
            if S.obj(it["scope"], ["type", "id", "scriptHex", "scriptJson", "coldKey"], "intent.scope"):
                sc = it["scope"]
                S.integer(sc["type"], "intent.scope.type")
                S.hexs(sc["id"], "intent.scope.id", size=28)
                S.hexs(sc["scriptHex"], "intent.scope.scriptHex", nullable=True)
                S.string(sc["coldKey"], "intent.scope.coldKey", nullable=True)
            if S.arr(it["featureSet"], "intent.featureSet"):
                for i, x in enumerate(it["featureSet"]):
                    S.integer(x, "intent.featureSet[%d]" % i)
            S.integer(it["method"], "intent.method")
            S.integer(it["nonce"], "intent.nonce")
            if it["oracleUri"] is not None and S.arr(it["oracleUri"], "intent.oracleUri"):
                for i, x in enumerate(it["oracleUri"]):
                    S.string(x, "intent.oracleUri[%d]" % i)
            if it["cipDetailsHex"] is not None:
                S.bad("intent.cipDetailsHex", "null in this format version", it["cipDetailsHex"])
            ck = it["calidusKey"]
            if ck is not None and not (isinstance(ck, dict) and list(ck.keys()) in (["label"], ["hex"])):
                S.bad("intent.calidusKey", "{label}, {hex} or null", ck)
            if S.arr(it["signers"], "intent.signers"):
                for i, x in enumerate(it["signers"]):
                    S.string(x, "intent.signers[%d]" % i)
            if it["output"] not in ("metadatum", "transaction"):
                S.bad("intent.output", "metadatum|transaction", it["output"])
        if S.obj(ex, ["outcome", "reference", "record", "bytes"], "expect"):
            if ex["outcome"] not in ("build", "refuse"):
                S.bad("expect.outcome", "build|refuse", ex["outcome"])
            if ex["record"] is not None:
                S.record(ex["record"], "expect.record")
            S.arr(ex["bytes"], "expect.bytes")
    d = case["derivation"]
    if kind == "chain":
        if d is not None:
            S.bad("derivation", "null in a chain case", d)
    elif S.obj(d, ["base", "mutation", "target", "resigned", "encodingVariants"], "derivation"):
        S.string(d["base"], "derivation.base", nullable=True)
        S.string(d["mutation"], "derivation.mutation", nullable=True)
        if d["target"] is not None and d["target"] not in cip88.RULES:
            S.bad("derivation.target", "a rule id or null", d["target"])
        if not isinstance(d["resigned"], bool):
            S.bad("derivation.resigned", "boolean", d["resigned"])
        if S.arr(d["encodingVariants"], "derivation.encodingVariants"):
            for v in d["encodingVariants"]:
                if v not in VARIANT_ORDER:
                    S.bad("derivation.encodingVariants", "known variant", v)
        if d["target"] is not None and d["target"] in cip88.RULES and \
                cip88.RULES[d["target"]]["feature"] != case["feature"]:
            S.bad("feature", "feature of target rule %s (%s)" % (d["target"], cip88.RULES[d["target"]]["feature"]),
                  case["feature"])
    if S.arr(case["onchain"], "onchain"):
        for i, o in enumerate(case["onchain"]):
            p = "onchain[%d]" % i
            if S.obj(o, ["network", "txHash", "blockHeight", "blockIndex", "slot", "metadatumHex", "bytesFrom",
                         "source", "collectedOn", "accepted", "nodeError"], p):
                if o["bytesFrom"] not in ("transaction", "db-sync"):
                    S.bad(p + ".bytesFrom", "transaction|db-sync", o["bytesFrom"])
                S.hexs(o["txHash"], p + ".txHash", size=32)
                S.hexs(o["metadatumHex"], p + ".metadatumHex")
                if not isinstance(o["accepted"], bool):
                    S.bad(p + ".accepted", "boolean", o["accepted"])
        if kind == "chain" and not case["onchain"]:
            S.bad("onchain", "observations in a chain case", [])
    return S


# ------------------------------------------------------------------ normalisation and diff

def unj(x):
    if isinstance(x, str) and re.fullmatch(r"-?[0-9]+", x):
        return int(x)
    return x


def norm_record(r):
    if not isinstance(r, dict):
        return r
    r = copy.deepcopy(r)

    def fix(d, k):
        if isinstance(d, dict) and k in d:
            d[k] = unj(d[k])
    for k in ("version", "method", "nonce"):
        fix(r, k)
    fix(r.get("scope") if isinstance(r.get("scope"), dict) else None, "type")
    for f in ("featureSet", "cipDetails"):
        if isinstance(r.get(f), list):
            r[f] = [unj(x) for x in r[f]]
    for f in ("ignored", "dropped"):
        if isinstance(r.get(f), list):
            for e in r[f]:
                if isinstance(e, dict) and isinstance(e.get("path"), list):
                    e["path"] = [unj(x) if isinstance(x, str) else x for x in e["path"]]
    return r


def norm_state(lst):
    if not isinstance(lst, list):
        return lst
    lst = copy.deepcopy(lst)
    for s in lst:
        if isinstance(s, dict):
            for k in ("highestNonce", "activeStep"):
                if k in s:
                    s[k] = unj(s[k])
            if isinstance(s.get("scope"), dict) and "type" in s["scope"]:
                s["scope"]["type"] = unj(s["scope"]["type"])
    return lst


def diff(cid, field, exp, got):
    if isinstance(exp, dict) and isinstance(got, dict):
        for k in list(exp) + [k for k in got if k not in exp]:
            if k not in exp:
                report(cid, field + "." + k, "(absent)", got[k])
            elif k not in got:
                report(cid, field + "." + k, exp[k], "(absent)")
            else:
                diff(cid, field + "." + k, exp[k], got[k])
    elif isinstance(exp, list) and isinstance(got, list) and len(exp) == len(got) and \
            (not exp or isinstance(exp[0], dict)) and field.rsplit(".", 1)[-1] != "path":
        for i, (a, b) in enumerate(zip(exp, got)):
            diff(cid, "%s[%d]" % (field, i), a, b)
    elif exp != got or type(exp) is not type(got):
        report(cid, field, exp, got)


def mine_norm(res):
    return norm_record(res.record) if res.record is not None else None


def compare_verdict(cid, field, exp, res):
    if not isinstance(exp, dict):
        return
    if exp.get("outcome") != res.outcome:
        report(cid, field + ".outcome", exp.get("outcome"), res.outcome)
    if exp.get("reasonCode") != res.reason:
        report(cid, field + ".reasonCode", exp.get("reasonCode"), res.reason)
    if res.outcome == "valid" and exp.get("record") is None and exp.get("outcome") == "valid":
        report(cid, field + ".record", None, mine_norm(res))
    elif exp.get("record") is not None or res.record is not None:
        if isinstance(exp.get("record"), dict) and res.record is not None:
            diff(cid, field + ".record", norm_record(exp["record"]), mine_norm(res))
        elif exp.get("record") != res.record:
            report(cid, field + ".record", exp.get("record"), mine_norm(res))
    rules = exp.get("rules") if isinstance(exp.get("rules"), list) else []
    if res.outcome != "valid":
        if rules != [res.rule]:
            report(cid, field + ".rules", rules, [res.rule])
    else:
        ids_sorted = rules == sorted(rules) or rules == sorted(rules, key=cip88.RULE_ORDER.index)
        if not ids_sorted:
            report(cid, field + ".rules", rules, "in id order")
        for rid in rules:
            r = cip88.RULES.get(rid)
            if not r:
                continue
            if r["outcome"] in ("invalid", "unsupported"):
                report(cid, field + ".rules", rules, "valid step cites %s rule %s" % (r["outcome"], rid))
            elif r["outcome"] == "ignored":
                found = False
                for e in res.record["ignored"] + res.record["dropped"]:
                    if e["reasonCode"] == r["reasonCode"]:
                        found = True
                if not found:
                    report(cid, field + ".rules", rules, "record does not report %s" % r["reasonCode"])


# ------------------------------------------------------------------ evaluation of kinds

def steps_ok_order(cid, steps, label):
    prev = None
    for i, s in enumerate(steps):
        pos = (int(s["blockHeight"]), int(s["blockIndex"]))
        if prev is not None and pos <= prev:
            report(cid, "shape:%s[%d]" % (label, i), "strictly increasing (blockHeight, blockIndex)", list(pos))
        prev = pos


def run_prior(cid, fx):
    """The prior state a validate step is judged after: seeded from fixture.priorState, and checked
    against a replay of fixture.priorSteps."""
    replay = cip88.Chain()
    ps = fx.get("priorSteps", [])
    for i, s in enumerate(ps):
        replay.step(i, bytes.fromhex(s["metadatumHex"]))
    got = norm_state(replay.state_json())
    exp = norm_state(fx.get("priorState", []))
    if len(exp) == len(got):
        diff(cid, "fixture.priorState", exp, got)
    else:
        report(cid, "fixture.priorState", exp, got)
    steps_ok_order(cid, ps, "fixture.priorSteps")
    chain = cip88.Chain()
    chain.seed(fx.get("priorState", []))
    return chain


def check_keys(cid, fx):
    for i, k in enumerate(fx.get("keys", [])):
        try:
            dk = cip88.derive_key(k["label"])
        except Exception as e:  # noqa: BLE001
            report(cid, "fixture.keys[%d].label" % i, "derivable label", repr(e))
            continue
        if dk["pub"].hex() != k["publicKeyHex"]:
            report(cid, "fixture.keys[%d].publicKeyHex" % i, k["publicKeyHex"], dk["pub"].hex())
        if dk["hash"].hex() != k["keyHashHex"]:
            report(cid, "fixture.keys[%d].keyHashHex" % i, k["keyHashHex"], dk["hash"].hex())


def scope_of(meta):
    try:
        n = cbor.decode(meta)
        if n.kind != "map":
            return None
        p = cip88._get(n, 1)
        if p is None or p.kind != "map":
            return None
        s = cip88._get(p, 1)
        if s is None or s.kind != "array" or len(s.items) < 2:
            return None
        if s.items[0].kind == "uint" and s.items[1].kind == "bytes" and len(s.items[1].val) == 28:
            return (s.items[0].val, s.items[1].val.hex())
    except cbor.CborError:
        pass
    return None


BUDGET = 16155
VARIANT_ORDER = ["indefinite-length-array", "indefinite-length-map", "chunked-byte-string", "chunked-text-string",
                 "non-shortest-head"]


def variants_of(metas):
    """Encoding variants a list of metadata uses, in canonical order; None if one cannot be decoded."""
    used = set()
    for m in metas:
        try:
            root = cbor.decode(m)
        except cbor.CborError:
            return None
        for n in cbor.walk(root):
            if n.indef and n.kind == "array":
                used.add("indefinite-length-array")
            elif n.indef and n.kind == "map":
                used.add("indefinite-length-map")
            elif n.indef and n.kind == "bytes":
                used.add("chunked-byte-string")
            elif n.indef and n.kind == "text":
                used.add("chunked-text-string")
            if n.ns:
                used.add("non-shortest-head")
    return [v for v in VARIANT_ORDER if v in used]


def check_common(case):
    cid = case["id"]
    fx = case["fixture"]
    steps = list(fx["priorSteps"])
    if case["kind"] in ("validate", "sequence", "chain"):
        steps += case["intent"]["steps"]
    metas = []
    for i, s in enumerate(steps):
        m = bytes.fromhex(s["metadatumHex"])
        metas.append(m)
        if len(m) > BUDGET:
            report(cid, "size:step[%d]" % i, "metadatum of at most %d bytes" % BUDGET, len(m))
    d = case["derivation"]
    if case["kind"] in ("validate", "sequence") and isinstance(d, dict):
        if d["resigned"] != (d["target"] != "SIG-002"):
            report(cid, "derivation.resigned", d["resigned"], d["target"] != "SIG-002")
        if case["kind"] == "sequence" and (d["base"] is not None or d["target"] is None):
            report(cid, "derivation.target", "a sequence case has base null and names its target", [d["base"], d["target"]])
        if d["base"] is None and d["target"] is not None and case["kind"] == "validate" and (d["mutation"] is not None):
            report(cid, "derivation.base", "mutation and target come with a base", None)
        if d["base"] is not None and (d["target"] is None or d["mutation"] is None):
            report(cid, "derivation.target", "a mutation names its target and mutation", [d["target"], d["mutation"]])
        if d["base"] is None and d["mutation"] is not None:
            report(cid, "derivation.mutation", None, d["mutation"])
        if case["kind"] == "validate" and d["base"] is None and d["target"] is not None:
            report(cid, "derivation.target", None, d["target"])
        if case["kind"] != "produce":
            v = variants_of(metas)
            if v is not None and v != d["encodingVariants"]:
                report(cid, "derivation.encodingVariants", d["encodingVariants"], v)


def check_validate(case):
    cid = case["id"]
    chain = run_prior(cid, case["fixture"])
    step = case["intent"]["steps"][0]
    res = chain.step(len(case["fixture"]["priorSteps"]), bytes.fromhex(step["metadatumHex"]))
    compare_verdict(cid, "expect", case["expect"], res)
    ps = case["fixture"]["priorSteps"]
    if ps and (int(step["blockHeight"]), int(step["blockIndex"])) <= (int(ps[-1]["blockHeight"]), int(ps[-1]["blockIndex"])):
        report(cid, "shape:intent.steps", "after every prior step", "not after")


def check_sequence(case):
    cid = case["id"]
    fx = case["fixture"]
    if fx["priorState"] or fx["priorSteps"]:
        report(cid, "fixture.priorState", "empty in a %s case" % case["kind"], "non-empty")
    steps = case["intent"]["steps"]
    steps_ok_order(cid, steps, "intent.steps")
    chain = cip88.Chain()
    exp = case["expect"]
    if len(exp["steps"]) != len(steps):
        report(cid, "expect.steps", "one entry per step (%d)" % len(steps), len(exp["steps"]))
    for i, s in enumerate(steps):
        res = chain.step(i, bytes.fromhex(s["metadatumHex"]))
        if i < len(exp["steps"]):
            compare_verdict(cid, "expect.steps[%d]" % i, exp["steps"][i], res)
    got = norm_state(chain.state_json())
    e = norm_state(exp["finalState"])
    if len(e) == len(got):
        diff(cid, "expect.finalState", e, got)
    else:
        report(cid, "expect.finalState", e, got)
    if case["kind"] == "chain":
        for i, s in enumerate(steps):
            if s["txHash"] is None:
                report(cid, "intent.steps[%d].txHash" % i, "set in a chain case", None)
        oc = case["onchain"]
        if len(oc) != len(steps):
            report(cid, "onchain", "one observation per step (%d)" % len(steps), len(oc))
        else:
            for i, (s, o) in enumerate(zip(steps, oc)):
                if s["txHash"] != o["txHash"] or s["metadatumHex"] != o["metadatumHex"]:
                    report(cid, "onchain[%d]" % i, "observation of the step", "txHash/metadatumHex differ")
        scopes = [scope_of(bytes.fromhex(s["metadatumHex"])) for s in steps]
        net = fx["network"]
        if scopes and scopes[0] is not None:
            if any(sc != scopes[0] for sc in scopes):
                report(cid, "intent.steps", "one scope per chain case", "mixed scopes")
            want = "cip88/chain-%s/%d-%s" % (net, scopes[0][0], scopes[0][1])
        else:
            if len(steps) != 1 or any(sc is not None for sc in scopes):
                report(cid, "intent.steps", "one step for an observation without scope", len(steps))
            want = "cip88/chain-%s/tx-%s" % (net, steps[0]["txHash"]) if steps else None
        if want and cid != want:
            report(cid, "id", want, cid)


def key_bytes(spec, labels):
    if spec is None:
        return None
    if "label" in spec:
        return cip88.derive_key(spec["label"])["pub"]
    return bytes.fromhex(spec["hex"])


def check_produce(case):
    cid = case["id"]
    it, ex = case["intent"], case["expect"]
    ver, method, nonce = int(it["version"]), int(it["method"]), int(it["nonce"])
    sc = it["scope"]
    stype = int(sc["type"])
    sid = sc["id"]
    signers = {cip88.derive_key(l)["hash"] for l in it["signers"]}
    refuse = None
    if ver not in (1, 2):
        refuse = "version"
    elif stype not in ((0,) if ver == 1 else (0, 1)):
        refuse = "scope type"
    elif method not in ((0,) if ver == 1 else (0, 2)):
        refuse = "method"
    elif not (0 <= nonce <= 2 ** 64 - 1):
        refuse = "nonce"
    elif stype == 0:
        if sc["scriptHex"] is None:
            refuse = "no script"
        else:
            s = bytes.fromhex(sc["scriptHex"])
            tree = cip88.parse_script(s)
            if tree is None:
                refuse = "script undecodable"
            elif cip88.b224(b"\x00" + s) != bytes.fromhex(sid):
                refuse = "script hash"
            elif cip88.satisfied(tree, set()):
                refuse = "script needs no signature"
            elif not cip88.satisfied(tree, signers):
                refuse = "script not satisfied"
            if sc["scriptJson"] is not None:
                try:
                    enc = cbor.enc(json_script(sc["scriptJson"]))
                    if enc.hex() != sc["scriptHex"]:
                        report(cid, "intent.scope.scriptJson", sc["scriptHex"], enc.hex())
                except Exception as e:  # noqa: BLE001
                    report(cid, "intent.scope.scriptJson", "convertible", repr(e))
    else:
        if sc["coldKey"] is None:
            refuse = "no cold key"
        else:
            ch = cip88.derive_key(sc["coldKey"])["hash"]
            if ch != bytes.fromhex(sid):
                refuse = "pool id is not the cold key hash"
            elif ch not in signers:
                refuse = "cold key does not sign"
    ck = None
    if it["calidusKey"] is not None:
        ck = key_bytes(it["calidusKey"], None)
        if len(ck) != 32:
            refuse = refuse or "calidus key size"
    want_out = "refuse" if refuse else "build"
    if ex["outcome"] != want_out:
        report(cid, "expect.outcome", ex["outcome"], want_out + (" (%s)" % refuse if refuse else ""))
        return
    if refuse:
        if ex["reference"] is not None:
            report(cid, "expect.reference", ex["reference"], None)
        if ex["record"] is not None:
            report(cid, "expect.record", ex["record"], None)
        return
    if ex["reference"] != "valid":
        report(cid, "expect.reference", ex["reference"], "valid")
    uri = it["oracleUri"]
    dropped = []
    oracle = None
    if uri is not None:
        ok = len(uri) >= 2 and 5 <= len(uri[0].encode()) <= 64 and all(1 <= len(x.encode()) <= 64 for x in uri[1:])
        if ok:
            oracle = list(uri)
        else:
            dropped = [{"path": [1, 5], "reasonCode": cip88.RULES["PAY-009"]["reasonCode"]}]
    rec = {"version": ver, "scope": {"type": stype, "id": sid}, "method": method,
           "featureSet": [int(x) for x in it["featureSet"]], "nonce": nonce, "oracleUri": oracle,
           "cipDetails": None, "calidus": None, "ignored": [], "dropped": dropped}
    if ck is not None:
        if ver == 2:
            z = ck == bytes(32)
            rec["calidus"] = {"key": ck.hex(), "id": None if (z or stype != 1) else cip88.calidus_id(ck), "revokes": z}
        else:
            return  # a key 7 in a version-1 intent: no reading is fixed by the rules for a producer
    if isinstance(ex["record"], dict):
        diff(cid, "expect.record", norm_record(ex["record"]), rec)
    else:
        report(cid, "expect.record", ex["record"], rec)


def json_script(j):
    t = j["type"]
    if t == "sig":
        return [0, bytes.fromhex(j["keyHash"])]
    if t == "all":
        return [1, [json_script(x) for x in j["scripts"]]]
    if t == "any":
        return [2, [json_script(x) for x in j["scripts"]]]
    if t == "atLeast":
        return [3, int(j["required"]), [json_script(x) for x in j["scripts"]]]
    if t == "after":
        return [4, int(j["slot"])]
    if t == "before":
        return [5, int(j["slot"])]
    raise ValueError("unknown script type " + str(t))


# ------------------------------------------------------------------ index

def case_rules(c):
    """Union of derivation.target and every rule cited in expect, in id order."""
    out = set()
    d = c.get("derivation")
    if isinstance(d, dict) and d.get("target"):
        out.add(d["target"])
    ex = c.get("expect") or {}
    if isinstance(ex.get("rules"), list):
        out.update(ex["rules"])
    for st in ex.get("steps", []) if isinstance(ex.get("steps"), list) else []:
        if isinstance(st, dict) and isinstance(st.get("rules"), list):
            out.update(st["rules"])
    return sorted(out)


def load_json(path):
    with open(path, "rb") as fh:
        raw = fh.read().decode("utf-8")
    return json.loads(raw), raw


def check_encodings(repo):
    """Returns {variant: evidence count} or None when absent."""
    p = os.path.join(repo, "chain-evidence", "cip88", "encodings.json")
    if not os.path.isfile(p):
        report("encodings.json", "file", "chain-evidence/cip88/encodings.json", "(absent)")
        return None
    try:
        obj, raw = load_json(p)
    except ValueError as e:
        report("encodings.json", "json", "valid JSON", str(e))
        return None
    if raw != canonical_text(obj):
        report("encodings.json", "shape:format", "canonical layout", "differs")
    if not isinstance(obj, dict) or list(obj.keys()) != ["formatVersion", "variants"] or obj["formatVersion"] != 1:
        report("encodings.json", "shape:keys", ["formatVersion", "variants"], list(obj.keys()) if isinstance(obj, dict) else obj)
        return None
    vs = obj["variants"]
    if not isinstance(vs, dict) or list(vs.keys()) != VARIANT_ORDER:
        report("encodings.json", "shape:variants", VARIANT_ORDER, list(vs.keys()) if isinstance(vs, dict) else vs)
        return None
    obs = {}
    for v, lst in vs.items():
        if not isinstance(lst, list):
            report("encodings.json", "shape:" + v, "array", lst)
            continue
        keys = []
        for e in lst:
            if not isinstance(e, dict) or list(e.keys()) != ["network", "txHash"]:
                report("encodings.json", "shape:" + v, "{network, txHash}", e)
                continue
            keys.append((e["network"], e["txHash"]))
            net = e["network"]
            if net not in obs:
                np = os.path.join(repo, "chain-evidence", "cip88", "%s.json" % net)
                obs[net] = {}
                if os.path.isfile(np):
                    o, _ = load_json(np)
                    for ob in o.get("observations", []):
                        obs[net][ob["txHash"]] = ob
            ob = obs[net].get(e["txHash"])
            if ob is None:
                report("encodings.json", v, "evidence naming an observation", "%s %s not found" % (net, e["txHash"]))
            elif ob.get("accepted") is not True:
                report("encodings.json", v, "accepted observation", "accepted is not true for " + e["txHash"])
            else:
                used = variants_of([bytes.fromhex(ob["metadatumHex"])])
                if used is None or v not in used:
                    report("encodings.json", v, "observation uses the variant", "%s does not" % e["txHash"])
        if keys != sorted(keys):
            report("encodings.json", v, "sorted by network, then txHash", "unsorted")
    return {v: len(lst) for v, lst in vs.items() if isinstance(lst, list)}


CIPS_PIN = "https://github.com/cardano-foundation/CIPs/blob/5674581/"


def check_features(repo, cases):
    fdir = os.path.join(repo, "features")
    used = {}
    for cid, c in cases.items():
        j = c["json"]
        if isinstance(j, dict) and isinstance(j.get("feature"), str):
            used.setdefault(j["feature"], []).append(j)
    rows = {}
    if os.path.isdir(fdir):
        for fn in sorted(os.listdir(fdir)):
            if fn.startswith("cip88.") and fn.endswith(".json"):
                rows[fn[:-5]] = os.path.join(fdir, fn)
    for fid in sorted(set(used) | {r["feature"] for r in cip88.RULES.values()}):
        if fid not in rows:
            report("features/" + fid, "file", "a feature row for " + fid, "(absent)")
    keys = ["formatVersion", "id", "title", "description", "spec", "status", "links", "categories", "notes",
            "questions", "network", "rules", "cases"]
    for fid, path in rows.items():
        row, raw = load_json(path)
        rid = "features/" + fid
        if raw != canonical_text(row):
            report(rid, "shape:format", "canonical layout", "differs")
        if not isinstance(row, dict) or list(row.keys()) != keys:
            report(rid, "shape:keys", keys, list(row.keys()) if isinstance(row, dict) else row)
            continue
        if row["formatVersion"] != 1:
            report(rid, "formatVersion", 1, row["formatVersion"])
        if row["id"] != fid:
            report(rid, "id", fid, row["id"])
        for f in ("title", "description", "notes"):
            if not isinstance(row[f], str):
                report(rid, "shape:" + f, "string", row[f])
        if not (isinstance(row["spec"], str) and row["spec"].startswith(CIPS_PIN)):
            report(rid, "spec", "URL pinned to " + CIPS_PIN, row["spec"])
        if row["status"] != "Active":
            report(rid, "status", "Active", row["status"])
        if not isinstance(row["links"], list) or any(
                not isinstance(l, dict) or list(l.keys()) != ["url", "title"] for l in row["links"]):
            report(rid, "shape:links", "[{url, title}]", row["links"])
        if not isinstance(row["categories"], list) or "Metadata" not in row["categories"]:
            report(rid, "categories", "contains Metadata", row["categories"])
        mine = used.get(fid, [])
        qs = {q for c in mine for q in c.get("questions", [])}
        want_q = [q for q in ("verdict", "state", "bytes", "transaction") if q in qs]
        if row["questions"] != want_q:
            report(rid, "questions", row["questions"], want_q)
        want_n = sorted({c["fixture"]["network"] for c in mine})
        if row["network"] != want_n:
            report(rid, "network", row["network"], want_n)
        want_r = sorted(r["id"] for r in cip88.RULES.values() if r["feature"] == fid)
        if row["rules"] != want_r:
            report(rid, "rules", row["rules"], want_r)
        want_c = sorted((c["id"] for c in mine), key=lambda x: x.encode())
        if row["cases"] != want_c:
            report(rid, "cases", row["cases"], want_c)


def check_coverage(cases):
    cited = {}
    for cid, c in cases.items():
        j = c["json"]
        if isinstance(j, dict):
            for r in case_rules(j):
                cited.setdefault(r, set()).add(j.get("kind"))
    for rid, r in cip88.RULES.items():
        k = cited.get(rid)
        if not k:
            report("coverage", rid, "at least one case", "none")
        elif r["outcome"] == "derive" and not (k & {"sequence", "chain"}):
            report("coverage", rid, "a sequence case", sorted(k))


def check_index(root, cases, repo=None):
    p = os.path.join(root, "index.json")
    if not os.path.isfile(p):
        report("index", "file", "index.json", "(absent)")
        return
    with open(p, "rb") as fh:
        raw = fh.read().decode("utf-8")
    try:
        ix = json.loads(raw)
    except ValueError as e:
        report("index", "json", "valid JSON", str(e))
        return
    if raw != canonical_text(ix):
        report("index", "shape:format", "canonical layout", "differs")
    keys = ["formatVersion", "generator", "reference", "rulesVersion", "caseCount", "byKind", "digest", "cases"]
    if list(ix.keys()) != keys:
        report("index", "shape:keys", keys, list(ix.keys()))
        return
    if ix["formatVersion"] != 1:
        report("index", "formatVersion", 1, ix["formatVersion"])
    if not (isinstance(ix["reference"], str) and re.fullmatch(r"[0-9a-f]{40}", ix["reference"])):
        report("index", "reference", "40 hex digits (git tree id)", ix["reference"])
    if ix["rulesVersion"] != cip88.RULES_DOC["rulesVersion"]:
        report("index", "rulesVersion", cip88.RULES_DOC["rulesVersion"], ix["rulesVersion"])
    ids = sorted(cases)
    if ix["caseCount"] != len(ids):
        report("index", "caseCount", ix["caseCount"], len(ids))
    bk = {"validate": 0, "sequence": 0, "chain": 0, "produce": 0}
    for c in cases.values():
        if isinstance(c["json"], dict) and c["json"].get("kind") in bk:
            bk[c["json"]["kind"]] += 1
    if ix["byKind"] != bk:
        report("index", "byKind", ix["byKind"], bk)
    h = hashlib.sha256()
    for i in sorted(ids, key=lambda s: s.encode()):
        h.update(cases[i]["raw"])
    if ix["digest"] != h.hexdigest():
        report("index", "digest", ix["digest"], h.hexdigest())
    enc_counts = check_encodings(repo) if repo else None
    listed = {e.get("id"): e for e in ix["cases"] if isinstance(e, dict)}
    if set(listed) != set(ids):
        report("index", "cases", "ids " + short(sorted(set(listed) - set(ids))), "missing " + short(sorted(set(ids) - set(listed))))
    order = [e.get("id") for e in ix["cases"] if isinstance(e, dict)]
    if order != sorted(order, key=lambda x: str(x).encode()):
        report("index", "cases", "ascending byte order of id", "unsorted")
    for i, e in listed.items():
        c = cases.get(i)
        if c and isinstance(c["json"], dict):
            j = c["json"]
            for f in ("kind", "feature"):
                if e.get(f) != j.get(f):
                    report(i, "index." + f, e.get(f), j.get(f))
            want = case_rules(j)
            if e.get("rules") != want:
                report(i, "index.rules", e.get("rules"), want)
            if enc_counts is not None and isinstance(j.get("derivation"), dict):
                pend = any(enc_counts.get(v, 0) == 0 for v in j["derivation"].get("encodingVariants", []))
                if e.get("pending") != pend:
                    report(i, "index.pending", e.get("pending"), pend)
            elif e.get("pending") not in (True, False):
                report(i, "index.pending", "boolean", e.get("pending"))


# ------------------------------------------------------------------ main

def canonical_text(obj):
    return json.dumps(obj, indent=2, ensure_ascii=False) + "\n"


def main(argv):
    if len(argv) != 2:
        print("usage: python3 -I reference/cip88-py/check.py <cases-dir>", file=sys.stderr)
        return 2
    root = argv[1]
    files = []
    for dp, _, fns in os.walk(root):
        for fn in sorted(fns):
            if fn.endswith(".json"):
                full = os.path.join(dp, fn)
                rel = os.path.relpath(full, root)
                if rel == "index.json":
                    continue
                files.append((rel, full))
    files.sort()
    cases = {}
    n = 0
    for rel, full in files:
        n += 1
        with open(full, "rb") as fh:
            raw = fh.read()
        path_id = "cip88/" + rel[:-5].replace(os.sep, "/")
        try:
            text = raw.decode("utf-8")
            case = json.loads(text, parse_float=lambda s: (_ for _ in ()).throw(ValueError("float " + s)))
        except Exception as e:  # noqa: BLE001
            report(path_id, "file", "valid JSON", str(e))
            continue
        cid = case.get("id", path_id) if isinstance(case, dict) else path_id
        cases[cid] = {"raw": raw, "json": case}
        if text != canonical_text(case):
            report(cid, "shape:format", "UTF-8, LF, two-space indent, one trailing newline", "differs from canonical layout")
        S = check_shape(case, None, path_id)
        shape_bad = any(p[0] == cid and p[1].startswith("shape:") and p[1] != "shape:format" for p in PROBLEMS)
        if shape_bad:
            continue
        try:
            check_keys(cid, case["fixture"])
            check_common(case)
            k = case["kind"]
            if k == "validate":
                check_validate(case)
            elif k in ("sequence", "chain"):
                check_sequence(case)
            else:
                check_produce(case)
        except Exception as e:  # noqa: BLE001
            import traceback
            report(cid, "checker-error", "no error", repr(e) + " " + traceback.format_exc().splitlines()[-3].strip())
    repo = os.path.dirname(os.path.dirname(os.path.abspath(root)))
    in_repo = os.path.isdir(os.path.join(repo, "chain-evidence")) or os.path.isdir(os.path.join(repo, "features"))
    check_index(root, cases, repo if in_repo else None)
    if in_repo:
        check_features(repo, cases)
        check_coverage(cases)
    for cid, field, exp, got in PROBLEMS:
        print("%s | %s | expected: %s | computed: %s" % (cid, field, short(exp), short(got)))
    bad = len({p[0] for p in PROBLEMS})
    print("checked %d case files; %d disagreements in %d cases" % (n, len(PROBLEMS), bad))
    return 1 if PROBLEMS else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
