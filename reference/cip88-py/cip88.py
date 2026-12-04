"""Independent CIP-88 / CIP-151 registration checker, written from spec/cip88/rules.md.

validate(metadatum_bytes, highest_nonce=None) judges one label-867 metadatum.
Chain evaluates a sequence of steps and keeps per-scope state.
"""
import hashlib
import json
import os

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

import bech32
import cbor
from cbor import CborError, decode

HERE = os.path.dirname(os.path.abspath(__file__))
RULES_PATH = os.path.join(HERE, "..", "..", "spec", "cip88", "rules.json")
with open(RULES_PATH, encoding="utf-8") as _f:
    RULES_DOC = json.load(_f)
RULES = {r["id"]: r for r in RULES_DOC["rules"]}
RULE_BY_CODE = {r["reasonCode"]: r["id"] for r in RULES_DOC["rules"] if r.get("reasonCode")}
RULE_ORDER = [rid for st in RULES_DOC["evaluationOrder"] for rid in st["rules"]]

MAX_INT_JSON = 2 ** 53 - 1


def b224(b):
    return hashlib.blake2b(b, digest_size=28).digest()


def b256(b):
    return hashlib.blake2b(b, digest_size=32).digest()


def jint(n):
    """JSON form of an integer (case-format.md, Conventions)."""
    return n if abs(n) <= MAX_INT_JSON else str(n)


# ------------------------------------------------------------------ keys

def derive_key(label):
    seed = b256(("cip88-conformance:" + label).encode("utf-8"))
    priv = Ed25519PrivateKey.from_private_bytes(seed)
    pub = priv.public_key().public_bytes_raw()
    return {"label": label, "seed": seed, "priv": priv, "pub": pub, "hash": b224(pub)}


def sign(label, msg):
    return derive_key(label)["priv"].sign(msg)


def calidus_id(key32):
    return bech32.encode("calidus", b"\xa1" + b224(key32))


# ------------------------------------------------------------------ helpers

def _get(m, k):
    """Value node of the first entry of map node m whose key is the integer k."""
    for kk, vv in m.items:
        if kk.is_int() and kk.val == k:
            return vv
    return None


def _seg(k, data):
    if k.is_int():
        return jint(k.val)
    if k.kind == "text":
        return {"text": k.val.decode("utf-8")}
    return {"cborHex": data[k.start:k.end].hex()}


def metadatum_ok(root):
    for n in cbor.walk(root):
        k = n.kind
        if k == "uint" or k == "nint" or k == "array" or k == "map":
            continue
        if k == "bytes":
            if len(n.val) > 64:
                return False
        elif k == "text":
            if len(n.val) > 64 or not cbor.text_valid(n):
                return False
        else:
            return False
    return True


def _any_dup(n):
    """Any map at or below n (any depth, keys included) has a duplicate key."""
    for x in cbor.walk(n):
        if x.kind == "map" and cbor.has_dup_key(x):
            return True
    return False


def core_has_dup(root):
    """DEC-003: duplicate key in a map of the core. Keys are always in the core; only values are excluded."""
    if root.kind != "map":
        return _any_dup(root)
    if cbor.has_dup_key(root):
        return True
    for k, v in root.items:
        if _any_dup(k):
            return True
        if not (k.is_int() and k.val in (0, 1, 2)):
            continue
        if k.val == 1 and v.kind == "map":
            if cbor.has_dup_key(v):
                return True
            for pk, pv in v.items:
                if _any_dup(pk):
                    return True
                if pk.is_int() and pk.val in (1, 2, 3, 4, 7) and _any_dup(pv):
                    return True
        elif _any_dup(v):
            return True
    return False


def order_ok(root):
    """PAY-004: every map at or below root has strictly increasing integer keys (map keys included)."""
    for n in cbor.walk(root):
        if n.kind == "map":
            prev = None
            for k, _ in n.items:
                if k.is_int():
                    if prev is not None and k.val <= prev:
                        return False
                    prev = k.val
    return True


def is_uri(n):
    if n.kind != "array" or len(n.items) < 2:
        return False
    for i, c in enumerate(n.items):
        if c.kind != "text":
            return False
        lo = 5 if i == 0 else 1
        if not (lo <= len(c.val) <= 64):
            return False
    return True


# ------------------------------------------------------------------ native scripts

def parse_script(s):
    """Decode script bytes under the CBOR conventions and the grammar. Returns a tree or None."""
    try:
        root = decode(s)
    except CborError:
        return None
    return _script_node(root)


def _script_list(n):
    if n.kind != "array":
        return None
    out = []
    for c in n.items:
        t = _script_node(c)
        if t is None:
            return None
        out.append(t)
    return out


def _script_node(n):
    if n.kind != "array" or not n.items or n.items[0].kind != "uint":
        return None
    t = n.items[0].val
    it = n.items
    if t == 0:
        if len(it) == 2 and it[1].kind == "bytes" and len(it[1].val) == 28:
            return ("sig", it[1].val)
        return None
    if t in (1, 2):
        if len(it) != 2:
            return None
        xs = _script_list(it[1])
        return None if xs is None else ("all" if t == 1 else "any", xs)
    if t == 3:
        if len(it) != 3 or not it[1].is_int() or not (-2 ** 63 <= it[1].val <= 2 ** 63 - 1):
            return None
        xs = _script_list(it[2])
        return None if xs is None else ("atleast", it[1].val, xs)
    if t in (4, 5):
        if len(it) == 2 and it[1].kind == "uint":
            return ("after" if t == 4 else "before", it[1].val)
        return None
    return None


def satisfied(t, keys):
    k = t[0]
    if k == "sig":
        return t[1] in keys
    if k == "after" or k == "before":
        return True
    if k == "all":
        for x in t[1]:
            if not satisfied(x, keys):
                return False
        return True
    if k == "any":
        for x in t[1]:
            if satisfied(x, keys):
                return True
        return False
    cnt = 0
    for x in t[2]:
        if satisfied(x, keys):
            cnt += 1
    return t[1] <= cnt


# ------------------------------------------------------------------ results

class Result:
    def __init__(self, outcome, rule=None, record=None):
        self.outcome = outcome
        self.rule = rule
        self.reason = RULES[rule]["reasonCode"] if rule else None
        self.record = record

    def expect_json(self):
        return {"outcome": self.outcome, "reasonCode": self.reason, "record": self.record_json()}

    def record_json(self):
        return self.record


def _fail(rule):
    return Result(RULES[rule]["outcome"], rule)


L_ORDER = 2 ** 252 + 27742317777372353535851937790883648493
P25519 = 2 ** 255 - 19


def strict_ok(pub, sig):
    """R11 / RFC 8032 5.1.7: S below the group order, R and A canonical point encodings (y < p)."""
    if int.from_bytes(sig[32:], "little") >= L_ORDER:
        return False
    for enc in (pub, sig[:32]):
        if (int.from_bytes(enc, "little") & (2 ** 255 - 1)) >= P25519:
            return False
    return True


# ------------------------------------------------------------------ validate

def validate(meta, highest_nonce=None):
    """Judge one metadatum. highest_nonce(type, idhex) gives the scope's highest valid nonce or None."""
    meta = bytes(meta)
    try:
        root = decode(meta)
    except CborError:
        return _fail("DEC-001")
    if not metadatum_ok(root):
        return _fail("DEC-002")
    if core_has_dup(root):
        return _fail("DEC-003")
    # envelope
    if root.kind != "map":
        return _fail("ENV-001")
    v0 = _get(root, 0)
    if v0 is not None and v0.kind != "uint":
        return _fail("ENV-002")
    ignored = []
    for k, _ in root.items:
        if not (k.is_int() and k.val in (0, 1, 2)):
            ignored.append((k.start, [_seg(k, meta)], "ENV-003"))
    version = v0.val if v0 is not None else 1
    if version not in (1, 2):
        return _fail("VER-001")
    # payload
    pn = _get(root, 1)
    if pn is None:
        return _fail("PAY-001")
    if pn.kind != "map":
        return _fail("PAY-002")
    for k in (1, 2, 3, 4):
        if _get(pn, k) is None:
            return _fail("PAY-003")
    if version == 2 and not order_ok(pn):
        return _fail("PAY-004")
    fs = _get(pn, 2)
    if fs.kind != "array" or any(c.kind != "uint" for c in fs.items):
        return _fail("PAY-005")
    nonce_n = _get(pn, 4)
    if nonce_n.kind != "uint":
        return _fail("PAY-006")
    k7 = _get(pn, 7)
    if version == 2 and k7 is not None and not (k7.kind == "bytes" and len(k7.val) == 32):
        return _fail("PAY-007")
    maxk = 6 if version == 1 else 7
    for k, _ in pn.items:
        if not (k.is_int() and 1 <= k.val <= maxk):
            ignored.append((k.start, [1, _seg(k, meta)], "PAY-008"))
    dropped = []
    uri = _get(pn, 5)
    oracle = None
    if uri is not None:
        if is_uri(uri):
            oracle = [c.val.decode("utf-8") for c in uri.items]
        else:
            kn = [k for k, v in pn.items if k.is_int() and k.val == 5][0]
            dropped.append((kn.start, [1, 5], "PAY-009"))
    det = _get(pn, 6)
    cip_details = None
    if det is not None:
        ok = det.kind == "map" and all(k.kind == "uint" for k, _ in det.items) and not _any_dup(det)
        if ok:
            cip_details = [jint(k.val) for k, _ in det.items]
        else:
            kn = [k for k, v in pn.items if k.is_int() and k.val == 6][0]
            dropped.append((kn.start, [1, 6], "PAY-010"))
    # scope
    sc = _get(pn, 1)
    if sc.kind != "array" or not sc.items or sc.items[0].kind != "uint":
        return _fail("SCP-001")
    stype = sc.items[0].val
    if stype not in ((0,) if version == 1 else (0, 1)):
        return _fail("SCP-002")
    script = None
    if stype == 0:
        if len(sc.items) != 3 or sc.items[1].kind != "bytes" or len(sc.items[1].val) != 28:
            return _fail("SCP-003")
        if sc.items[2].kind != "array":
            return _fail("SCP-004")
        chunks = sc.items[2].items
        if not chunks or any(c.kind != "bytes" or not (1 <= len(c.val) <= 64) for c in chunks):
            return _fail("SCP-005")
        s = b"".join(c.val for c in chunks)
        script = parse_script(s)
        if script is None:
            return _fail("SCP-006")
        if b224(b"\x00" + s) != sc.items[1].val:
            return _fail("SCP-007")
    else:
        if len(sc.items) != 2 or sc.items[1].kind != "bytes" or len(sc.items[1].val) != 28:
            return _fail("SCP-008")
    sid = sc.items[1].val
    # method
    mn = _get(pn, 3)
    if mn.kind != "array" or not mn.items or mn.items[0].kind != "uint":
        return _fail("MTH-001")
    method = mn.items[0].val
    if method not in ((0,) if version == 1 else (0, 2)):
        return _fail("MTH-002")
    if len(mn.items) != 1:
        return _fail("MTH-003")
    # witnesses
    wn = _get(root, 2)
    if wn is None:
        return _fail("WIT-001")
    if wn.kind != "array" or not wn.items:
        return _fail("WIT-002")
    ws = wn.items
    want = "array" if method == 0 else "map"
    if any(w.kind != want for w in ws):
        return _fail("WIT-003")
    P = meta[_payload_span(root)[0]:_payload_span(root)[1]]
    keys = []        # public keys
    sigs = []        # (pub, sig, message-builder inputs)
    if method == 0:
        for w in ws:
            if not (len(w.items) == 2 and w.items[0].kind == "bytes" and len(w.items[0].val) == 32
                    and w.items[1].kind == "bytes" and len(w.items[1].val) == 64):
                return _fail("WIT-004")
        msg = P if version == 1 else b256(P)
        for w in ws:
            keys.append(w.items[0].val)
            sigs.append((w.items[0].val, w.items[1].val, msg))
    else:
        for w in ws:
            t = _get(w, 0)
            if t is not None and t.kind != "uint":
                return _fail("WIT-005")
        for w in ws:
            t = _get(w, 0)
            if t is not None and t.val != 0:
                return _fail("WIT-006")
        for w in ws:
            k1, k2 = _get(w, 1), _get(w, 2)
            if (k1 is None or k1.kind != "map" or k2 is None or k2.kind != "array"
                    or any(not (k.is_int() and k.val in (0, 1, 2)) for k, _ in w.items)):
                return _fail("WIT-007")
        for w in ws:
            ck = _get(w, 1)
            d = {k.val: v for k, v in ck.items if k.is_int()}
            if not (len(ck.items) == 4 and set(d) == {1, 3, -1, -2}
                    and d[1].kind == "uint" and d[1].val == 1
                    and d[3].kind == "nint" and d[3].val == -8
                    and d[-1].kind == "uint" and d[-1].val == 6
                    and d[-2].kind == "bytes" and len(d[-2].val) == 32):
                return _fail("WIT-008")
        for w in ws:
            a = _get(w, 2).items
            if not (len(a) == 4 and a[0].kind == "bytes" and len(a[0].val) == 41 and a[1].kind == "uint"
                    and a[2].kind == "bytes" and len(a[2].val) == 32
                    and a[3].kind == "bytes" and len(a[3].val) == 64):
                return _fail("WIT-009")
        for w in ws:
            try:
                h = decode(_get(w, 2).items[0].val)
            except CborError:
                return _fail("WIT-010")
            good = False
            if h.kind == "map" and len(h.items) == 2:
                alg = [v for k, v in h.items if k.is_int() and k.val == 1]
                adr = [v for k, v in h.items if k.kind == "text" and k.val == b"address"]
                good = (len(alg) == 1 and len(adr) == 1 and alg[0].kind == "nint" and alg[0].val == -8
                        and adr[0].kind == "bytes" and len(adr[0].val) == 28)
            if not good:
                return _fail("WIT-010")
        for w in ws:
            if _get(w, 2).items[1].val != 0:
                return _fail("WIT-011")
        for w in ws:
            a = _get(w, 2).items
            pub = [v for k, v in _get(w, 1).items if k.is_int() and k.val == -2][0].val
            h = decode(a[0].val)
            adr = [v for k, v in h.items if k.kind == "text"][0].val
            if adr != b224(pub):
                return _fail("WIT-012")
    # signature
    if method == 2:
        h256 = b256(P)
        for w in ws:
            if _get(w, 2).items[2].val != h256:
                return _fail("SIG-001")
        for w in ws:
            a = _get(w, 2).items
            pub = [v for k, v in _get(w, 1).items if k.is_int() and k.val == -2][0].val
            msg = (b"\x84\x6a" + b"Signature1" + b"\x58\x29" + a[0].val + b"\x40" + b"\x58\x20" + a[2].val)
            keys.append(pub)
            sigs.append((pub, a[3].val, msg))
    for pub, sg, msg in sigs:
        if not strict_ok(pub, sg):
            return _fail("SIG-002")
        try:
            Ed25519PublicKey.from_public_bytes(pub).verify(sg, msg)
        except (InvalidSignature, ValueError):
            return _fail("SIG-002")
    # authority
    kset = {b224(k) for k in keys}
    if stype == 1:
        if sid not in kset:
            return _fail("AUT-001")
    else:
        if satisfied(script, set()):
            return _fail("AUT-002")
        if not satisfied(script, kset):
            return _fail("AUT-003")
    # nonce
    nonce = nonce_n.val
    prev = highest_nonce(stype, sid.hex()) if highest_nonce else None
    if prev is not None and nonce <= prev:
        return _fail("NON-001")
    # record
    cal = None
    if version == 2 and k7 is not None:
        zero = k7.val == bytes(32)
        cal = {"key": k7.val.hex(), "id": None if (zero or stype != 1) else calidus_id(k7.val), "revokes": zero}
    rec = {
        "version": version,
        "scope": {"type": stype, "id": sid.hex()},
        "method": method,
        "featureSet": [jint(c.val) for c in fs.items],
        "nonce": jint(nonce),
        "oracleUri": oracle,
        "cipDetails": cip_details,
        "calidus": cal,
        "ignored": [{"path": p, "reasonCode": RULES[r]["reasonCode"]} for _, p, r in sorted(ignored, key=lambda x: x[0])],
        "dropped": [{"path": p, "reasonCode": RULES[r]["reasonCode"]} for _, p, r in sorted(dropped, key=lambda x: x[0])],
    }
    res = Result("valid", None, rec)
    res.nonce = nonce
    res.scope = (stype, sid.hex())
    res.calidus_key = k7.val if (version == 2 and k7 is not None) else None
    return res


def _payload_span(root):
    for k, v in root.items:
        if k.is_int() and k.val == 1:
            return v.start, v.end
    raise KeyError


# ------------------------------------------------------------------ sequences and state

class Chain:
    def __init__(self):
        self.state = {}   # (type, idhex) -> {"nonce", "active", "status", "key"}

    def seed(self, states):
        """Load a list of scope states (case-format.md, Scope state) as the prior state."""
        for st in states:
            c = st["calidus"]
            self.state[(int(st["scope"]["type"]), st["scope"]["id"])] = {
                "nonce": int(st["highestNonce"]), "active": int(st["activeStep"]), "status": c["status"],
                "key": bytes.fromhex(c["key"]) if c["key"] else None}

    def highest(self, t, i):
        s = self.state.get((t, i))
        return s["nonce"] if s else None

    def step(self, index, meta):
        r = validate(meta, self.highest)
        if r.outcome == "valid":
            s = self.state.get(r.scope) or {"status": "none", "key": None}
            s = dict(s)
            s["nonce"] = r.nonce
            s["active"] = index
            if r.calidus_key is not None:
                if r.calidus_key == bytes(32):
                    s["status"], s["key"] = "revoked", None
                else:
                    s["status"], s["key"] = "active", r.calidus_key
            self.state[r.scope] = s
        return r

    def state_json(self):
        out = []
        for (t, i) in sorted(self.state):
            s = self.state[(t, i)]
            cid = calidus_id(s["key"]) if (s["status"] == "active" and t == 1) else None
            out.append({
                "scope": {"type": jint(t), "id": i},
                "highestNonce": jint(s["nonce"]),
                "activeStep": s["active"],
                "calidus": {"status": s["status"], "key": s["key"].hex() if s["key"] else None, "id": cid},
            })
        return out


def evaluate_sequence(metas, chain=None, offset=0):
    """metas: list of bytes. Returns (list of Result, Chain)."""
    chain = chain or Chain()
    return [chain.step(offset + i, m) for i, m in enumerate(metas)], chain
