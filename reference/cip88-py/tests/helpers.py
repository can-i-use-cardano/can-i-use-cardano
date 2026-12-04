import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

import cbor  # noqa: E402
import cip88  # noqa: E402
from cbor import enc  # noqa: E402


def key(label):
    return cip88.derive_key(label)


def script_sig(label):
    return [0, key(label)["hash"]]


def native_scope(script, split=64):
    s = enc(script)
    chunks = [s[i:i + split] for i in range(0, len(s), split)]
    return [0, cip88.b224(b"\x00" + s), chunks]


def pool_scope(label):
    return [1, key(label)["hash"]]


def payload_bytes(scope, method=0, nonce=1, calidus=None, fs=None, extra=None):
    p = {1: scope, 2: fs if fs is not None else [], 3: [method], 4: nonce}
    if extra:
        p.update(extra)
    if calidus is not None:
        p[7] = calidus
    return enc(p)


def cose_witness(label, P, hashed=0, address=None, payload=None):
    k = key(label)
    prot = enc({1: -8, "address": address if address is not None else k["hash"]})
    pl = payload if payload is not None else cip88.b256(P)
    msg = b"\x84\x6a" + b"Signature1" + b"\x58\x29" + prot + b"\x40" + b"\x58\x20" + pl
    sig = k["priv"].sign(msg)
    return {0: 0, 1: {1: 1, 3: -8, -1: 6, -2: k["pub"]}, 2: [prot, hashed, pl, sig]}


def assemble(version, P, witnesses, extra_top=None):
    """P is raw payload bytes; witnesses are encoded items (bytes) or python structures."""
    ws = b"".join(w if isinstance(w, bytes) else enc(w) for w in witnesses)
    out = enc({0: version})
    top = [(0, enc(version)), (1, P), (2, cbor._head(4, len(witnesses)) + ws)]
    body = b"".join(enc(k) + v for k, v in top)
    return cbor._head(5, 3) + body


def build(version, scope, method, signers, nonce=1, calidus=None, fs=None, extra=None, payload=None):
    P = payload if payload is not None else payload_bytes(scope, method, nonce, calidus, fs, extra)
    ws = []
    for s in signers:
        if method == 0:
            k = key(s)
            msg = P if version == 1 else cip88.b256(P)
            ws.append([k["pub"], k["priv"].sign(msg)])
        else:
            ws.append(cose_witness(s, P))
    return assemble(version, P, ws)
