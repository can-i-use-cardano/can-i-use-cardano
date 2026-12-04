"""Record this checker's verdict for every mainnet fixture transaction (single registration, no prior nonce).

python3 -I reference/cip88-py/chain_verdicts.py [fixture.json] [out.json]
"""
import collections
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import cbor  # noqa: E402
import cip88  # noqa: E402

FIXTURE = "/home/adam/crypto2099/veriglyph/sentinel/tests/fixtures/registrations/mainnet.json"
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "chain-verdicts.mainnet.json")


def metadatum_of(wrapper_hex):
    """Value of label 867 inside the {867: metadatum} wrapper, as its exact bytes."""
    raw = bytes.fromhex(wrapper_hex)
    root = cbor.decode(raw)
    for k, v in root.items:
        if k.is_int() and k.val == 867:
            return raw[v.start:v.end]
    raise ValueError("no label 867")


def run(fixture=FIXTURE):
    with open(fixture) as fh:
        data = json.load(fh)
    out = []
    for tx in data["txs"]:
        meta = metadatum_of(tx["metadatum_cbor_hex"])
        r = cip88.validate(meta)
        out.append({"hash": tx["hash"], "verdict": r.outcome, "reason": r.reason})
    return out


def main(argv):
    fixture = argv[1] if len(argv) > 1 else FIXTURE
    outp = argv[2] if len(argv) > 2 else OUT
    res = run(fixture)
    with open(outp, "w", encoding="utf-8") as f:
        json.dump(res, f, indent=2)
        f.write("\n")
    c = collections.Counter((r["verdict"], r["reason"]) for r in res)
    for (v, why), n in sorted(c.items(), key=lambda x: (-x[1], str(x[0]))):
        print("%4d  %s  %s" % (n, v, why))
    print("total", len(res))


if __name__ == "__main__":
    main(sys.argv)
