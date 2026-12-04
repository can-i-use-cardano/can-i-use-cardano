# The CIP-88 case format

A case is one question about CIP-88 and CIP-151 registrations, with the answer [rules.md](rules.md) gives. This document is the normative shape of a case file for this feature group, of the adapter contract a subject implements, and of a result file.

This is the repository's own definition of a case. CIP-88 is the first feature group, and nothing else in the repository defines a case shape yet. The top-level fields are the ones the repository's other feature groups are to share, with the same names and meanings: `formatVersion`, `id`, `feature`, `question`, `questions`, `fixture`, `intent`, `expect`, `onchain`. This group adds two fields, `kind` and `derivation`, and defines what the fixture, intent and expectation hold for registrations.

It departs from the shared shape in two places. No case has `expect.ledger`, the field a transaction case uses to say whether the ledger accepts the transaction, because no case in this group asks that question. And `sequence` and `chain` cases judge several registrations, so they carry `expect.steps` and `expect.finalState` in place of `expect.outcome`.

Cases are generated, never written by hand. [conformance.md](conformance.md) says how that is enforced.

## Layout

```
spec/cip88/                              rules.md, rules.json, case-format.md, conformance.md
features/cip88.<name>.json               feature rows
cases/cip88/index.json                   the index
cases/cip88/<group>/<name>.json          generated cases
chain-evidence/cip88/<network>.json      label-867 transactions observed on chain, carried forward
chain-evidence/cip88/encodings.json      encoding variants a node has accepted in label-867 metadata
fixtures/                                UTxO sets and protocol parameters for transaction cases
generators/cip88/                        the code that writes cases/cip88/
reference/cip88/                         the TypeScript reference
reference/cip88-py/                      the independent Python checker
adapters/<subject>/                      one adapter per subject and path
results/<subject>/<version>[-<path>].json
```

## Conventions

**Hex.** Bytes are lowercase hexadecimal with no prefix and an even number of digits. Empty bytes are `""`.

**Integers.** An integer whose absolute value is at most 2^53-1 is a JSON number. Any other integer is a JSON string holding its decimal digits, with a leading `-` when negative. A writer uses the number form whenever it can, so every integer has exactly one written form. A reader accepts both forms in every integer field. A nonce of 2^64-1 is written `"18446744073709551615"`.

**Files.** UTF-8, LF line endings, two-space indentation, object keys in the order this document lists them, no trailing whitespace, one newline at the end. Two generators that agree therefore write byte-identical files.

**Null and absent.** A field this document shows is always present. A field that can have no value holds `null`. Nothing is omitted, except where this document says so.

## The case

```json
{
  "formatVersion": 1,
  "id": "cip88/witness-cose/hashed-flag-one",
  "feature": "cip88.witness-cose",
  "kind": "validate",
  "question": "Does the validator refuse a COSE witness whose hashed flag is 1?",
  "questions": ["verdict"],
  "fixture": {},
  "intent": {},
  "expect": {},
  "derivation": {},
  "onchain": []
}
```

| Field | Meaning |
|---|---|
| `formatVersion` | The version of this case format, 1. It changes whenever the shape changes in a way a consumer must notice. A reader refuses a version it does not know. |
| `id` | `cip88/<group>/<name>`: the directory under `cases/` and the file name without `.json`. Lowercase letters, digits and hyphens. Stable: an id is never reused for a different case. |
| `feature` | The id of a feature row in `features/`. The initial rows are `cip88.envelope`, `cip88.native-script`, `cip88.pool`, `cip88.witness-ed25519`, `cip88.witness-cose`, `cip88.signature`, `cip88.calidus` and `cip88.nonce`. Every rule in `rules.json` names its feature; a case takes the feature of the rule it exercises, and a base case the feature of its scope. |
| `kind` | `validate`, `sequence`, `chain` or `produce`. Added by this format. |
| `question` | One sentence, the question the case asks of a subject. |
| `questions` | The questions the case answers: `verdict` (a validator's verdict, levels L1 and L2), `state` (a validator's state across registrations, level L3), `bytes` (a producer's output, level P1) and `transaction` (a producer's output inside a transaction, level P2). |
| `fixture` | The context the case runs in. |
| `intent` | What the subject is given: the registrations to judge, or what a producer is asked to build. |
| `expect` | The answer the rules give, computed by the reference. |
| `derivation` | How the generator built the case. Added by this format. Subjects never read it. |
| `onchain` | Observations from a chain. Carried forward, never regenerated. |

### The fixture

```json
{
  "network": "preprod",
  "slot": null,
  "utxo": null,
  "parameters": null,
  "ledgerState": null,
  "keys": [
    {
      "label": "pool-cold-0",
      "publicKeyHex": "3281aa2dcf03355daad7545b826838af90fd35fda11f0a4bfaf2afee0b26c7a0",
      "keyHashHex": "27a11f4baddbdfeff0ca4991fb97fd5fa31f80add7328097091b7e96"
    }
  ],
  "priorState": [],
  "priorSteps": []
}
```

| Field | Meaning |
|---|---|
| `network` | `mainnet`, `preprod` or `preview`. No rule reads it. A subject that keeps state per network uses it. |
| `slot` | The slot a producer builds at, in a `produce` case. `null` in the other kinds, whose steps carry their own slots. |
| `utxo`, `parameters` | The UTxO set and the protocol parameters a producer builds a transaction against, each a path to a file under `fixtures/`, for a `produce` case whose output is a transaction. `null` otherwise. |
| `ledgerState` | The ledger state a transaction case needs beyond its UTxO set and parameters. Always `null` in this feature group; no rule reads ledger state. |
| `keys` | Every test key the case uses, with its label and its derived public key and key hash (rules.md, "Test keys"). The derived values are redundant with the label, deliberately: a port whose key derivation is wrong fails on these before it fails on a signature. |
| `priorState` | The state of each scope before the case's steps, as an array of scope states sorted by scope type, then id. Empty in `sequence` and `chain` cases. In a `validate` case it is the state the step is judged after: NON-001 compares the step's nonce with the `highestNonce` of its scope here, and a scope not listed has no earlier valid registration. |
| `priorSteps` | Steps that, replayed from an empty state, produce exactly `priorState`. Present whenever `priorState` is not empty, so that a subject which cannot be given state directly can be given these registrations first. Every step of `intent.steps` comes after every prior step in chain order. |

### Steps

A step is one label-867 metadatum at a position on a chain.

```json
{
  "blockHeight": 1000,
  "blockIndex": 0,
  "slot": 100000000,
  "txHash": null,
  "metadatumHex": "a3000201a5018201581c..."
}
```

| Field | Meaning |
|---|---|
| `blockHeight`, `blockIndex` | The step's position (STA-002): block height, then the transaction's index in the block. Steps in one list are strictly increasing in this order, and the first step of `intent.steps` comes after the last step of `fixture.priorSteps`. Generated steps use synthetic positions. |
| `slot` | The slot of the step's block. No rule reads it. |
| `txHash` | The transaction id, for a step taken from a chain; `null` in a generated step. |
| `metadatumHex` | The bytes of the label-867 metadatum, exactly as the transaction carries them ("Locating the metadatum in a transaction"). |

### Scope state

```json
{
  "scope": { "type": 1, "id": "27a11f4baddbdfeff0ca4991fb97fd5fa31f80add7328097091b7e96" },
  "highestNonce": 100000000,
  "activeStep": 0,
  "calidus": {
    "status": "active",
    "key": "1924885089636996a5bbc7cc15a1dd4524e3ab3f6570198f3e3ea58e53baf605",
    "id": "calidus15xs84wagrn5t74paxr3rpkt4utrye32w9tv3uygx3md48sc6ae7gc"
  }
}
```

| Field | Meaning |
|---|---|
| `scope` | The scope type and its 28-byte id (STA-001). |
| `highestNonce` | The nonce of the scope's active registration (STA-004). |
| `activeStep` | The index of the active registration among the case's `steps`, or, inside `fixture.priorState`, among `fixture.priorSteps`. |
| `calidus.status` | `none` before any key is set, `active` while a key is set (STA-005), `revoked` after the zero key (STA-007). A registration without key 7 changes nothing (STA-006). |
| `calidus.key` | The active key, or `null` when the status is not `active`. |
| `calidus.id` | The Calidus id of the active key (STA-008), or `null` when there is none: status not `active`, or a native-script scope. |

A state list holds one entry per scope that has had at least one valid registration, sorted by scope type, then by id.

### The extracted record

The record says what a valid registration registered. It is `null` for a registration whose verdict is not `valid`, so ignored and dropped parts are reported for a valid registration only.

```json
{
  "version": 2,
  "scope": { "type": 1, "id": "4a930ad12820627500fbd68b071a22ef558acbdfbff53699f21152ce" },
  "method": 2,
  "featureSet": [],
  "nonce": 147897723,
  "oracleUri": null,
  "cipDetails": null,
  "calidus": {
    "key": "57758911253f6b31df2a87c10eb08a2c9b8450768cb8dd0d378d93f7c2e220f0",
    "id": "calidus15yt3nqapz799tvp2lt8adttt29k6xa2xnltahn655tu4sgcph42p7",
    "revokes": false
  },
  "ignored": [],
  "dropped": []
}
```

This is the record of the worked example in rules.md.

| Field | Meaning |
|---|---|
| `version` | The version (VER-001): 1 when the registration has no key 0. |
| `scope` | The scope type and id: the policy id for type 0, the pool id for type 1. |
| `method` | The validation method, the first element of payload key 3. |
| `featureSet` | The elements of payload key 2, in encoded order, with any repeats kept. |
| `nonce` | Payload key 4. |
| `oracleUri` | The text strings of payload key 5, in order, when key 5 is present and kept; `null` when it is absent or dropped (PAY-009). |
| `cipDetails` | The keys of payload key 6, in encoded order, when key 6 is present and kept; `null` when it is absent or dropped (PAY-010). The content of each entry is not part of the record in this format version. |
| `calidus` | `null` in a version-1 registration and in a version-2 registration without key 7. Otherwise `key` is key 7, `id` is its Calidus id or `null` (STA-008), and `revokes` is true when the key is 32 zero bytes. |
| `ignored` | One entry per part ignored by ENV-003 or PAY-008. |
| `dropped` | One entry per part dropped by PAY-009 or PAY-010. |

An entry of `ignored` or `dropped` is `{ "path": [...], "reasonCode": "..." }`. Entries are in the order of the byte offset, in the metadatum, of the key of the entry they name.

A path names a map entry by the keys leading to it from the registration: `[3]` is the registration's key 3, `[1, 8]` is payload key 8. Each segment is:

- an integer key, as an integer (see "Conventions");
- a text key, as `{ "text": "..." }`;
- any other key, as `{ "cborHex": "..." }`, the key's bytes as received.

A text key `"1"` is `{ "text": "1" }`, never `1`.

## The four kinds

### validate

One registration, judged against a prior state.

```json
"intent": {
  "steps": [
    { "blockHeight": 1000, "blockIndex": 0, "slot": 100000000, "txHash": null, "metadatumHex": "a3000201a5..." }
  ]
},
"expect": {
  "outcome": "invalid",
  "reasonCode": "COSE_HASHED_NOT_ZERO",
  "rules": ["WIT-011"],
  "record": null
}
```

`intent.steps` holds exactly one step. In `expect`:

| Field | Meaning |
|---|---|
| `outcome` | The verdict: `valid`, `invalid` or `unsupported`. A transaction case's `expect.outcome` is `build` or `refuse`; a `validate` case uses the same field for the verdict. |
| `reasonCode` | The reason code of the first rule the registration violates, or `null` when the outcome is `valid`. |
| `rules` | The ids of the rules the case exercises. For an `invalid` or `unsupported` outcome, exactly one: the rule at which evaluation stops, whose code is `reasonCode`. For a `valid` outcome, the `permitted`, `ignored` and `derive` rules the case demonstrates, in ascending byte order of id, and none for a base case; each `ignored` rule listed has its reason code on an entry of `record.ignored` or `record.dropped`. |
| `record` | The extracted record when the outcome is `valid`, otherwise `null`. |

### sequence

Several registrations in chain order, starting from an empty state.

```json
"intent": {
  "steps": [
    { "blockHeight": 1000, "blockIndex": 0, "slot": 100000000, "txHash": null, "metadatumHex": "..." },
    { "blockHeight": 1001, "blockIndex": 3, "slot": 100000020, "txHash": null, "metadatumHex": "..." }
  ]
},
"expect": {
  "steps": [
    { "outcome": "valid", "reasonCode": null, "rules": [], "record": {} },
    { "outcome": "invalid", "reasonCode": "NONCE_NOT_INCREASING", "rules": ["NON-001"], "record": null }
  ],
  "finalState": []
}
```

`fixture.priorState` and `fixture.priorSteps` are empty. `expect.steps` has one entry per step, each shaped as a `validate` case's `expect`, with `rules` defined as for a `validate` case: the rule at which an invalid or unsupported step stops, and for a valid step the rules it demonstrates, usually none. The rule the sequence as a whole exercises, often a `derive` rule, is `derivation.target`. `expect.finalState` is the state after the last step. `expect` has no `outcome` field in this kind: `expect.steps` and `expect.finalState` take its place.

### chain

Registrations observed on a chain, judged by the reference. A `chain` case has the shape of a `sequence` case, with three differences:

- each step is copied from an observation in `onchain`, and its `txHash` is set;
- `derivation` is `null`;
- `expect` is the reference's judgment of bytes nobody generated.

The generator groups observations by scope. A metadatum belongs to scope (t, id) when it is a map whose integer key 1 is a map whose integer key 1 is an array with an unsigned integer t first and a byte string id of 28 bytes second; the grouping looks at nothing else. One `chain` case holds every observation of one network and one scope, in chain order. An observation that belongs to no scope becomes a `chain` case of one step. Ids are `cip88/chain-<network>/<scope type>-<scope id>` and `cip88/chain-<network>/tx-<txHash>`.

### produce

An intent a producer builds a registration from.

```json
"intent": {
  "version": 2,
  "scope": {
    "type": 0,
    "id": "...",
    "scriptHex": "8200581c44f6c1a1df80c5d5667b31cf279a31cde7e7651fa4566ed1576df398",
    "scriptJson": { "type": "sig", "keyHash": "44f6c1a1df80c5d5667b31cf279a31cde7e7651fa4566ed1576df398" },
    "coldKey": null
  },
  "featureSet": [25],
  "method": 0,
  "nonce": 100000000,
  "oracleUri": null,
  "cipDetailsHex": null,
  "calidusKey": null,
  "signers": ["policy-0"],
  "output": "metadatum"
},
"expect": {
  "outcome": "build",
  "reference": "valid",
  "record": {},
  "bytes": []
}
```

| Intent field | Meaning |
|---|---|
| `version` | 1 or 2. |
| `scope.type`, `scope.id` | The scope to register. |
| `scope.scriptHex` | For a native-script scope, the script's CBOR: the bytes the policy id is the hash of. It is authoritative. The producer must carry these bytes unchanged, because a re-encoding can hash differently. `null` for a pool. |
| `scope.scriptJson` | The same script in cardano-cli's simple-script JSON form (`sig`, `all`, `any`, `atLeast`, `after`, `before`), given because that is the input CIP-88 producers such as Nexus take. Its definite-length encoding equals `scriptHex`; a case whose script has a container of 24 or more entries, where the JSON has two encodings, gives only `scriptHex` and sets `scriptJson` to `null`. `null` for a pool. |
| `scope.coldKey` | For a stake-pool scope, the label of the cold key. `null` for a native script. |
| `featureSet`, `method`, `nonce` | Payload keys 2, 3 (its first element) and 4. |
| `oracleUri` | Payload key 5 as an array of strings, or `null` for none. |
| `cipDetailsHex` | Payload key 6 as CBOR hex, carried verbatim, or `null` for none. Always `null` in this format version. |
| `calidusKey` | `{ "label": "..." }` for a test key, `{ "hex": "..." }` for literal bytes such as the zero key, or `null` for none. |
| `signers` | The labels of the keys that sign. The producer signs with exactly these. |
| `output` | `metadatum` or `transaction`: what the case asks the producer for. |

| Expect field | Meaning |
|---|---|
| `outcome` | `build`, or `refuse` when the intent cannot become a valid registration (for example a script that needs no signature). These are the values a transaction case's `expect.outcome` takes. |
| `reference` | `valid` for a `build` case: the verdict the reference must reach on the output, judged against `fixture.priorState`. `null` for `refuse`. |
| `record` | The extracted record the output must have, exactly. `null` for `refuse`. |
| `bytes` | Further named checks on the output's bytes. The vocabulary is empty in this format version and is reserved for checks on payload key 6 content. |

## Derivation

```json
"derivation": {
  "base": "cip88/base/v2-pool-cose",
  "mutation": "Set the hashed flag of witness 0 to 1.",
  "target": "WIT-011",
  "resigned": true,
  "encodingVariants": []
}
```

| Field | Meaning |
|---|---|
| `base` | The id of the valid case this one was derived from, or `null` for a base case. |
| `mutation` | One sentence saying what was changed. Generated text. |
| `target` | The rule the case exercises, or `null` for a base case. |
| `resigned` | True when every witness in the case's steps and prior steps was produced after the last change to its metadatum, over the message those bytes define (for a COSE witness, the Sig_structure built from its own protected header and COSE payload). True for every base and sequence case, and for every mutation case except one targeting SIG-002, which keeps the signature the mutation broke. |
| `encodingVariants` | The encoding forms the metadata of the case's steps and prior steps use beyond definite lengths and shortest heads, each listed once, in this order: `indefinite-length-array`, `indefinite-length-map`, `chunked-byte-string`, `chunked-text-string` (a byte or text string written with an indefinite length, as chunks) and `non-shortest-head` (an argument written wider than it needs). Forms inside the content of a byte string, such as a native script or a protected header, are not counted, because a node does not decode them. |

`derivation` is `null` in a `chain` case. A base case has `base`, `mutation` and `target` `null`. A `sequence` case has `base` `null` and names its target rule. A valid variant that no `permitted` or `ignored` rule singles out, such as a repeated feature-set value or a nested native script, is written as a further base case rather than as a mutation.

## Observations

`onchain` holds observations, never regenerated and never fabricated ([conformance.md](conformance.md), "Chain evidence"). An observation of a label-867 transaction is:

```json
{
  "network": "mainnet",
  "txHash": "048d402dd93401618818f2058aae95174497e86c130297ace4d325c5244fa2ec",
  "blockHeight": 12337964,
  "blockIndex": 20,
  "slot": 165251842,
  "metadatumHex": "a3613002613281a26131...",
  "bytesFrom": "transaction",
  "source": "Koios tx_cbor",
  "collectedOn": "2026-12-04",
  "accepted": true,
  "nodeError": null
}
```

| Field | Meaning |
|---|---|
| `bytesFrom` | `transaction` when `metadatumHex` was located in the transaction's full CBOR, or `db-sync` when it was located in the `bytes` column of cardano-db-sync's `tx_metadata`. |
| `source` | Where the bytes came from, named as the provider names it. |
| `accepted` | True for a transaction in a block. False only for a submission the suite made and a node refused, with the node's error in `nodeError`, verbatim. |

`chain-evidence/cip88/<network>.json` holds every observation of one network: `{ "formatVersion": 1, "network": "...", "cutoffBlockHeight": ..., "observations": [...] }`, sorted by position. A case's `onchain` copies the observations its steps came from. A later submission of a generated case's metadatum to preprod is recorded as an observation in that case's `onchain` in the same shape.

`chain-evidence/cip88/encodings.json` records which encoding variants ("Derivation") have evidence that a node accepted label-867 metadata using them:

```json
{
  "formatVersion": 1,
  "variants": {
    "indefinite-length-array": [],
    "indefinite-length-map": [],
    "chunked-byte-string": [],
    "chunked-text-string": [],
    "non-shortest-head": []
  }
}
```

Every variant is a key, always present. Its value lists the evidence, each entry `{ "network": "...", "txHash": "..." }` naming an observation in `chain-evidence/cip88/<network>.json` with `accepted` true whose metadatum uses the variant, sorted by network, then by `txHash`. The file starts with every list empty. A case that uses a variant whose list is empty is pending ("The index"); a refusal is kept as an observation with `accepted` false and is not evidence.

## Locating the metadatum in a transaction

A producer's transaction, and an observation with `bytesFrom` `transaction`, yield the metadatum by these steps. Every byte span is located as rules.md locates the payload bytes; nothing is re-encoded.

1. The transaction is `[body, witness_set, is_valid, auxiliary_data / nil]` (`conway.cddl:16-17`). Take element 3.
2. The auxiliary data takes one of three forms (`conway.cddl:803-831`): a metadata map; an array whose element 0 is the metadata map; or tag 259 around a map whose key 0 holds the metadata map.
3. In the metadata map, `{* metadatum_label => metadatum}` (`conway.cddl:810`), find the entry whose key is the integer 867. The metadatum is that entry's value, and `metadatumHex` is its byte span.
4. For level P2, the body's key 7 (`auxiliary_data_hash`, `conway.cddl:114`) equals blake2b-256 of element 3's bytes as the transaction carries them.

## Size

CIP-88 sets no limit on size or nesting, but every case must be representable on chain. The generator therefore writes no case whose label-867 metadatum, carried in the transaction below, would exceed mainnet's current maximum transaction size. This is a constraint on the generator, not a validation rule: a validator judges a larger metadatum by the rules like any other.

The maximum transaction size is 16,384 bytes: `maxTxSize` in mainnet's protocol parameters for epoch 671, as Koios served them on 2026-12-04 at `https://api.koios.rest/api/v1/epoch_params?_epoch_no=671` (`max_tx_size`) and `https://api.koios.rest/api/v1/cli_protocol_params` (`maxTxSize`).

The carrying transaction is `[body, witness_set, true, auxiliary_data]` ("Locating the metadatum in a transaction") with these parts:

| Part | Content | Bytes |
|---|---|---|
| Array head | `84` | 1 |
| Body | A map of four entries: key 0, one input (a 32-byte transaction id and index 0); key 1, one output, a `[address, coin]` array with a 29-byte enterprise address and a coin below 2^32; key 2, a fee below 2^32; key 7, the 32-byte auxiliary data hash | 119 |
| Witness set | `{0: [[vkey, signature]]}`, one key witness | 104 |
| `is_valid` | `f5` | 1 |
| Auxiliary data | The plain metadata map `{867: metadatum}`: `a1 19 0363`, then the metadatum | 4 + M |

The overhead is 229 bytes, so a case's metadatum, M bytes as `metadatumHex` holds it, may use at most 16,155 bytes. The minimum fee of a 16,384-byte transaction is 876,277 lovelace (`txFeeFixed` 155,381 plus `txFeePerByte` 44 per byte), below 2^32, so the fee's 5-byte encoding holds. A transaction with no outputs, or one spending an input locked by a native script that needs no key, is smaller, so a metadatum within the budget always fits; the budget is not the largest metadatum a chain can carry. When mainnet's `maxTxSize` changes, the budget is recomputed from it and the corpus regenerated.

A case at the bound is legitimate. A registration whose key 6 holds an array nested as deep as the remaining bytes allow is valid, because PAY-010 does not check the content of key 6's entries, and a validator must judge it without failing.

## The index

`cases/cip88/index.json`:

```json
{
  "formatVersion": 1,
  "generator": "cip88-generator@0.1.0",
  "reference": "<git tree id of reference/cip88>",
  "rulesVersion": 1,
  "caseCount": 0,
  "byKind": { "validate": 0, "sequence": 0, "chain": 0, "produce": 0 },
  "digest": "<64 hex digits>",
  "cases": [
    { "id": "...", "kind": "...", "feature": "...", "path": "...", "rules": [], "pending": false }
  ]
}
```

`reference` is the git tree id of `reference/cip88` when the generator ran: the 40-hex-digit object id git gives that directory as a tree, which `git rev-parse HEAD:reference/cip88` prints once the files are committed. It is computed from the files' names and contents, every file taken as a regular file of mode `100644`, so it identifies the reference's content without depending on a commit.

`digest` is SHA-256 over the bytes of every case file, concatenated in ascending byte order of `id`. Two corpora with the same digest hold the same cases. An entry's `rules` is the union of the case's `derivation.target`, when it is not `null`, and every rule in its `expect.rules` or `expect.steps[].rules`, in ascending byte order of id. `pending` is true for a case whose `encodingVariants` include a variant with no evidence in `encodings.json`, and for a case whose expectation depends on the undecided part of an open question in `rules.json`. No question is open in `rulesVersion` 1, so only encoding variants make a case pending. The index carries no timestamp, so a rebuild reproduces it byte for byte.

## Feature rows

Nothing else in the repository defines a feature row, so this section does. `features/cip88.<name>.json` holds one row, written by the generator like the cases:

```json
{
  "formatVersion": 1,
  "id": "cip88.nonce",
  "title": "CIP-88 nonce and state",
  "description": "The nonce sequence of each scope and the state valid registrations leave, in chain order.",
  "spec": "https://github.com/cardano-foundation/CIPs/blob/5674581/CIP-0088/README.md",
  "status": "Active",
  "links": [
    { "url": "https://github.com/cardano-foundation/CIPs/blob/5674581/CIP-0151/README.md", "title": "CIP-151" }
  ],
  "categories": ["Metadata"],
  "notes": "",
  "questions": ["verdict", "state"],
  "network": ["preprod"],
  "rules": ["NON-001", "STA-001", "STA-002", "STA-003", "STA-004"],
  "cases": ["cip88/nonce/equal-to-prior"]
}
```

| Field | Meaning |
|---|---|
| `id` | `cip88.<name>`, the file name without `.json`. Rules and cases name it as their `feature`. |
| `title`, `description` | The row's name, and one or two sentences saying what it covers. |
| `spec` | The URL of the specification the row tests, pinned to the CIPs commit rules.md cites. |
| `status` | The specification's own status, as its header gives it: `Active` for CIP-88 and CIP-151 at that commit. |
| `links` | Further sources, each `{ "url": "...", "title": "..." }`, in the order the site shows them. |
| `categories` | The site's groups for the row. Every CIP-88 row is in `Metadata`. |
| `notes` | Text shown with the row, or `""`. Notes on a support value are generated from results, never written here. |
| `questions` | The distinct `questions` values of the row's cases, in the order `verdict`, `state`, `bytes`, `transaction`. |
| `network` | The distinct `fixture.network` values of the row's cases, sorted. |
| `rules` | The ids of the rules in `rules.json` whose `feature` is the row's id, in ascending byte order of id. |
| `cases` | The ids of the cases whose `feature` is the row's id, in ascending byte order. |

`title`, `description`, `spec`, `status`, `links`, `categories` and `notes` are caniuse's feature fields, with caniuse's meanings (`github.com/Fyrd/caniuse`, `sample-data.json`), except that `status` takes the CIP's status in place of caniuse's W3C statuses. `questions` and `network` are this repository's additions, and `rules` and `cases` are generated from `rules.json` and the index. A row holds no support values, caniuse's `stats`: those are computed from results ([conformance.md](conformance.md), "Support values").

## Adapters

A subject is driven through an adapter in `adapters/<subject>/`, which may be written in any language. The adapter receives one JSON request on standard input and writes one JSON response on standard output for each case, and exits with status 0. Standard error is a log and is kept with the result. A non-zero exit, a timeout, or a response that does not parse or does not have the shape below makes the case `untested`, with the log kept verbatim.

An adapter never reads a case file's `expect` or `derivation`, never chooses an outcome by consulting them, and passes the subject's own error text through verbatim in `detail`, never normalized, reworded or summarized.

### The manifest

`adapters/<subject>/adapter.json`:

```json
{
  "formatVersion": 1,
  "subject": "sentinel",
  "role": "validator",
  "contract": "cip88-validator/1",
  "path": "default",
  "command": ["node", "run.mjs"],
  "timeoutSeconds": 60,
  "reports": {
    "reasonCode": "mapped",
    "record": ["version", "scope", "method", "featureSet", "nonce", "calidus"],
    "state": ["highestNonce", "activeStep", "calidus"],
    "priorState": "replay",
    "output": []
  },
  "reasonMap": "reason-map.json"
}
```

| Field | Meaning |
|---|---|
| `role` | `validator` or `producer`. |
| `contract` | `cip88-validator/1` or `cip88-producer/1`. |
| `command` | Run in the adapter's directory, once per case. |
| `reports.reasonCode` | `native` when the subject itself returns this suite's reason codes, `mapped` when the adapter maps the subject's output through `reasonMap`, `none` when it reports none. |
| `reports.record` | The record fields the subject reports. Fields not listed are not compared. |
| `reports.state` | The scope-state fields the subject reports. |
| `reports.priorState` | `seed` when the adapter can load `fixture.priorState` into the subject, `replay` when it feeds `fixture.priorSteps` first, `none` when it can do neither. |
| `reports.output` | For a producer, the outputs it can give: `metadatum`, `transaction`, or both. |
| `reasonMap` | For `mapped`, the file mapping the subject's output to reason codes. |

These declarations decide which conformance claims are possible ([conformance.md](conformance.md), "Partial claims"). They are part of the adapter, reviewed with it, and never changed to make a case pass.

### The reason map

```json
{
  "formatVersion": 1,
  "entries": [
    { "match": "exact", "text": "no witness signed by the pool cold key", "reasonCode": "POOL_COLD_KEY_MISSING" }
  ]
}
```

`match` is `exact`, `prefix` or `regex` (ECMAScript syntax). Entries are tried in order against the subject's own error text, and the first match gives the reason code; no match gives `null`. The map is a pure function of the subject's output.

### Validators

Request:

```json
{
  "contract": "cip88-validator/1",
  "caseId": "cip88/witness-cose/hashed-flag-one",
  "network": "preprod",
  "priorState": [],
  "priorSteps": [],
  "steps": [
    { "blockHeight": 1000, "blockIndex": 0, "slot": 100000000, "txHash": null, "metadatumHex": "a3000201a5..." }
  ]
}
```

The request is the same for every validator kind: a `validate` case sends one step, a `sequence` or `chain` case all of them. The subject starts from an empty state for every request.

Response:

```json
{
  "contract": "cip88-validator/1",
  "caseId": "cip88/witness-cose/hashed-flag-one",
  "steps": [
    { "outcome": "invalid", "reasonCode": null, "detail": "COSE witness hashed flag must be 0", "record": null }
  ],
  "finalState": null
}
```

| Field | Meaning |
|---|---|
| `steps` | One entry per request step, in order; none for `priorSteps`. |
| `steps[].outcome` | `valid`, `invalid` or `unsupported`, or `error` when the subject raised an error or returned no verdict. |
| `steps[].reasonCode` | The reason code, native or mapped, or `null`. |
| `steps[].detail` | The subject's own text about the step, verbatim, or `null`. |
| `steps[].record` | For a `valid` step, the record with the fields `reports.record` lists; otherwise `null`. |
| `finalState` | The state after the last step, with the fields `reports.state` lists, or `null` when the subject exposes no state. |

A subject that reports only `valid` and not valid, with no distinction between `invalid` and `unsupported`, reports `invalid` for every registration it does not honor.

### Producers

Request:

```json
{
  "contract": "cip88-producer/1",
  "caseId": "cip88/produce/v1-native-sig",
  "network": "preprod",
  "slot": 100000000,
  "intent": {},
  "keys": [
    { "label": "policy-0", "seedHex": "842edbcbe89afdec583c7391c57ea47a06d3cf5eef99ecbe84cfea1fa0abacf7", "publicKeyHex": "e8bd9aeea08338dc50920d11c927d2cfa689e5f5e9d065be008353cfbee18f41" }
  ],
  "utxo": null,
  "parameters": null
}
```

`intent` is the case's intent. `keys` carries each signer's seed so the adapter need not derive it; seeds are derived from public labels and are not secrets.

Response:

```json
{
  "contract": "cip88-producer/1",
  "caseId": "cip88/produce/v1-native-sig",
  "outcome": "build",
  "metadatumHex": "a3000101a4...",
  "transactionHex": null,
  "detail": null,
  "adapterWritten": []
}
```

| Field | Meaning |
|---|---|
| `outcome` | `build`, `refuse`, or `error` when the producer failed. |
| `metadatumHex` | The label-867 metadatum the producer built, when the case asks for a metadatum. |
| `transactionHex` | The signed transaction, when the case asks for one. The metadatum is then located in it, and `metadatumHex` is `null`. |
| `detail` | The producer's own text, verbatim, or `null`. |
| `adapterWritten` | The paths, in the record's path form, of every part the adapter wrote into the output after the producer built it. A part the adapter wrote is not support: it shows what the adapter can do, not the producer. |

## Results

One file per subject version and path, `results/<subject>/<version>[-<path>].json`:

```json
{
  "formatVersion": 1,
  "library": "sentinel",
  "role": "validator",
  "version": "2.0.0",
  "channel": "current",
  "path": "default",
  "engine": null,
  "testedAt": "2026-12-04T00:00:00Z",
  "corpusDigest": "<index digest>",
  "suiteVersion": "<suite version>",
  "rulesVersion": 1,
  "reference": { "implementation": "reference/cip88", "tree": "...", "checker": "reference/cip88-py", "checkerTree": "..." },
  "status": "tested",
  "installError": null,
  "summary": {
    "cases": 0,
    "byStatus": { "pass": 0 },
    "claims": ["L1"]
  },
  "cases": []
}
```

`library` holds the subject's id, the `subject` of its adapter manifest. The field keeps the name the repository's other result files are to use, although a subject here may be a library, a service or a tool. `version` is the released version tested or, for a subject without releases, the commit. `role` and `rulesVersion` are added by this feature group, and `reference` names the reference and the checker by their git tree ids, defined as for the index, where a transaction result names the ledger reference it was judged by. `status` is `tested` or `untested`, with the install error verbatim in `installError`. `summary.claims` holds the conformance claims the result supports, in the words [conformance.md](conformance.md) gives them.

A validator's case result:

```json
{
  "id": "cip88/witness-cose/hashed-flag-one",
  "status": "exact",
  "levels": { "L1": true, "L2": false, "L3": null },
  "steps": [
    {
      "expected": { "outcome": "invalid", "reasonCode": "COSE_HASHED_NOT_ZERO" },
      "observed": { "outcome": "invalid", "reasonCode": null, "detail": "COSE witness hashed flag must be 0" },
      "recordMismatch": []
    }
  ],
  "stateMismatch": null,
  "log": null
}
```

A producer's case result:

```json
{
  "id": "cip88/produce/v1-native-sig",
  "status": "pass",
  "levels": { "P1": true, "P2": null },
  "observed": { "outcome": "build", "detail": null },
  "reference": { "outcome": "valid", "reasonCode": null },
  "recordMismatch": [],
  "properties": {
    "registrationKeyOrder": [0, 1, 2],
    "payloadKeysAscending": true,
    "encodingVariants": [],
    "chunkSizes": [32],
    "witnessForm": "array"
  },
  "log": null
}
```

`levels` holds true, false, or `null` where the level does not apply to the case or was not assessed. `recordMismatch` lists the record fields that differ, and `stateMismatch` the scope and field of each state difference, or `null` when state was not compared. `properties` records encoding choices that are valid either way, and is never scored.

`status` is the first of these that applies:

| Status | Meaning |
|---|---|
| `untested` | The subject could not be installed, the adapter failed, or the case needs prior state the adapter declares it cannot give. |
| `unsupported` | The adapter knows ahead of time that the subject has no API for the case, such as a transaction case for a producer that outputs metadata only. An attempt the subject itself rejected is not `unsupported`. Unrelated to the verdict `unsupported`. |
| `adapter-written` | The producer's output carries a part the adapter wrote. |
| `refused` | The producer refused where the case expects a build. |
| `verdict` | A validator's honored-or-not answer differs from the expected one on some step (L1 fails). |
| `state` | A validator's final state differs from the expected one (L3 fails). |
| `exact` | A validator's outcome, reason code or record differs from the expected one on some step, where L1 holds (L2 fails). Not assessed when `reports.reasonCode` is `none`. |
| `reference` | The reference does not judge a producer's output valid, or a producer built where the case expects a refusal. |
| `bytes` | The reference judges a producer's output valid but its record differs from the expected one, or the auxiliary data hash check fails (P2). |
| `pass` | Every level the case assesses holds. |

An `error` outcome is scored as the subject's answer, with its text kept verbatim in `detail`. A validator's `error` counts as not honored ([conformance.md](conformance.md), "Validator levels"): on a step expected `valid` it gives `verdict`, and on any other step `exact` where L2 is assessed. A producer's `error` counts as not building: in a `build` case it gives `refused`, and in a `refuse` case it meets the expectation, as a refusal does.
