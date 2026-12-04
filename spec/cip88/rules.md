# CIP-88 and CIP-151 registration rules

The rules a label-867 registration is judged by. Each rule has a stable id, one statement, its basis, the outcome when it is violated, and a stable reason code. A validator that applies these rules in the order given here reaches one verdict and one reason code for any bytes.

[rules.json](rules.json) holds the same rules as data, with the evaluation order. Generators, the reference implementation and the checker read ids, outcomes and reason codes from it. A difference between the two files is a defect in one of them, and the conformance check fails on it.

The case format is in [case-format.md](case-format.md) and the conformance levels in [conformance.md](conformance.md).

## Sources

| Short name | Source |
|---|---|
| CIP-88 | `CIP-0088/README.md` in `cardano-foundation/CIPs` at commit `5674581` (2026-11-28) |
| CIP-151 | `CIP-0151/README.md`, same commit |
| CIP-8 | `CIP-0008/README.md`, section "Specification", same commit |
| CIP-29 | `CIP-0029/README.md`, section "Specification", and its CDDL annex, same commit |
| v1 CDDL | `CIP-0088/CIPs/common/CIP88_Master_v1.cddl`, same commit |
| v2 CDDL | `CIP-0088/CIPs/common/CIP88_Master_v2.cddl`, same commit |
| v2 example | `CIP-0088/CIPs/common/CIP88_Master_v2.example.json`, same commit |
| URI schema | `CIP-0088/CIPs/common/uri-array.schema.json`, same commit |
| Conway CDDL | `eras/conway/impl/cddl/data/conway.cddl` in `IntersectMBO/cardano-ledger` at commit `085b8cc` (2026-11-26), cited as `conway.cddl:<line>` |
| RFC 8949 | CBOR |
| RFC 8152 | COSE, the version CIP-8 cites |
| RFC 8032 | Ed25519 |
| RFC 7693 | BLAKE2 |
| BIP-173 | bech32 |

On 2026-12-04 no open pull request on `cardano-foundation/CIPs` changed CIP-0088, CIP-0151 or CIP-0008.

A CIP section is cited by its heading, for example "CIP-88, 4. Nonce". A CDDL rule is cited by file and rule name, for example "v2 CDDL, `scope-details`".

## Owner decisions and suite readings

CIP-88 and CIP-151 have one author, who also owns this suite. Where the CIP text leaves a question open or contradicts itself, the author's decision is the reading this suite takes. A decision is cited by its id and states the decision itself.

| Id | Date | Owner decision |
|---|---|---|
| D1 | 2026-12-03 | A native-script scope carries its script as an array of byte-string chunks. A bare byte string in that position is invalid. |
| D2 | 2026-12-04 | Strict core, lenient extras. Top-level keys 0 to 2, payload keys 1 to 4 and 7, and the witnesses must match the CDDL, or the registration is not valid. Unknown payload keys and unknown top-level keys are ignored. Non-conforming content of payload key 5 or key 6 is dropped and reported; authority, nonce and Calidus are unaffected by it. |
| D3 | 2026-12-04 | A registration without version key 0 is version 1 (the CDDL's reading). The three mainnet pool registrations without key 0 stay not valid, because version 1 defines neither the pool scope nor method 2. |
| D4 | 2026-12-04 | Key order is constrained only where it changes a hash. Top-level key order is free. In version 2, every map inside the payload, at any depth, has its keys in ascending order. Version 1 has no ordering rule: an out-of-order version-1 payload is valid if its signatures verify over the original bytes. The decision gave mainnet transaction `048d402d...` as an example of free top-level order; D9 judges that transaction invalid, because its keys are text. D10 limits the order rule to integer keys. |
| D5 | 2026-12-04 | The Calidus key carries forward. A later valid registration without key 7 leaves the active key unchanged. Only a new key replaces it, and only the all-zero key revokes it. |
| D6 | 2026-12-04 | Witnesses fail closed. Every witness must be well formed and verify, or the registration is invalid, even if the other witnesses satisfy the authority. Extra valid witnesses from unrelated keys are allowed. |
| D7 | 2026-12-04 | A native script that is satisfied with no signature at all, with time locks counted as satisfied, is invalid for every validator, with its own reason code. |
| D8 | 2026-12-04 | Time locks (`after`, `before`) in a native script count as satisfied, the rule the Cardano Token Registry applies; the verified witness keys must satisfy the rest of the script. |
| D9 | 2026-12-04 | Text keys are not integer keys. A text key that spells an integer, such as `"0"`, `"1"` or `"7"`, is an unknown key, ignored wherever unknown keys are ignored. Signatures are verified over the bytes on chain only. Mainnet transactions `048d402d...` and `ee24a287...`, keyed with text throughout, are invalid with `PAYLOAD_MISSING`: neither has the integer key 1 at the top level. |
| D10 | 2026-12-04 | Key order constrains integer keys only. In a version-2 payload, the integer keys of each map are in ascending numeric order; every other key is skipped by the order check, wherever it sits. |
| D11 | 2026-12-04 | A negative nonce is invalid with `NONCE_NOT_UINT`: both master CDDLs type the nonce `4 : uint`. |

The suite also took the following readings on 2026-12-04 without a decision, and records them here for the owner's review.

| Id | Suite reading |
|---|---|
| R1 | Verdicts are `valid`, `invalid` and `unsupported`. `unsupported` means the registration cannot be judged under the version it claims: an unknown version (0, or 3 and above), a scope type the version does not define, validation method 1 (described, never specified), any other unknown method, or a witness type other than 0. Neither `invalid` nor `unsupported` is honored, and neither affects nonce or state. |
| R2 | The signed message is, in version 1, the payload's CBOR bytes as they appear in the registration; in version 2, the blake2b-256 hash of those bytes, for every scope and witness form. Validators verify over the bytes as received, never over a re-encoding. Encoding variations other than version-2 map order, such as indefinite lengths, are valid when the signatures verify. |
| R3 | The witness form follows the method. Method 0 takes version-1 witness arrays, in version 1 and version 2. Method 2 takes COSE witness maps, in version 2 only. A mismatch is invalid. Methods 0 and 2 take no context entries. |
| R4 | A COSE witness has exactly the key parameters key type 1, algorithm -8, curve 6 and a 32-byte public key at -2. Its protected header decodes to `{1: -8, "address": bytes(28)}`, and the address is blake2b-224 of the public key. The hashed flag is 0. The COSE payload is blake2b-256 of the payload bytes. The signature is over `["Signature1", the protected header's content bytes as received, h'', COSE payload]`. |
| R5 | A stake-pool scope needs a verified witness whose public key hashes (blake2b-224) to the pool id. A native-script scope needs chunks of 1 to 64 bytes that, concatenated, decode as exactly one native script with no trailing bytes, hash as blake2b-224 of `0x00` followed by those bytes to the policy id, and are satisfied by the verified key hashes through `all`, `any` and `atLeast` recursively, with time locks satisfied. A key that appears in several witnesses counts once. |
| R6 | A nonce must be strictly greater than the highest nonce of any earlier valid registration of the same scope. A scope is its type and id together, so a policy and a pool with the same 28 bytes are different scopes. Chain order is block, then position in the block. Version-1 and version-2 registrations of one scope share one sequence. An equal nonce is invalid. Every nonce up to 2^64-1 is valid, and a registration with nonce 2^64-1 can never be followed. |
| R7 | Payload key 7 is a byte string of exactly 32 bytes, or the registration is invalid. It is a version-2 field: in version 1 it is an unknown key and ignored. It is allowed on either scope. The bech32 Calidus id is defined for the stake-pool scope only. |
| R8 | Duplicate keys in a map the core of the registration reads are invalid (DEC-003). A missing or empty witness array is invalid. Text where an unsigned integer is required (a version of `"1.0.0"`) is invalid. Label-867 data that is not a CIP-88 map is invalid. |
| R9 | A non-empty feature set in a stake-pool registration is valid. |
| R10 | The conflicts inside the per-CIP detail extensions are deferred. Until these rules cover payload key 6 content, no case expectation depends on them. |
| R11 | Ed25519 signatures are verified strictly as RFC 8032, section 5.1.7, specifies, not under the relaxed rules of ZIP-215: a signature whose S is not below the group order, or whose R or public key is not a canonical point encoding, fails. No case yet distinguishes the two, and the ledger does not check CIP-88 signatures, so no node behavior settles the question. |

## Terms

- **Metadatum.** The CBOR data item stored under label 867 in a transaction's metadata (`conway.cddl:810`, `metadata = {* metadatum_label => metadatum}`). It is the input to every rule. Rules about bytes refer to the metadatum's bytes exactly as the transaction carries them.
- **Registration.** The metadatum, once ENV-001 holds (it is a map).
- **Payload.** The value at key 1 of the registration. **Payload bytes** are its exact byte span in the metadatum, defined under "The payload bytes".
- **Scope.** The value at payload key 1. Its first element is the **scope type** (0 native script, 1 stake pool) and its second the **scope id** (a policy id or a pool id, 28 bytes each).
- **Witness.** One element of the array at registration key 2. Its **public key** is element 0 of a version-1 witness array, or entry -2 of key 1 of a COSE witness map.
- **Key set.** The set of blake2b-224 hashes of the public keys of all witnesses. A key that appears in several witnesses is one member.
- **Version.** Defined by VER-001.
- **Honored.** A registration is honored when its verdict is `valid`.
- **blake2b-224, blake2b-256.** BLAKE2b (RFC 7693) with a 28-byte or 32-byte digest and no key.

## Outcomes

| Outcome | Meaning |
|---|---|
| `invalid` | The registration violates the rule. The verdict is `invalid` and the reason code is the rule's. The registration is not honored and changes no state. |
| `unsupported` | The registration claims a version, scope type, method or witness type that this suite does not define for the version it claims. The verdict is `unsupported` and the reason code is the rule's. The registration is not honored and changes no state. |
| `ignored` | The named part is left out of the extracted record and reported, under `ignored` for unknown keys or under `dropped` for non-conforming key 5 or key 6 content, with the rule's reason code. The verdict is unaffected. |
| `permitted` | The rule states something a validator must accept. Nothing violates it, and it has no reason code. A case that cites it expects `valid`. |
| `derive` | The rule defines a value of the extracted record or of a scope's state. Nothing violates it, and it has no reason code. Sequence cases check it. |

A registration's verdict is `valid` when it violates no `invalid` or `unsupported` rule.

## Evaluation order

The rules are evaluated in ten steps, in this order.

| Step | Rules | What the step checks |
|---|---|---|
| 1. decode | DEC-001 to DEC-004 | The bytes are one well-formed CBOR item, a ledger metadatum, and no map the core reads has a duplicate key |
| 2. envelope | ENV-001 to ENV-004 | The registration is a map and its version field is an unsigned integer |
| 3. version | VER-001 | The version is one this suite defines |
| 4. payload | PAY-001 to PAY-012 | The payload is present, has its required fields with the right types, and meets the version-2 key order |
| 5. scope | SCP-001 to SCP-008 | The scope type is defined for the version, the scope has its shape, and a native script decodes and hashes to the policy id |
| 6. method | MTH-001 to MTH-003 | The validation method is defined for the version and takes no context |
| 7. witness | WIT-001 to WIT-013 | The witnesses are present and each has the shape its method takes |
| 8. signature | SIG-001 to SIG-002 | Each witness signs the right message, and each signature verifies |
| 9. authority | AUT-001 to AUT-003 | The verified keys hold authority over the scope |
| 10. nonce | NON-001 | The nonce exceeds every earlier valid nonce of the scope |

The state rules, STA-001 to STA-008, are not a step. They define what a valid registration does to its scope's state.

Within a step, rules are evaluated in the order of their ids. A rule applies to every item it names (every witness, every map) and is evaluated over all of them before the next rule is evaluated. Each rule presupposes that every rule before it holds: WIT-008 reads key 1 of every witness only because WIT-007 has established that every witness has one.

The first rule that does not hold gives the verdict, which is that rule's outcome, and the reason code, which is that rule's code. Nothing after it is evaluated. Rules whose outcome is `ignored`, `permitted` or `derive` never stop evaluation. The reports of the `ignored` rules (ENV-003 and PAY-008 to PAY-010) are part of the extracted record, which only a valid registration has, so an invalid or unsupported registration reports no ignored or dropped parts.

A rule whose statement begins with a condition in parentheses applies only when the condition holds, and holds otherwise. "(v2)" means the version is 2. "(v1)" means the version is 1. "(native script)" and "(stake pool)" refer to scope types 0 and 1. "(method 0)" and "(method 2)" refer to the method at payload key 3.

Every reason code belongs to exactly one rule, so a reason code also names the rule that produced it.

## CBOR conventions

### Decoding

A byte string is decoded as CBOR (RFC 8949) when it is one well-formed data item (RFC 8949, section 3; Appendix C gives the well-formedness check) followed by no further bytes. Any argument width is accepted, not only the shortest. Arrays, maps, byte strings and text strings may each have a definite or an indefinite length. Two byte strings, or two text strings, are compared by their content, with the chunks of an indefinite-length string joined in order. An indefinite-length text string is valid only when each of its chunks is valid UTF-8 on its own, so the bytes of one character are never split between chunks (RFC 8949, section 3.2.3).

These conventions apply to the metadatum, to the native script carried in a native-script scope, and to a COSE protected header. Whether a node accepts each encoding variant in a transaction is a separate question, answered by chain evidence; no case relies on a variant before a node has accepted it (see [conformance.md](conformance.md)). Whether a node accepts an indefinite-length text string in label-867 metadata is not yet confirmed.

CIP-88 sets no limit on nesting. Implementations must accept a metadatum nested to any depth that fits on chain, and must judge it without failing. [case-format.md](case-format.md), "Size", gives the byte budget a case's metadatum may use, from mainnet's current maximum transaction size; cases may reach that bound.

### Key matching

A map "has key k", for an integer k, when one of its keys is an integer (CBOR major type 0 or 1) whose value is k. The width of the key's encoding does not matter. A text key is never an integer key, even when it spells one: a text key `"1"` is not key 1 (D9). Every key named in a CIP-88 or CIP-151 structure is an integer, apart from the text key `"address"` in a COSE protected header, so every rule that names a key by number means the integer key.

A key of any other kind, a text key that spells an integer included, is a key the map does not define. Each rule that reads a map key treats it as follows.

| Rule | Reads | A text key that spells the integer |
|---|---|---|
| DEC-003 | Every key of a map in the core | Is a different key from the integer, so `"1"` and `1` in one map are not duplicates |
| ENV-002, VER-001 | Registration key 0 | Is not key 0: the registration has no version key and is version 1 |
| ENV-003 | Registration keys other than 0, 1 and 2 | Is ignored and reported |
| PAY-001, PAY-002 | Registration key 1 | Is not the payload: `PAYLOAD_MISSING` |
| PAY-003, PAY-005, PAY-006 | Payload keys 1 to 4 | Does not fill the field: `PAYLOAD_KEY_MISSING` |
| PAY-004 | The integer keys of every map in a version-2 payload | Is skipped by the order check |
| PAY-007, STA-005 to STA-007 | Payload key 7 | Is no Calidus key: PAY-008 ignores it and the Calidus state is unchanged (STA-006) |
| PAY-008 | Payload keys the version does not define | Is ignored and reported |
| PAY-009, PAY-010 | Payload keys 5 and 6, and the keys of the map at key 6 | `"5"` and `"6"` are ignored under PAY-008; a text key inside the map at key 6 drops key 6 |
| WIT-001, WIT-002 | Registration key 2 | Is not the witness array: `WITNESSES_MISSING` |
| WIT-005 to WIT-007 | Witness keys 0, 1 and 2 | Is a key other than 0, 1 and 2: `COSE_WITNESS_MALFORMED` |
| WIT-008 | COSE key entries 1, 3, -1 and -2 | Is not one of the four entries: `COSE_KEY_MALFORMED` |
| WIT-010 | Protected header key 1 | Is not key 1: `COSE_PROTECTED_MALFORMED` |

So a version-2 stake-pool registration whose version key is the text `"0"` is version 1, which defines no stake-pool scope: it is `unsupported` with `SCOPE_TYPE_UNSUPPORTED` (SCP-002). Mainnet transactions `048d402d...` and `ee24a287...` are `invalid` with `PAYLOAD_MISSING` (D9). The extracted record writes a text key as `{ "text": "1" }`, never as `1` ([case-format.md](case-format.md)).

### Value equality

Two values are equal when they are of the same kind and:

- integers (major types 0 and 1) have the same numeric value;
- byte strings, or text strings, have the same content;
- arrays have the same length and their elements are equal position by position;
- maps have the same number of entries, and every entry of one has an equal entry in the other, key with key and value with value, regardless of their order (RFC 8949, section 5.6.1).

Values of different kinds are never equal: an integer never equals a text string, and a text string never equals a byte string with the same bytes (RFC 8949, section 5.6.1). Text is compared byte for byte, without Unicode normalization. DEC-003 uses this definition.

### Key order in version 2

PAY-004 constrains the order of keys in the maps of a version-2 payload. A map meets it when its integer keys, taken in encoded order, have strictly increasing numeric values (D10). Every other key, a text key that spells an integer included, is not constrained and is skipped when the integer keys are compared, wherever it sits among them. Numeric order puts negative keys before non-negative ones. Two equal integer keys are not strictly increasing, so in version 2 a duplicate integer key anywhere in the payload also breaks the order.

## The payload bytes

The payload bytes are located in the metadatum's bytes, never rebuilt from a decoded value.

1. Decode the metadatum, keeping for every data item the offset of its first byte and of the byte after its last.
2. The registration is a map. Among its entries, in encoded order, find the one whose key is the integer 1. DEC-003 guarantees there is at most one.
3. The payload bytes are the bytes from the first byte of that entry's value through its last byte. For a definite-length map this is the map's head and every entry. For an indefinite-length map it is the `0xbf` byte, every entry and the closing `0xff`. The key's own bytes are not included.

Nothing is re-encoded. A non-shortest head, an indefinite length or an unusual key order inside the payload is part of the payload bytes and is signed as it stands.

## The signed message

Each witness signs one message M, computed from the payload bytes P. P is bytes, never its hexadecimal text.

| Version | Method | M |
|---|---|---|
| 1 | 0 | P |
| 2 | 0 | blake2b-256(P), 32 bytes |
| 2 | 2 | The Sig_structure below, 90 bytes |

Version 1 with method 2, and any method 1, never reach this step: MTH-002 stops them.

For a COSE witness, the Sig_structure is the CBOR encoding of `["Signature1", protected, h'', payload]` (CIP-8, Signing and Verification target format), where `protected` is the content of the witness's protected-header byte string, its 41 bytes as received, and `payload` is the content of the witness's 32-byte COSE payload, which SIG-001 requires to equal blake2b-256(P). The encoding uses definite lengths and shortest heads (RFC 8152, sections 4.4 and 14), so it is always these bytes:

```
84                        array of 4
6a 5369676e617475726531   text "Signature1"
58 29 <41 bytes>          the protected header's content, as received
40                        empty byte string (external_aad)
58 20 <32 bytes>          the COSE payload
```

A protected header carried as an indefinite-length byte string (`5f`, its chunks, `ff`) contributes its 41 content bytes, chunks joined in order, under the head `58 29`; its own head, chunk heads and `ff` are never part of the Sig_structure. The same holds for the COSE payload.

The witness's signature is verified with Ed25519 (RFC 8032, section 5.1.7) under the witness's public key, over M. The unprotected header that CIP-8 places beside a COSE_Sign1, including its `version` and `hashed` fields, is not part of the Sig_structure, and nothing is reconstructed for it.

Verification is strict (R11). A signature whose S is not below the group order, or whose R or public key is not a canonical point encoding (RFC 8032, section 5.1.3), does not verify; the relaxed rules of ZIP-215 are not used. No case yet carries such a signature, and no case depends on small-order points or on whether the cofactored or the cofactorless check equation of RFC 8032, section 5.1.7, is used. A case's bad signature is a good signature with the lowest bit of its first byte inverted, and a case's wrong key is another test key (see "Test keys").

## Native scripts

### Chunks, decoding and hash

For a native-script scope `[0, policy_id, chunks]`:

1. S is the concatenation of the byte strings in `chunks`, in array order.
2. S is decoded under "Decoding", and the result must match this grammar, which is `native_script` from `conway.cddl:385-416` written out:

```
native_script = [0, bytes .size 28]                ; sig: a key hash
              / [1, [* native_script]]             ; all
              / [2, [* native_script]]             ; any
              / [3, int64, [* native_script]]      ; atLeast: n, then the sub-scripts
              / [4, uint]                          ; after: script_invalid_before, a slot
              / [5, uint]                          ; before: script_invalid_hereafter, a slot
```

Each node is an array with exactly the elements shown. The first element is an integer from 0 to 5. `int64` is an integer from -2^63 to 2^63-1, and `uint` an unsigned integer up to 2^64-1. No tags appear anywhere. Nothing may follow the script in S.

3. The script hash is blake2b-224 of the byte `0x00` followed by S (CIP-29, Specification, CBOR, for the `0x00` prefix). It is compared with `policy_id`.

S is hashed as received. A script decoded and re-encoded can hash differently, so no implementation re-encodes it.

### Evaluation

A native script is evaluated against a set K of 28-byte key hashes. Time locks count as satisfied (D8):

```
sat(sig h)           = h is in K
sat(after n)         = true
sat(before n)        = true
sat(all xs)          = every x in xs satisfies
sat(any xs)          = some x in xs satisfies
sat(atLeast n xs)    = n <= the number of positions i at which xs[i] satisfies
```

`all []` is satisfied and `any []` is not. `atLeast` with n at or below zero is satisfied by any K, the empty set included. `atLeast` counts satisfied positions, not distinct keys: `atLeast 2 [sig h, sig h]` is satisfied when h is in K. These follow the ledger's evaluation of native scripts (`evalTimelock` in `cardano-ledger`), with time locks replaced by `true`.

AUT-002 evaluates the script with K empty. AUT-003 evaluates it with K the registration's key set.

## The Calidus id

The Calidus id of a 32-byte key is the bech32 string (BIP-173, the original bech32 checksum, not bech32m) with human-readable part `calidus` whose data is the 29 bytes `0xa1` followed by blake2b-224 of the key (CIP-151, 7. Calidus Key, Bech32 Encoding). The header `0xa1` is key type `1010` (stake pool) and credential type `0001` (key hash). The id is defined for a stake-pool scope's key only, and not for the all-zero key (STA-008).

CIP-151's own example reproduces: key `57758911253f6b31df2a87c10eb08a2c9b8450768cb8dd0d378d93f7c2e220f0` has blake2b-224 `171983a1178a55b02afacfd6ad6b516da375469fd7dbcf54a2f95823` and id `calidus15yt3nqapz799tvp2lt8adttt29k6xa2xnltahn655tu4sgcph42p7`.

## Test keys

Cases contain no key material. Every key a case uses is derived from a label:

```
seed      = blake2b-256( utf8("cip88-conformance:" + label) )
private   = the Ed25519 private key whose 32-byte seed is `seed` (RFC 8032, section 5.1.5)
publicKey = the 32-byte Ed25519 public key of `private`
keyHash   = blake2b-224(publicKey)
```

Ed25519 signing is deterministic (RFC 8032, section 5.1.6), so every signature in a case reproduces byte for byte in any language. A test pool's id is the key hash of its cold key's label. Labels are lowercase ASCII letters, digits and hyphens.

Check values for the label `example`:

| Value | Hex |
|---|---|
| UTF-8 input | `63697038382d636f6e666f726d616e63653a6578616d706c65` |
| seed | `9602ca7cf1b8f5e6e676d49a8513456a8121795e07cc73bd0e09c7a5caa18ef7` |
| publicKey | `5b3c48853f218e90ce6494e188a5a4c7f6243953bafedc79fac5f0fe9ef411e0` |
| keyHash | `2845b792dac38117879fbe224e2791436472bb38b82ce18ca153c98b` |
| signature over the one byte `a0` | `d1a9f2f1d31f2608d20a20954a5e2e1121236a3b1388b1f8fd9a50c36fdcff199a89e5a22d510a32c5dde74babafb7c62db28377ea6fa6c271c0b261ee6d0e0b` |

## A worked example

The v2 example, with each `"0x..."` string read as a byte string and every map written with definite lengths in the key order shown, is a 276-byte metadatum:

```
a3000201a5018201581c4a930ad12820627500fbd68b071a22ef558acbdfbff53699f21152ce0280038102041a08d0bd7b07582057758911253f6b31df2a87c10eb08a2c9b8450768cb8dd0d378d93f7c2e220f00281a201a401010327200621582064e7344b00dcde14e6a498d79d96bfd72d73e2138802c41e6dd9b46662013f3002845829a201276761646472657373581c4a930ad12820627500fbd68b071a22ef558acbdfbff53699f21152ce0058209fbfa7da5a94f7de7fd9eb6976a3c72fa39e8d909b10fff8e83b7a6b238df9e058406b0ee625102b1e254698987f079e51f43585c45f837d408ce23b35619ed97c5a371c52834ba4a588e76d02bdccd9d368077a85bbfd7935588730300686ecec06
```

Under these rules it is a valid version-2 stake-pool registration with method 2:

- The payload bytes are the 80 bytes at offsets 4 to 83, counting from 0: `a5018201581c4a93...e220f0`, from the head `a5` of the payload map to the end of the Calidus key.
- blake2b-256 of the payload bytes is `9fbfa7da5a94f7de7fd9eb6976a3c72fa39e8d909b10fff8e83b7a6b238df9e0`, the example's COSE payload (SIG-001).
- The protected header `a201276761646472657373581c4a93...52ce` decodes to `{1: -8, "address": h'4a930ad1...52ce'}` (WIT-010).
- blake2b-224 of the witness key `64e7344b00dcde14e6a498d79d96bfd72d73e2138802c41e6dd9b46662013f30` is `4a930ad12820627500fbd68b071a22ef558acbdfbff53699f21152ce`, which is both the address (WIT-012) and the pool id (AUT-001).
- The Sig_structure is `846a5369676e617475726531 5829 a201...52ce 40 5820 9fbf...f9e0`, 90 bytes, and the example's signature verifies over it (SIG-002).
- The Calidus key is the one in "The Calidus id" above, and its id is `calidus15yt3nqapz799tvp2lt8adttt29k6xa2xnltahn655tu4sgcph42p7`.

## The rules

### Step 1: decode

| Rule | Statement | Basis | Outcome | Reason code |
|---|---|---|---|---|
| DEC-001 | The metadatum bytes are exactly one well-formed CBOR data item, with no bytes after it. | RFC 8949, section 3; R8 | `invalid` | `CBOR_MALFORMED` |
| DEC-002 | The metadatum is a value of the ledger's `metadatum` type: it is built only from maps, arrays, integers of major type 0 or 1, byte strings of at most 64 bytes and text strings of at most 64 bytes of valid UTF-8, with no tags, floating-point numbers or simple values. The length of an indefinite-length string is the total of its chunks, and an indefinite-length text string is valid UTF-8 only when each chunk is valid UTF-8 on its own. | `conway.cddl:814-819`, `metadatum`; CIP-88, Registration Payload Object (label 867); RFC 8949, section 3.2.3 | `invalid` | `NOT_METADATUM` |
| DEC-003 | No map in the core of the metadatum has two keys that are equal under "Value equality". The core is every map except one that is, or lies within, the value of a registration entry whose key is not the integer 0, 1 or 2, or the value of a payload entry whose key is not the integer 1, 2, 3, 4 or 7. Only values are excluded: the key of every registration entry and of every payload entry is in the core, with every map within it. When the metadatum is not a map, nothing is excluded. | RFC 8949, section 3.1 (a map with duplicate keys is not valid), section 5.6 and section 5.6.1; D2; R8 | `invalid` | `DUPLICATE_MAP_KEY` |
| DEC-004 | Any well-formed encoding of the metadatum is accepted: definite or indefinite lengths, and any argument width. Only PAY-004 constrains the encoding. | R2; D4 | `permitted` | none |

A transaction on chain carries a metadatum that passes DEC-001 and DEC-002, because the ledger decodes it as its `metadatum` type; how a node treats an indefinite-length text string is the one part not yet confirmed (see "Decoding"). These rules exist for bytes a validator receives from elsewhere, as every case's input is.

DEC-003's core is fixed by integer keys alone, so that it is decided before the version is known. It is decided before the envelope as well: a metadatum that is not a map, and holds a map with a duplicate key anywhere, is `invalid` with `DUPLICATE_MAP_KEY`, not `REGISTRATION_NOT_MAP`. The registration map and the payload map are in the core themselves: two equal keys in either, such as two entries with key 6 or two identical unknown keys, are invalid. Payload key 7 is in the core in every version, so a version-1 key 7 whose value holds a map with a duplicate key is invalid, although PAY-008 otherwise ignores key 7 in version 1. A duplicate key inside the value of key 5 or key 6 makes that content non-conforming, and PAY-009 or PAY-010 drops it. A duplicate key inside the value of an unknown key is ignored with that key (ENV-003, PAY-008). In version 2, a duplicate integer key in any of that content also breaks the key order, and PAY-004 makes the registration invalid before it is dropped or ignored.

### Step 2: envelope

| Rule | Statement | Basis | Outcome | Reason code |
|---|---|---|---|---|
| ENV-001 | The metadatum is a map. | CIP-88, Registration Metadata Format; v1 and v2 CDDL, `cip88-registration`; R8 | `invalid` | `REGISTRATION_NOT_MAP` |
| ENV-002 | If the registration has key 0, its value is an unsigned integer. | CIP-88, Registration Metadata Format (Version, UInt); v1 and v2 CDDL, `cip88-registration` (`? 0 : uint`); R8 | `invalid` | `VERSION_NOT_UINT` |
| ENV-003 | Each entry of the registration whose key is not the integer 0, 1 or 2, a text key such as `"1"` included, is ignored and reported under `ignored`. | D2; D9; CIP-88, Motivation, Correctness, item 1 | `ignored` | `UNKNOWN_REGISTRATION_KEY` |
| ENV-004 | The entries of the registration may appear in any order. | D4 | `permitted` | none |

### Step 3: version

| Rule | Statement | Basis | Outcome | Reason code |
|---|---|---|---|---|
| VER-001 | The version is 1 or 2. The version is the value of key 0, or 1 when the registration has no key 0; a text key `"0"` is not key 0. | CIP-88, Registration Metadata Format (`Version: 1`); CIP-151, Registration Metadata Format (`Version: 2`); D3; D9; R1 | `unsupported` | `VERSION_UNSUPPORTED` |

### Step 4: payload

| Rule | Statement | Basis | Outcome | Reason code |
|---|---|---|---|---|
| PAY-001 | The registration has key 1. | CIP-88 and CIP-151, Registration Metadata Format (index 1 required); v1 and v2 CDDL, `cip88-registration`; D9 | `invalid` | `PAYLOAD_MISSING` |
| PAY-002 | The value of key 1 is a map. | CIP-88 and CIP-151, Registration Metadata Format (Map); v1 and v2 CDDL, `scope-details` | `invalid` | `PAYLOAD_NOT_MAP` |
| PAY-003 | The payload has keys 1, 2, 3 and 4. | CIP-88, Registration Payload Object, Fields; CIP-151, Registration Payload Object, Fields; v1 and v2 CDDL, `scope-details` | `invalid` | `PAYLOAD_KEY_MISSING` |
| PAY-004 | (v2) Every map within the payload's value, at any depth, including the payload map itself and every map that is, or lies within, a key, meets "Key order in version 2". This holds inside the values of keys 5 and 6 and of unknown payload keys as well: for key order D4 takes precedence over D2, so an ordering fault in content that D2 would drop or ignore still makes the registration invalid. | CIP-151, Registration Witness Array, Change #1, item 3; D4; D10 | `invalid` | `PAYLOAD_KEY_ORDER` |
| PAY-005 | The feature set, payload key 2, is an array of unsigned integers. It may be empty and may repeat a value. | CIP-88, 2. Feature Set; v1 and v2 CDDL, `scope-details` (`2 : [* uint]`) | `invalid` | `FEATURE_SET_MALFORMED` |
| PAY-006 | The nonce, payload key 4, is an unsigned integer. A negative integer is not. | CIP-88, 4. Nonce; v1 and v2 CDDL, `scope-details` (`4 : uint`); D11 | `invalid` | `NONCE_NOT_UINT` |
| PAY-007 | (v2) If the payload has key 7, its value is a byte string of exactly 32 bytes. | CIP-151, 7. Calidus Key; v2 CDDL, `calidus-key`; R7 | `invalid` | `CALIDUS_KEY_MALFORMED` |
| PAY-008 | Each payload entry whose key is not an integer the version defines (1 to 6 in version 1, 1 to 7 in version 2), a text key such as `"7"` included, is ignored and reported under `ignored`. In version 1, key 7 is such an entry and has no Calidus meaning. | D2; D9; R7 | `ignored` | `UNKNOWN_PAYLOAD_KEY` |
| PAY-009 | If the payload has key 5 and its value is not a `uri`, which is an array of at least two text strings whose first is 5 to 64 bytes long and whose others are 1 to 64 bytes long, each length counted in bytes of UTF-8 as the CDDL's `.size` counts it, not in characters, key 5 is dropped and reported under `dropped`. | CIP-88, 5. Data Oracle URI; v2 CDDL, `uri`; D2 | `ignored` | `ORACLE_URI_DROPPED` |
| PAY-010 | If the payload has key 6 and its value is not a map whose keys are all unsigned integers, or if any map within that value, at any depth and including the map at key 6 itself, has two keys equal under "Value equality", key 6 is dropped and reported under `dropped`. The content of each entry is not otherwise checked by this version of the rules. | CIP-88, 6. CIP-Specific Information; v2 CDDL, `cip-details`; D2; R10 | `ignored` | `CIP_DETAILS_DROPPED` |
| PAY-011 | (v1) The maps of a version-1 payload may have their keys in any order. | D4 | `permitted` | none |
| PAY-012 | (stake pool) The feature set may be non-empty. | CIP-151, 2. Feature Set ("should be an empty array"); R9 | `permitted` | none |

PAY-004 reaches the values of keys 5 and 6 and of unknown payload keys because those parts are covered by the signature, so their order changes the hash. Maps inside a byte string, such as a native script, are not decoded for PAY-004. A dropped key 5 or key 6, and an ignored key, are still part of the payload bytes and are still signed.

A value at key 5 that holds a map is not a `uri`, so PAY-009 drops key 5 whatever the map holds.

### Step 5: scope

| Rule | Statement | Basis | Outcome | Reason code |
|---|---|---|---|---|
| SCP-001 | The scope, payload key 1, is an array whose first element is an unsigned integer. | CIP-88, 1. Scope; CIP-151, 1. Scope | `invalid` | `SCOPE_MALFORMED` |
| SCP-002 | The scope type is defined for the version: 0 in version 1, 0 or 1 in version 2. | CIP-88, 1. Scope (Scopes table); CIP-151, 1. Scope (Scopes table); v1 CDDL, `token-scope`; v2 CDDL, `registration-scope`; R1 | `unsupported` | `SCOPE_TYPE_UNSUPPORTED` |
| SCP-003 | (native script) The scope has exactly three elements, and the second is a byte string of 28 bytes, the policy id. | CIP-88, 1. Scope; v2 CDDL, `token-scope` | `invalid` | `NATIVE_SCOPE_MALFORMED` |
| SCP-004 | (native script) The third element of the scope is an array. A bare byte string is not accepted. | CIP-88, 1. Scope (text); v1 and v2 CDDL, `token-scope`; D1 | `invalid` | `SCRIPT_CHUNKS_NOT_ARRAY` |
| SCP-005 | (native script) The chunk array has at least one element, and every element is a byte string of 1 to 64 bytes. | v1 and v2 CDDL, `token-scope` (`[+ bytes .size (1..64)]`) | `invalid` | `SCRIPT_CHUNK_MALFORMED` |
| SCP-006 | (native script) The chunks, concatenated in order, decode as exactly one native script with no bytes after it, as "Chunks, decoding and hash" defines. | CIP-88, 1. Scope; `conway.cddl:385-416`, `native_script`; R5 | `invalid` | `SCRIPT_UNDECODABLE` |
| SCP-007 | (native script) blake2b-224 of the byte `0x00` followed by the concatenated chunks equals the policy id. | CIP-88, 1. Scope ("the script hash (Policy ID)"); CIP-29, Specification, CBOR; R5 | `invalid` | `SCRIPT_HASH_MISMATCH` |
| SCP-008 | (stake pool) The scope has exactly two elements, and the second is a byte string of 28 bytes, the pool id. | CIP-151, 1. Scope; v2 CDDL, `pool-scope` | `invalid` | `POOL_SCOPE_MALFORMED` |

### Step 6: method

| Rule | Statement | Basis | Outcome | Reason code |
|---|---|---|---|---|
| MTH-001 | The validation method, payload key 3, is an array whose first element is an unsigned integer. | CIP-88, 3. Validation Method; v1 and v2 CDDL, `validation-details` | `invalid` | `METHOD_MALFORMED` |
| MTH-002 | The method is one this suite defines for the version: 0 in version 1, 0 or 2 in version 2. Method 1 and every other value are not. | CIP-88, 3. Validation Method; CIP-151, 3. Validation Method; R1 | `unsupported` | `METHOD_UNSUPPORTED` |
| MTH-003 | The method array has exactly one element: methods 0 and 2 take no context. | CIP-88, 3. Validation Method (format `[0]`); CIP-151, 3. Validation Method (format `[2]`); R3 | `invalid` | `METHOD_CONTEXT_UNEXPECTED` |

Either method may be used with either scope type in version 2.

### Step 7: witness

| Rule | Statement | Basis | Outcome | Reason code |
|---|---|---|---|---|
| WIT-001 | The registration has key 2. | CIP-88 and CIP-151, Registration Metadata Format (index 2 required); R8 | `invalid` | `WITNESSES_MISSING` |
| WIT-002 | The value of key 2 is an array with at least one element. | v1 and v2 CDDL, `witnesses` (`[+ witness]`); R8 | `invalid` | `WITNESSES_MALFORMED` |
| WIT-003 | Every witness has the form its method takes: an array under method 0, a map under method 2. | CIP-151, Registration Witness Array, Change #2; v2 CDDL, `witness`; R3 | `invalid` | `WITNESS_FORM_MISMATCH` |
| WIT-004 | (method 0) Every witness is an array of exactly two byte strings, the first 32 bytes long (the public key) and the second 64 bytes long (the signature). | CIP-88, Registration Witness Array; CIP-151, Version 1 Witness; v1 CDDL, `witness`; v2 CDDL, `v1_witness`; D2 | `invalid` | `V1_WITNESS_MALFORMED` |
| WIT-005 | (method 2) In every witness, key 0, when present, is an unsigned integer. | v2 CDDL, `COSE_Witness` and `v2_witness` | `invalid` | `WITNESS_TYPE_MALFORMED` |
| WIT-006 | (method 2) Every witness's type is 0. A witness's type is the value of its key 0, or 0 when it has no key 0. | CIP-151, Version 2 Witness (0: Witness Type Identifier); v2 CDDL, `COSE_Witness`; R1 | `unsupported` | `WITNESS_TYPE_UNSUPPORTED` |
| WIT-007 | (method 2) Every witness has key 1 holding a map and key 2 holding an array, and its keys are distinct integers drawn from 0, 1 and 2. | CIP-151, Version 2 Witness; v2 CDDL, `COSE_Witness`; D2; D9 | `invalid` | `COSE_WITNESS_MALFORMED` |
| WIT-008 | (method 2) In every witness, the map at key 1 has exactly four entries, whose keys are the four distinct integers 1, 3, -1 and -2: key 1 (key type) with value 1, key 3 (algorithm) with value -8, key -1 (curve) with value 6, and key -2 with a byte string of 32 bytes, the public key. | CIP-151, Version 2 Witness (`COSE_Key`); v2 CDDL, `COSE_Headers`; RFC 8152, sections 8.2, 13 and 13.2; R4 | `invalid` | `COSE_KEY_MALFORMED` |
| WIT-009 | (method 2) In every witness, the array at key 2 has exactly four elements: a byte string of 41 bytes (the protected header), an unsigned integer (the hashed flag), a byte string of 32 bytes (the COSE payload) and a byte string of 64 bytes (the signature). | CIP-151, Version 2 Witness (`COSE_Sign1_Payload`); v2 CDDL, `COSE_Payload` | `invalid` | `COSE_SIGN1_MALFORMED` |
| WIT-010 | (method 2) The content of every protected header decodes, under "Decoding", to a map with exactly two entries: the integer key 1 with value -8, and the text key `"address"` with a byte string of 28 bytes. | CIP-8, Signing and Verification process (the `address` header); RFC 8152, section 3.1 (`alg`); R4 | `invalid` | `COSE_PROTECTED_MALFORMED` |
| WIT-011 | (method 2) Every hashed flag is 0. | CIP-151, Version 2 Witness (note on `hashed`); CIP-8, Payload encoding; R4 | `invalid` | `COSE_HASHED_NOT_ZERO` |
| WIT-012 | (method 2) In every witness, the protected header's address equals blake2b-224 of the public key. | R4, a suite reading: CIP-8, Signing and Verification process, puts a full address in the `address` header, while the 41-byte protected header of CIP-151, Version 2 Witness, holds 28 bytes, read as a key hash | `invalid` | `COSE_ADDRESS_MISMATCH` |
| WIT-013 | A registration may carry witnesses from keys the scope does not name, and the same key in more than one witness. | D6 | `permitted` | none |

The protected header's two entries may appear in either order; both orders encode to 41 bytes, and the header's content is signed as received.

### Step 8: signature

| Rule | Statement | Basis | Outcome | Reason code |
|---|---|---|---|---|
| SIG-001 | (method 2) Every witness's COSE payload equals blake2b-256 of the payload bytes. | CIP-151, Registration Witness Array, Change #1, item 2, and (Stake Pools); R2; R4 | `invalid` | `COSE_PAYLOAD_MISMATCH` |
| SIG-002 | Every witness's signature verifies under its public key over its signed message, as "The signed message" defines it from the payload bytes as received. | CIP-88, Registration Witness Array; CIP-151, Registration Witness Array, Change #1; CIP-8, Signing and Verification target format; RFC 8032, section 5.1.7; R2; R11; D6 | `invalid` | `SIGNATURE_INVALID` |

### Step 9: authority

| Rule | Statement | Basis | Outcome | Reason code |
|---|---|---|---|---|
| AUT-001 | (stake pool) At least one witness's public key has a blake2b-224 hash equal to the pool id. | CIP-151, 1. Scope (the pool id is the blake2b-224 hash of the cold key); CIP-151, Registration Witness Array, (Stake Pools); R5 | `invalid` | `POOL_COLD_KEY_MISSING` |
| AUT-002 | (native script) The script is not satisfied by the empty key set, as "Evaluation" defines satisfaction. | D7; D8 | `invalid` | `SCRIPT_NEEDS_NO_SIGNATURE` |
| AUT-003 | (native script) The script is satisfied by the registration's key set, as "Evaluation" defines satisfaction. | CIP-88, Registration Witness Array, (Native Scripts); D8; R5 | `invalid` | `SCRIPT_NOT_SATISFIED` |

AUT-002 refuses a script that has no owner under these rules, such as `atLeast 0 [...]`, `all []` or `any [sig h, before n]`. Under AUT-003, `any []` and an `atLeast` whose n exceeds its sub-script count are never satisfied.

### Step 10: nonce

| Rule | Statement | Basis | Outcome | Reason code |
|---|---|---|---|---|
| NON-001 | The nonce is greater than the nonce of every earlier valid registration of the same scope. | CIP-88, 4. Nonce; CIP-151, 4. Nonce; R6 | `invalid` | `NONCE_NOT_INCREASING` |

"Earlier" and "same scope" are defined by STA-001 and STA-002. A registration is valid only if it passes NON-001 itself, so the definition runs forward through the chain. A registration whose nonce equals the highest earlier one is invalid.

### State

| Rule | Statement | Basis | Outcome | Reason code |
|---|---|---|---|---|
| STA-001 | A scope is identified by its scope type and its 28-byte id together. | R6 | `derive` | none |
| STA-002 | Registrations are ordered by the height of their block, then by the position of their transaction in the block. | R6 | `derive` | none |
| STA-003 | Only a valid registration changes the state of its scope. | R1 | `derive` | none |
| STA-004 | A scope's active registration is its latest valid registration, and the scope's highest nonce is that registration's nonce. | CIP-88, Registration Payload Object, Fields (Nonce: "Only the highest observed nonce value should be honored"); R6 | `derive` | none |
| STA-005 | A valid version-2 registration whose key 7 is not 32 zero bytes makes that key the scope's active Calidus key. | CIP-151, 7. Calidus Key | `derive` | none |
| STA-006 | A valid registration without key 7, and every valid version-1 registration, leaves the scope's Calidus state unchanged. | D5; R7 | `derive` | none |
| STA-007 | A valid version-2 registration whose key 7 is 32 zero bytes revokes: the scope then has no active Calidus key, and its Calidus status is revoked until a later valid registration sets a key. | CIP-151, 7. Calidus Key (the IMPORTANT NOTE); D5 | `derive` | none |
| STA-008 | The Calidus id of a key is defined, as "The Calidus id" gives it, for a stake-pool scope and a key that is not 32 zero bytes. A native-script scope's key, and the zero key, have no id. | CIP-151, 7. Calidus Key, Bech32 Encoding; R7 | `derive` | none |

A scope's state is its highest nonce, its active registration and its Calidus state. The Calidus status is `none` until a key is set, then `active` or `revoked`. [case-format.md](case-format.md) gives the JSON shape.

## Open questions

No rule rests on an open question. A question raised later is listed here with an id `OPEN-n`, the rules it touches, the question, and the reading the rules apply until the owner decides it; [conformance.md](conformance.md) says how cases that depend on it are treated.

## Outside these rules

- The content of each entry of payload key 6 (the CIP-25, CIP-26, CIP-27, CIP-68, CIP-86 and CIP-102 detail shapes). PAY-010 checks only that key 6 is a map with unsigned-integer keys. The conflicts inside those extensions are deferred (R10).
- Validation method 1, which CIP-88 describes and does not specify. MTH-002 makes it `unsupported`.
- What an oracle URI at key 5 points to, or whether it resolves.
- Time locks evaluated against a slot, as the ledger does. These rules count every time lock as satisfied (D8).
- Witness types other than 0, and what such a witness would sign.

## Where the CIP text is unclear

Each entry gives the sources and the reading these rules take. In every entry the CIP concerned could state the reading directly. Chain observations are of mainnet to block 14,280,483 and of preprod to the same collection date, 2026-12-04.

1. **Whether the version key is required.** CIP-88 and CIP-151, Registration Metadata Format, mark index 0 required. Both master CDDLs, `cip88-registration`, write `? 0 : uint`. Reading: key 0 is optional and its absence means version 1 (D3, VER-001), so a version-2 registration carries key 0 with value 2. Mainnet transactions `ce99b91ecc9f6b0d...`, `e02234ff82482c3c...` and `f2e74a68682d34fe...` are pool registrations without key 0, so version 1 by this reading. The first two are `unsupported` under SCP-002. `f2e74a68...` carries a negative nonce, and PAY-006, evaluated before SCP-002, makes it `invalid` with `NONCE_NOT_UINT` (entry 30).
2. **Whether the witness array is required.** The same tables mark index 2 required; both CDDLs write `? 2 : witnesses`. Reading: required and non-empty (R8, WIT-001, WIT-002).
3. **Whether the signed message is hex text or bytes.** CIP-88, 3. Validation Method and Registration Witness Array, say the payload to sign is "the hex-encoded CBOR representation". CIP-151, Registration Witness Array, Change #1 and (Stake Pools), say version 2 signs the blake2b-256 hash "of the hex-encoded CBOR". Reading: the raw CBOR bytes (R2). The v2 example verifies only under this reading: blake2b-256 of its 80 payload bytes equals its COSE payload, and its signature verifies ("A worked example"). So does the chain. Every one of the 242 COSE witnesses with integer keys and byte-string fields, 217 on mainnet and 25 on preprod, has an address equal to blake2b-224 of its key, hashed flag 0, a COSE payload equal to blake2b-256 of the payload bytes on chain, and a signature that verifies. Of the 15 version-1 witnesses with a 32-byte key, 3 on mainnet and 12 on preprod, 14 verify over the payload bytes and none over their hexadecimal text; the fifteenth, in preprod transaction `2a3cbc6d98be168658c47d5c295fc609d7971e67ca54d29d72ac720a5a48d86c`, verifies over neither, nor over the blake2b-256 hash of either.
4. **Where key order is constrained.** CIP-151, Registration Witness Array, Change #1, item 3: "Objects in the signing payload MUST BE in numerical order by index". It does not say whether this holds in version 1, for nested maps, for the registration map or the witnesses, or for keys that are not integers. Reading: version 2 only, every map within the payload at any depth, nothing outside the payload, and integer keys only, in ascending numeric order (D4, D10; PAY-004, PAY-011, ENV-004).
5. **Text keys that spell integers.** Neither CIP says whether a text key `"1"` stands for key 1; the CDDL rule `1 : scope-details` names the integer 1. Reading: it does not (D9; "Key matching"). Mainnet transactions `048d402dd93401618818f2058aae95174497e86c130297ace4d325c5244fa2ec` and `ee24a287f58c2bac965911d00db4b89b997ecc28cc0f35c181f7e7cae4afc6c2` use text keys `"0"`, `"1"` and `"2"` throughout, inside the payload and the witnesses as well, and `ee24a287...` also carries its byte values as hexadecimal text. In `048d402d...` the payload keys are encoded in the order `"7"`, `"3"`, `"2"`, `"4"`, `"1"`; its COSE payload `ead87bdc7d9f69ee...` is blake2b-256 of a different encoding, with integer keys in ascending order, which does not appear on chain, while blake2b-256 of the payload bytes on chain is `544b59a71223b786...`. Signatures are verified over the bytes on chain only, so that other encoding plays no part. Both transactions are `invalid` with `PAYLOAD_MISSING` (D9).
6. **What "ignore non-conforming data" covers.** CIP-88, Motivation, Correctness, item 1: parsers "should ignore any non-specified or non-conforming data". Reading: D2, strict for the core and lenient for keys 5, 6 and unknown keys (ENV-003, PAY-008 to PAY-010).
7. **The form of the script chunks.** CIP-88 and CIP-151, 1. Scope: "an array with one or more 64-byte strings constituting the hex-encoded CBOR representation of the Native Script". Both CDDLs, `token-scope`: `[+ bytes .size (1..64)]`. The Scope example and both full examples in CIP-88 show the script as one bare byte string. Reading: an array of byte strings of 1 to 64 bytes each, holding the script's CBOR bytes, not hex text and not necessarily 64 bytes each (D1; SCP-004, SCP-005). Mainnet transaction `fbc1371698a0d5ee6468c5bfdbafa20d6de908ebce6ae81f43877961e6ebd5cd` carries a bare byte string.
8. **Scope types a version does not define.** CIP-88 defines scope type 0; CIP-151 adds 1. Neither says what a validator does with another type. Reading: `unsupported` (R1, SCP-002). Mainnet carries two version-1 registrations with scope type 2 and one registration that declares version 1 with scope type 1, all three with method 1. The three pool registrations without key 0 in entry 1 are also version 1 (D3).
9. **Validation method context.** The v2 CDDL, `validation-details`, allows context entries of type `string` (text up to 64 bytes). CIP-88 and CIP-151, 3. Validation Method, show method 1 as `[1, [h'<policyId>', h'<assetId>']]`, an array of byte strings, and describe it as a possibility ("We could attach this metadata during a mint transaction") without specifying it. Reading: method 1 is `unsupported`; methods 0 and 2 take no context (R1, R3; MTH-002, MTH-003).
10. **Witness forms in version 2.** The v2 CDDL, `witness`, allows `v1_witness`, `COSE_Witness` and `v2_witness` in any registration; its comment "It is recommended to only use v2 witnesses with v2+ registrations" advises against a version-2 witness in a version-1 registration. CIP-151, Version 2 Witness, defines type 0 as COSE and leaves other types open. No other type value is defined, and nothing says what a `v2_witness` signs. Reading: the form follows the method (R3, WIT-003), and a type other than 0 is `unsupported` (WIT-006).
11. **The COSE hashed flag.** CIP-151, Version 2 Witness, stores CIP-8's `hashed` as 1 or 0. CIP-8, Payload encoding: when `hashed` is true, what is signed is the blake2b-224 hash of the payload, 28 bytes, which cannot fill the 32-byte COSE payload the v2 CDDL requires (`COSE_Payload`). Reading: the flag is 0 (R4, WIT-011). Of the 219 COSE-shaped witnesses on mainnet, the 218 whose fields are byte strings each have flag 0, a 41-byte protected header and a 32-byte payload; the other, in `ee24a287...`, carries its fields as hexadecimal text. All 25 on preprod have the same shape as the 218. The same note says the flag is "stored in entry 2 of the COSE Sign1 Payload array"; in the CDDL it is the second element, index 1, which is the reading taken.
12. **What the protected header holds.** CIP-151 fixes the protected header at 41 bytes and says nothing about its content. 41 bytes is exactly the encoding of `{1: -8, "address": bytes(28)}`. CIP-8, Signing and Verification process, makes `address` an optional header that should hold the full address; 28 bytes is a key hash, not an address. In the v2 example the address equals the pool id, which equals blake2b-224 of the witness key, and so does every COSE witness on chain with integer keys and byte-string fields (entry 3). Reading: R4, a suite reading (WIT-010, WIT-012).
13. **The COSE unprotected header.** CIP-8, Version: the body's unprotected header must carry `version`. CIP-8, Payload encoding: `hashed` is an unprotected header. CIP-151 keeps only the hashed flag. Unprotected headers are not part of the Sig_structure (CIP-8, Signing and Verification target format), so their absence does not change what is verified. Reading: nothing is reconstructed for the unprotected header; WIT-011 checks the flag.
14. **A non-empty pool feature set.** CIP-151, 2. Feature Set: "For now this should be an empty array when registering a stake pool". Reading: a non-empty one is valid (R9, PAY-012).
15. **The nonce sequence.** CIP-88, 4. Nonce: "at least one greater than the previously registered value"; CIP-88, Registration Payload Object, Fields: "Only the highest observed nonce value should be honored". Neither says previous to what (any registration or a valid one, of this scope or any), whether an equal nonce is accepted, whether version 1 and version 2 share a sequence, or what orders registrations. Reading: R6 (NON-001, STA-001, STA-002, STA-004).
16. **A later registration without a Calidus key.** CIP-151, 7. Calidus Key: "The active Calidus Key for the registered entity should be the highest nonce value valid registration." Read literally, a later valid registration without key 7 leaves no active key. Reading: the key carries forward (D5, STA-006).
17. **Calidus revocation and id.** CIP-151, 7. Calidus Key, revokes with the all-zero key. Its Bech32 Encoding section defines key type `1010` (stake pool) only, so no id exists for a native-script scope's key. Its Binary format diagram labels the data after the header "key", while its Stake Pool Calidus Key Example encodes the blake2b-224 hash of the key. Its text says "There are currently 1 types of credentials defined" while its table lists two. Reading: the id is the bech32 encoding of `0xa1` followed by blake2b-224 of the key, for the stake-pool scope only, and none for the zero key (STA-007, STA-008). The CIP's example id reproduces under this reading.
18. **The Calidus key's type.** CIP-151, Registration Payload Object, Fields, types key 7 as String; 7. Calidus Key says "byte-array (hex-encoded)"; the v2 CDDL, `calidus-key`, says `bytes .size (32)`, as the v2 example does. Reading: a 32-byte byte string (R7, PAY-007). Mainnet transaction `83be42d1b3422c55860dc1d9861406410d40906f9612151b51f1b6fce805390f` carries a 64-byte key 7.
19. **A 28-byte key in CIP-88's witness example.** CIP-88, Registration Witness Array, Example: the second witness's public key is 28 bytes and its signature is a placeholder. Both CDDLs require 32 bytes. Reading: 32 (WIT-004). Preprod transaction `5758ce273f2819e1b42753998c857a62c9bb3ab9a3f5d40a3ec2c31fb5f19b7d` carries a 28-byte witness key.
20. **Time locks.** Neither CIP nor either master CDDL mentions time locks. CIP-88, Registration Witness Array, (Native Scripts), asks for "enough signatures to meet the criteria of the script". CIP-88, Motivation, Example 1, presents CIP-88 as a decentralized alternative to the Cardano Token Registry. Reading: D8, with D7 refusing a script that needs no signature (AUT-002, AUT-003).
21. **How a script's criteria count keys.** "Enough signatures to meet the criteria of the script" does not say how a threshold counts a key hash that appears at two positions, or whether one key in two witnesses counts twice. Reading: a threshold counts satisfied positions, as the ledger does, and the key set is a set (R5; "Evaluation").
22. **Duplicate map keys.** Neither CIP says. RFC 8949, section 3.1, says a map with duplicate keys is not valid, and section 5.6 requires a protocol to say what a receiver does with one. Reading: a duplicate key in a map the core reads is invalid (R8, DEC-003); one inside the value of key 5 or key 6 makes that content non-conforming, and it is dropped (D2; PAY-009, PAY-010); one inside the value of an unknown key is ignored with that key. In version 2 a duplicate integer key anywhere in the payload also breaks the key order (PAY-004).
23. **The URI scheme's length.** The v2 CDDL, `uri.scheme`, is `text .size (5..64)`; the URI schema's first item has `minLength` 4. Reading: the CDDL (PAY-009). Preprod transaction `5d17cbffa250d968188f42e59fa64c65bb6df1d0196881d5b45982f702a1291d` carries an empty text string at key 5, and mainnet and preprod carry empty arrays there; PAY-009 drops each.
24. **CDDL defects.** The v1 CDDL writes arrays with map braces (`token-asset`, `uri`, `token-scope`, `validation-details`, `witness`) and omits commas after `? 68 : cip68-details` and `1 : token-scope`. Both master CDDLs end with `metadata = { 867 : uint => cip88-registration }`, which is not valid CDDL. Reading: shapes are read from the v2 CDDL, for version 1 as well, and label 867 holds one `cip88-registration`.
25. **Key 5 in CIP-151.** CIP-151's field table omits key 5, while its text has a section 5. Data Oracle URI ("not currently used for stake pool operator registrations"). Reading: key 5 is defined in version 2 for both scopes and handled by PAY-009.
26. **The script hash and the threshold type.** CIP-29, Specification, CBOR, calls the script hash "a Blake2b-192 digest"; a policy id is 28 bytes (v2 CDDL, `policy-id`), a 224-bit digest. CIP-29's CDDL annex types the `atLeast` threshold as `uint`; `conway.cddl:402` types it `int64`, with the note "Allegra switched to int64 for script_n_of_k thresholds". Reading: blake2b-224 and `int64` (SCP-006, SCP-007).
27. **Payload key 0.** CIP-88, Specification: "the 0 (zero) index of all specification documents is reserved for an optional integer version identifier". The CDDL rule `scope-details` defines no key 0. Reading: payload key 0 is an unknown key and ignored (PAY-008).
28. **Ed25519 verification.** Neither CIP nor CIP-8 says which Ed25519 verification rule applies to non-canonical encodings or small-order points. Reading: RFC 8032, section 5.1.7, with no case depending on the difference ("The signed message").
29. **CIP details.** CIP-88, 6. CIP-Specific Information: details "may be added" for CIPs in the feature set; nothing says what happens to details for a CIP the feature set does not list. The detail extensions also conflict among themselves (CIP-27 keys 1 and 2 against 0 and 1; the CIP-26 beacon at key 7 against key 8; CIP-86 bytes against text). Reading: deferred (R10).
30. **A negative nonce.** CIP-88 and CIP-151, 4. Nonce: the nonce "should be an unsigned integer value"; both master CDDLs, `scope-details`, write `4 : uint`. Neither says what a validator does with a negative one. Three mainnet pool registrations carry a nonce encoded as a CBOR negative integer: `f2e74a68682d34fee79de612e3ca9206a1939372a8387b1fcab3b4a2002757b8` and `fb0b255e62a7e3d2474f5783923680341036bcc9a0e06eb5507762889b169773`, both with -5804080 and for the same pool, and `81f11084d84777f8ad55b2004d40174e9b18bf4603f5d28a49c579fb2d02a3b0`, with -5802882. On 2026-12-04 Sentinel and Koios honor `fb0b255e...` and `81f11084...`: Koios's `pool_calidus_keys` serves each as its pool's current Calidus registration. Reading: invalid with `NONCE_NOT_UINT` (D11, PAY-006).
