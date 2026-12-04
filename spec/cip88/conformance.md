# Conformance

What a validator or a producer of CIP-88 and CIP-151 registrations has to do to claim conformance, and how the corpus is kept honest. The rules are in [rules.md](rules.md) and the case and result shapes in [case-format.md](case-format.md).

## Subjects

A **validator** reads label-867 registrations and says which are honored: Sentinel, Koios, Blockfrost, pg_cardano, explorers and Ekklesia are validators. A **producer** builds and signs registrations: Nexus, cardano-signer, CNTools, the SPO scripts and wallets are producers. A subject that does both has one adapter for each role, and each role is claimed separately.

The two roles answer different questions and fail for different reasons. A validator that honors an invalid registration publishes a claim nobody authorized, such as a Calidus key for a pool signed by a key that is not the pool's. A producer that builds an invalid registration leaves its user with a registration no correct validator honors.

## Validator levels

| Level | Claim | Holds when |
|---|---|---|
| L1 | Honored or not | For every step of every `validate`, `sequence` and `chain` case, the subject honors the registration exactly when the expected outcome is `valid`. |
| L2 | Exact verdict | L1 holds, and for every step the subject's outcome (`valid`, `invalid` or `unsupported`) and reason code equal the expected ones, and for a `valid` step its record equals the expected record. |
| L3 | State | L1 holds, and for every `sequence` and `chain` case the subject's final state equals the expected final state: each scope's highest nonce, active registration, and Calidus status, key and id. |

L2 includes L1. L3 includes L1 but not L2: a subject that reports no reason codes can still hold L3, and a service whose purpose is to serve the current Calidus key of each pool is judged on L3.

An `error` outcome, where the subject raised an error or returned no verdict, counts as not honored for L1 and as a mismatch for L2. A subject that fails on every invalid registration therefore holds L1 on those cases and fails L2 on them.

A reason code is compared only as a code. A subject's own text is kept verbatim in the result and never compared.

## Producer levels

| Level | Claim | Holds when |
|---|---|---|
| P1 | Valid and meant | For every `produce` case: in a `build` case, the reference judges the producer's metadatum `valid` against `fixture.priorState`, and its record equals `expect.record`; in a `refuse` case, the producer refuses. |
| P2 | Valid as embedded | P1 holds, and for every `produce` case whose output is `transaction`, the metadatum located in the transaction meets P1's checks and the body's auxiliary data hash equals blake2b-256 of the auxiliary data as the transaction carries it. |

In a transaction case P1's checks run over the metadatum the transaction carries, never a copy the producer reports beside it. The signatures are verified over those bytes, so a wallet or tool that re-encodes the metadata after it was signed fails there even when its separate output was correct.

A producer's `error` outcome, where it failed without building, counts as not building: in a `build` case it fails P1 as a refusal does, and in a `refuse` case it meets P1's expectation. Its text is kept verbatim and never compared.

A record that matches is what makes P1 more than validity. A registration can be valid and still register something other than what was asked: another feature set, another nonce, a Calidus key the intent did not give, or a part the validator ignores or drops.

## What counts

A claim covers every case in the corpus at the case format version it names, except pending cases (case-format.md, "The index"). A pending case is run and its result recorded, but it counts toward no level.

A subject that cannot take raw bytes, because it reads only from a chain, is run on `chain` cases only. Generated cases reach it once they are published on preprod and recorded as observations.

Encoding choices that are valid either way, such as the order of a registration's keys or indefinite lengths, are recorded as properties of a producer's result and never scored.

## Partial claims

An adapter declares what its subject reports (case-format.md, "The manifest"). A subject that reports less can still claim a level, provided the claim says exactly what was left out. The phrases are fixed:

| Declaration | Claim wording |
|---|---|
| `reports.reasonCode` is `mapped` | "L2, reason codes mapped" |
| `reports.reasonCode` is `none` | L2 cannot be claimed |
| `reports.record` lists fewer than all record fields | "L2, record fields" followed by the fields listed |
| `reports.state` lists fewer than all state fields | "L3, state fields" followed by the fields listed |
| `reports.priorState` is `none` | Any level, followed by "without prior state"; `validate` cases with a prior state are `untested` |
| The subject runs on `chain` cases only | Any level, followed by "chain cases only" |
| `reports.output` lacks `transaction` | P1 only |

Every field the subject reports is compared. A field it does not report is not compared, and the claim names the fields that were. A result that leaves cases out without saying so supports no claim: a subject that reports only the scope and nonce of a valid registration finds everything it looks for, passes, and has never been asked about the Calidus key or the reports of dropped parts.

Any `untested` case not explained by a declaration in the manifest prevents every claim the case would count toward.

## Support values

The site shows a support value for each subject version, path and feature row, computed from the case results of that feature. The values follow caniuse's `y`, `a`, `n` and `u`, with `#n` note references, and add two of this repository's own: `w` for a wrong answer and `o` for support only behind a non-default option.

| Value | When |
|---|---|
| `y` | Every case passes |
| `w #n` | At least one case is `verdict`, `reference` or `bytes`: the subject gave a wrong answer, honoring what should not be honored, refusing what should be, or producing something not valid or not meant |
| `a #n` | No case is `w`, at least one passes, and others are `exact`, `state`, `refused`, `unsupported`, `adapter-written` or `untested`; the notes name each case that does not pass, with its status and, for `untested`, the reason |
| `n` | No case passes, none is `w`, and at least one is not `untested` |
| `o #n` | Cases pass only on a path with a non-default option, named in the note |
| `u` | Every case is `untested`, with the reason |

A mix of passing and `untested` cases is `a`, never `y`.

## Keeping the corpus honest

Three rules carry over unchanged from arachne (`github.com/Crypto2099/arachne`): cases are generated and never edited by hand (`spec/04-vector-format.md` there); results are observations from running a released version and never typed (`compat/README.md` there); and an observation from a chain is never fabricated and never regenerated (`spec/05-conformance.md` there, "A rebuild never regenerates `onchain`" and "An observation is never fabricated").

### Cases are generated, never edited by hand

The generator writes every case file and the index. The corpus check runs the generator and compares its output with the committed files byte for byte, so a hand edit fails the next check. A wrong case is corrected in the generator, the reference or the rules, and then regenerated.

### Every case is evidence about one rule

- **Base cases** are valid registrations, at least one for each combination the rules define: version 1 with a native-script scope and method 0; version 2 with a native-script scope and method 0 or method 2; version 2 with a stake-pool scope and method 0 or method 2. The generator checks that the reference judges every base case `valid`. A valid variant that no `permitted` or `ignored` rule singles out, such as a repeated feature-set value or a nested native script, is written as a further base case.
- **Mutation cases** each make one change to a base case. The generator signs every witness again after the change, over the messages the changed registration defines, unless the target rule is SIG-002. It then checks that the reference's verdict names the target: the target's reason code for an `invalid` or `unsupported` rule; `valid` with the target's report under `ignored` or `dropped` for an `ignored` rule; `valid` for a `permitted` rule.

"Each unhappy case violates exactly one rule" is guaranteed in this sense: the base is valid, and the first rule that fails, in the evaluation order of rules.md, is the target. A later rule may fail as well. L2 requires that order, so a later failure never changes the expected reason code, and a subject that reports the later rule's code fails L2 on the case.
- **Sequence cases** start from an empty state and exercise NON-001 and the state rules, STA-001 to STA-008.

Every rule whose outcome is `invalid`, `unsupported`, `ignored` or `permitted` has at least one case that targets it, and every `derive` rule is exercised by at least one sequence case. The corpus check fails when a rule has none.

A case whose expectation depends on the undecided part of an open question in `rules.json` is written with the reading rules.md applies until the question is decided, and marked pending in the index (case-format.md, "The index"). No question is open in `rulesVersion` 1.

### Two implementations agree before a case is committed

The reference, in `reference/cip88/`, is written in TypeScript and is the one the generator uses. It shares no code with any subject: not with Sentinel, Nexus, the Ekklesia helpers, nor any library a subject uses to validate registrations.

The checker, in `reference/cip88-py/`, is written in Python from these four documents alone, using the standard library's `hashlib` for BLAKE2b, the `cryptography` package for Ed25519, and its own CBOR decoder, which keeps byte spans.

For every case, both compute the expectation independently: outcome, reason code, record, and final state. A case is committed only when both agree with the case file. When they disagree, the rule text or one of the implementations is wrong, and that is what gets fixed. When the rule text allowed two readings, it is corrected, `rulesVersion` in `rules.json` increases, and the cases are regenerated. Editing the case to match one implementation is never the fix.

### Rule changes

A rule changes only by an owner decision, recorded with its date in rules.md. Each change increases `rulesVersion`, and each result records the `rulesVersion` it ran against. A rule's id and reason code are never reused for a different meaning: a rule that is withdrawn keeps its id and code, marked as withdrawn. When an open question is decided, the decision is recorded with its date, the pending cases that depend on it are regenerated under the decision as ordinary cases, and the question's id is never reused.

### Chain evidence

An observation records what a chain carries: a transaction, its position, and the bytes of its label-867 metadatum. It is copied into `chain-evidence/cip88/` and into the `onchain` array of the cases built from it, carried forward by transaction id on every rebuild, and never regenerated. Replacing one means collecting it again.

The ledger carries a label-867 metadatum without judging it, so no node gives a verdict on a registration. A `chain` case's expectation is the reference's judgment under these rules, and it is regenerated whenever the rules or the reference change. When a subject and the reference disagree on chain data, the disagreement is either a finding about the subject or a defect in the rules, and the owner decides which. It is never settled by editing the case.

A node does judge encodings. A case that uses an encoding variant (case-format.md, "Derivation") is pending until `chain-evidence/cip88/encodings.json` records a node accepting label-867 metadata in that variant. If a node refuses the variant, the variant cannot reach a chain, the refusal is kept as an observation, and the cases that use it are withdrawn.

An observation is never written by hand.

## Versioning

| File | Version field | Current |
|---|---|---|
| A case, the index, a feature row, a result, a manifest, a reason map, a chain-evidence file, `encodings.json` | `formatVersion` | 1 |
| `rules.json` | `formatVersion` for its shape, `rulesVersion` for its rules | 1 and 1 |
| The adapter contracts | `contract` | `cip88-validator/1`, `cip88-producer/1` |

A reader that meets a version it does not know refuses it rather than reading around the difference, because an unknown version may have moved a field the reader would otherwise silently default. A result records the corpus digest and the rules version it ran against, so it can be read against exactly the cases and rules that produced it.

## The checks

Three checks run before a change to the corpus is merged:

1. **The corpus check.** Regenerate every case, the index and the feature rows and compare them byte for byte with the committed files; a missing index, case file or feature row fails the check; check that every case's `fixture.keys` derive as rules.md, "Test keys", says; check that every rule has a case; check the index digest.
2. **The agreement check.** Run the reference and the checker over every case and compare both with the case files.
3. **The rules check.** Compare `rules.json` with rules.md: the same ids, statements, outcomes, reason codes, decisions, readings and open questions.

A subject run is separate. It runs each adapter over the corpus and writes one result file per subject version and path. A version with no result file has not been run yet. A version that cannot be installed still gets a result file, `untested`, with the install error verbatim.

A failing corpus check after a change to the generator or the rules is expected. It is fixed by regenerating and reviewing the difference, never by editing a case.
