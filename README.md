# CanIUseCardano

Conformance cases for Cardano tooling, held as data that any language can assert against. The first feature group covers CIP-88 and CIP-151 on-chain registration certificates (transaction metadata label 867).

## CIP-88 and CIP-151

The cases test two roles:

- Validators (indexers, explorers, APIs): given a label-867 metadatum and the scope's prior state, return `valid`, `invalid` or `unsupported`, the reason code, and the record the registration establishes.
- Producers (wallets, signing tools, registration builders): build registrations that the rules judge valid and that carry what was asked for. Producer cases are not written yet.

| Path | Contents |
|---|---|
| `spec/cip88/rules.md` | The rules, each citing its CIP section or a dated decision; the evaluation order that fixes the reason code; where the CIP text is unclear and the reading taken |
| `spec/cip88/rules.json` | The same rules as data |
| `spec/cip88/case-format.md` | Case, index, feature row and result shapes, and the contract a subject's adapter implements |
| `spec/cip88/conformance.md` | Conformance levels and what a subject must pass to claim each |
| `cases/cip88/` | 631 cases: 223 generated (207 single registrations and 16 sequences) and 408 chain cases built from registrations observed on mainnet and preprod |
| `features/` | Feature rows |
| `chain-evidence/cip88/` | The label-867 transactions observed on mainnet and preprod (`mainnet.json`, `preprod.json`), and node-acceptance evidence for encoding variants (`encodings.json`). No observed transaction uses a variant, so the cases that use one are pending |
| `reference/cip88/` | The TypeScript reference validator |
| `generators/cip88/` | The generator that writes `cases/` and `features/`, and the importer that collected the chain evidence |
| `reference/cip88-py/` | An independent Python checker, written from the spec documents alone |
| `runner/cip88/` | The runner that drives a subject's adapter through the cases and writes its result |
| `adapters/` | One adapter per subject tested; see `adapters/README.md` |
| `results/` | One result file per subject version and path |

Cases are generated and never edited by hand. The TypeScript reference used by the generator and the Python checker were written separately from the spec documents, and they agree on every case. CI fails if a case differs from what the generator writes, or if the two implementations disagree.

Test keys are derived from labels as `rules.md` defines, so the cases hold no secret key material and reproduce byte for byte in any language. Do not use these keys for anything else.

## Run

Node 20 or later; the Python checker needs Python 3.12 and `cryptography`.

```
npm ci
npm run verify
npm run cases:build
python3 -I reference/cip88-py/check.py cases/cip88
python3 -I -m unittest discover -s reference/cip88-py/tests
```

`verify` runs the type check, lint, unit tests and a check that the cases on disk match the generator. `cases:build` regenerates `cases/` and `features/`.

To test a subject, run its adapter through the runner:

```
npm run results:cip88 -- --adapter adapters/<subject> --version <version>
```

`adapters/README.md` describes the options and how to regenerate each result.

## Licenses

Code is licensed under Apache-2.0 (`LICENSE`). Documents, cases, feature rows and results (`spec/`, `cases/`, `features/`, `chain-evidence/`, `results/`) are licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). `test/cip88/fixtures/CIP88_Master_v2.example.json` is from [cardano-foundation/CIPs](https://github.com/cardano-foundation/CIPs/tree/master/CIP-0088), CC BY 4.0.
