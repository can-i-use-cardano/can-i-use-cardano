# Sentinel adapter

Drives [VeriGlyph Sentinel](https://github.com/VeriGlyph/Sentinel), an indexer that validates label-867 registrations, at the commit named in `subject.env`. Sentinel has no releases or tags, so its results name the commit as the version. Nothing from Sentinel is committed here: `install.sh` fetches the commit from GitHub into `subject/`, which git ignores, and builds it with Sentinel's own `npm run build`.

```
bash adapters/sentinel/result.sh
```

installs Sentinel and writes `results/sentinel/<commit>.json`. A full run takes seconds.

## How a case reaches Sentinel

Sentinel reads registrations only through Blockfrost, which serves transaction metadata as the JSON that cardano-db-sync stores, not as CBOR. The adapter sends each case's steps along that path:

1. Each step's metadatum is rendered as db-sync's `tx_metadata.json` (`metadatum-json.ts`).
2. A stub of Blockfrost (`blockfrost-stub.ts`) takes the place of `fetch` and lists the rendered steps, prior steps first, in chain order.
3. Sentinel's own `BlockfrostProvider` pulls the pages, and `ingestProviderEvents` judges the events into a new `InMemoryCertificateStore`. The loop is the one in Sentinel's `src/index.ts`: a full page moves the cursor to the next page, and a partial page is the chain tip, where the run ends.
4. The adapter reads back what the store holds, as Sentinel's API serves it.

Sentinel's code runs unmodified from its build output in `subject/dist/`. The stub is the only part replaced.

## The Blockfrost stub

| Request | Answer |
|---|---|
| `GET /metadata/txs/labels/867?order=asc&page=P&count=C` | The steps that have a db-sync row, in pages, each `{"tx_hash": ..., "json_metadata": ...}`. `json_metadata` is the rendered JSON text, or `null` where db-sync stores NULL. |
| `GET /txs/{hash}` | The step's `hash`, `block_height`, `slot` and `index`. |
| `GET /scripts/{hash}/json` | 404. Sentinel reads a `script` field from this response, but Blockfrost's API returns the script under `json`, so against Blockfrost the lookup gives Sentinel nothing for any policy. The 404 gives it the same. |
| Anything else, or a request without the `project_id` header | 500. The adapter then exits with an error, so the case is `untested` rather than scored. |

A step taken from the chain keeps its transaction id. A generated step has none, and gets the SHA-256 of `cip88-conformance-step:<blockHeight>:<blockIndex>`, which is unique within a case.

The stub sends db-sync's JSON text as it is. A server that parses it and writes it out again gives Sentinel's `JSON.parse` the same values in the same property order, with one exception: nesting deeper than `JSON.stringify` can write. That affects `cip88/base/v1-native-deepest-nesting`, which such a server could not send at all.

## The db-sync rendering

Which bytes a transaction can carry as metadata is decided by the ledger's `decodeMetadatum` (cardano-ledger, `libs/cardano-ledger-core/src/Cardano/Ledger/Metadata.hs`): integers in a CBOR head with no bignum tags, byte and text strings of at most 64 bytes, arrays and maps of definite or indefinite length, and duplicate map keys kept. Tags, floats and simple values are not metadata.

db-sync 13.7.2.1 and 13.7.3.0 render metadata the same way (cardano-db-sync, `metadataValueToJsonNoSchema` in `cardano-db-sync/src/Cardano/DbSync/Era/Shelley/Generic/Metadata.hs`):

- an integer is a JSON number with all its digits, a byte string is `"0x"` followed by lowercase hex, and a text string is itself;
- a map key becomes a string: an integer's decimal digits, `"0x"` hex for bytes, the text itself, or the compact JSON text of an array or map key;
- the JSON is written by aeson, which sorts keys and keeps the last of duplicate keys.

`mkDbTxMetadata` (`Era/Universal/Insert/Tx.hs`) stores NULL in place of any JSON whose text contains `\u000` (`safeDecodeToJson` in `Era/Util.hs`), because PostgreSQL's `jsonb` rejects `\u0000`. That covers a text string holding a control character from U+0000 to U+000F other than tab, newline and carriage return, and a text string holding a backslash followed by `u000`.

The column is `jsonb`, which keeps the last of duplicate keys and orders keys by length, then bytewise (checked against PostgreSQL 17.2). A JavaScript client then sees `JSON.parse`'s property order, which puts integer-like keys first in ascending order.

`metadatum-json.ts` reproduces db-sync's `json` for every one of the 457 label-867 transactions on mainnet and preprod in `fixtures/dbsync-metadata.json`. The pairs of db-sync `bytes` and `json` come from Sentinel's registration corpus at the commit tested ([mainnet](https://github.com/VeriGlyph/Sentinel/blob/38277a4f7dcb692c83ea64b5da0d66bc3f374e2e/tests/fixtures/registrations/mainnet.json), [preprod](https://github.com/VeriGlyph/Sentinel/blob/38277a4f7dcb692c83ea64b5da0d66bc3f374e2e/tests/fixtures/registrations/preprod.json)), collected from db-sync 13.7.3.0 and 13.7.2.1. `test/adapters/sentinel-metadatum-json.test.ts` checks every pair.

### What Sentinel cannot see

- Bytes the ledger refuses (a tag, a float, a simple value, a string over 64 bytes, invalid UTF-8, truncated or trailing bytes) cannot be in any transaction, so db-sync has no row and Sentinel never receives them. The step is reported as `error` with no detail, and the log says why.
- A metadatum that db-sync stores as NULL is listed with `json_metadata` null, and `BlockfrostProvider.pullSince` skips it. It is reported the same way.
- The JSON does not keep the difference between an integer key and the text of its digits, or between a byte string and text that reads `0x` followed by hex. Neither does it keep key order, duplicate keys, indefinite lengths, non-shortest integer heads, or, once parsed, the exact value of an integer beyond 2^53.

## Reading Sentinel's answer

- Sentinel's status `valid` and `invalid` are reported as they are. `unparsed` is reported as `unsupported`: Sentinel uses it for registrations it does not judge, which are an unsupported scope or method, a native script it cannot obtain, and a COSE witness that fails verification.
- `detail` is the record's `validationErrors`, joined by newlines. When there are none, it is the record's `parsedPayload.signatureErrors`, where Sentinel puts COSE and validation-method failures.
- `reasonCode` is what `reason-map.json` gives `detail`. Each entry matches the first line only, and only messages that name exactly one reason code are mapped. Messages that could stand for several codes are left unmapped: a missing `metadata[867]`, schema errors on payload keys 1, 5 and 6, an unavailable native script, an undefined validation method, a witness missing its key or signature or with a key or signature of the wrong length, a failed COSE signature, and the messages that no valid signature or no valid COSE signature was found.
- The record is read from the stored `parsedPayload`.
- When `ingestProviderEvents` throws, Sentinel's `src/index.ts` logs the error and polls the same page again, which throws again, so nothing after that registration is ever ingested. The adapter reports that step as `error`, with the exception's message as `detail`, and every later step as `error` with no detail.
- The final state holds, for each scope with a valid record, the record that `/certificates/latest` serves (`getLatestCertificate`): `highestNonce` is its nonce, `activeStep` is its step, and the Calidus status is `active` with its key when it carries key 7, and `none` otherwise.

## Declarations

| Field | Value | Why |
|---|---|---|
| `reports.reasonCode` | `mapped` | Sentinel returns messages, not reason codes. |
| `reports.record` | `version`, `scope`, `method`, `featureSet`, `nonce`, `oracleUri`, `cipDetails`, `calidus.key` | Sentinel derives no Calidus id, has no revocation, and does not report ignored or dropped parts. |
| `reports.state` | `highestNonce`, `activeStep`, `calidus.status`, `calidus.key` | Sentinel derives no Calidus id. |
| `reports.priorState` | `replay` | Sentinel's state comes only from the registrations it ingests, so prior steps are fed first along the same path. |

## Files

| File | Contents |
|---|---|
| `adapter.json`, `reason-map.json` | The manifest and the reason map. |
| `run.ts` | The adapter process: one request in, one response out, notes on standard error. |
| `drive.ts` | Loads Sentinel's build, runs its ingestion over a request's steps, and reads the store back. |
| `blockfrost-stub.ts` | The stub described above. |
| `metadatum-json.ts` | The ledger's metadatum decoding and db-sync's JSON rendering. |
| `subject.env` | The repository and commit tested. |
| `install.sh`, `result.sh` | Install Sentinel; install it and write its result. |
| `fixtures/dbsync-metadata.json` | The 457 pairs of db-sync `bytes` and `json`. |
