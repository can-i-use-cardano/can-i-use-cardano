# Adapters

An adapter drives one subject through the CIP-88 cases. It lives in `adapters/<subject>/`, declares what its subject reports in `adapter.json`, and answers one request per case on standard input and output. The contract, the manifest fields and the reason map are defined in `spec/cip88/case-format.md`, "Adapters"; what a result can claim is in `spec/cip88/conformance.md`.

| Adapter | Subject |
|---|---|
| `reference/` | The reference validator in `reference/cip88/`. It reports native reason codes, the whole record and the whole state, so every case must pass. The unit tests run it over the corpus; no result file is written for it. |
| `sentinel/` | [VeriGlyph Sentinel](https://github.com/VeriGlyph/Sentinel), a label-867 indexer, at the commit in `sentinel/subject.env`. See `sentinel/README.md`. |

## Running an adapter

The runner reads `cases/cip88/index.json`, checks the case files against its digest, runs the adapter once per validator case, and scores each answer against the case's `expect`:

```
npm run results:cip88 -- --adapter adapters/<subject> --version <version>
```

It writes `results/<subject>/<version>.json`, or `<version>-<path>.json` for a manifest whose `path` is not `default`, and prints the count of each status and the claims the run supports.

| Option | Effect |
|---|---|
| `--case <id>` | Runs only that case, prints its result and writes nothing. Repeat it for several cases. A partial run supports no claim. |
| `--jobs <n>` | The number of adapter processes run at once; the default is up to 8. |
| `--channel <name>` | The release channel recorded in the result; `current` by default. |
| `--install-error <file>` | Writes an `untested` result carrying the file's content verbatim as `installError`, without running the adapter. |
| `--out <file>` | Writes the result somewhere else. |

The runner refuses to run when `reference/cip88/` is not the tree the index names, because the result would then name a reference that did not judge the cases. Regenerate the cases first.

## Regenerating a result

A subject that needs installing has a script that installs it and writes its result. For Sentinel:

```
bash adapters/sentinel/result.sh
```

It fetches and builds the commit in `adapters/sentinel/subject.env` into `adapters/sentinel/subject/`, which git ignores, and writes `results/sentinel/<commit>.json`. If installation fails, the result is written as `untested` with the install output. To test another commit, change `SENTINEL_COMMIT` in `subject.env` and run the script again.
