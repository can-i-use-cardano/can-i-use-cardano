/**
 * Collects label-867 transactions into chain-evidence/cip88/<network>.json and
 * records the encoding variants they show in encodings.json (case-format.md,
 * "Observations"). The evidence is collected once and committed; this script
 * is the record of how, and the generator never runs it.
 *
 *   npx tsx generators/cip88/import-chain.ts <fixture.json> <txcbor.json> [<fixture.json> <txcbor.json> ...]
 *
 * A fixture is `{ network, cutoff_block_height, collected_on, sources, txs }`
 * with each tx carrying `hash`, `block_height`, `slot`, `block_index` and
 * `metadatum_cbor_hex` (the `bytes` column of cardano-db-sync's `tx_metadata`
 * for label 867). A txcbor file maps each transaction hash to its full CBOR in
 * hex. The metadatum is located in the full transaction CBOR; the db-sync bytes
 * are only a cross-check. Nothing is written unless every transaction passes.
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { toHex, fromHex } from '../../reference/cip88/crypto.js';
import { encodingVariants, locateMetadatum, type EvidenceFile, type Observation } from './chain-evidence.js';
import { VARIANT_ORDER } from './cbor-writer.js';

const ROOT = new URL('../../', import.meta.url).pathname;
/** What a metadata map holding only label 867 starts with: a1 19 0363. */
const DBSYNC_PREFIX = 'a1190363';

interface Fixture {
  network: string;
  cutoff_block_height: number;
  collected_on: string;
  sources: Record<string, string>;
  txs: { hash: string; block_height: number; slot: number; block_index: number; metadatum_cbor_hex: string }[];
}

function readJson<T>(path: string): T {
  return JSON.parse(readFileSync(path, 'utf8')) as T;
}

function write(path: string, value: unknown): void {
  writeFileSync(path, `${JSON.stringify(value, null, 2)}\n`);
}

function importNetwork(fixturePath: string, txcborPath: string, failures: string[]): EvidenceFile {
  const fixture = readJson<Fixture>(fixturePath);
  const txcbor = readJson<Record<string, string>>(txcborPath);
  const source = fixture.sources.tx_cbor;
  if (source === undefined) throw new Error(`${fixturePath}: sources.tx_cbor is missing`);
  const observations: Observation[] = [];
  for (const tx of fixture.txs) {
    try {
      const txHex = txcbor[tx.hash];
      if (txHex === undefined) throw new Error('no transaction CBOR');
      const located = locateMetadatum(fromHex(txHex));
      const metadatumHex = toHex(located.metadatum);
      if (!tx.metadatum_cbor_hex.startsWith(DBSYNC_PREFIX)) throw new Error('db-sync bytes do not start with a1190363');
      if (tx.metadatum_cbor_hex.slice(DBSYNC_PREFIX.length) !== metadatumHex) {
        throw new Error('the located metadatum differs from the value inside the db-sync bytes');
      }
      observations.push({
        network: fixture.network,
        txHash: tx.hash,
        blockHeight: tx.block_height,
        blockIndex: tx.block_index,
        slot: tx.slot,
        metadatumHex,
        bytesFrom: 'transaction',
        source,
        collectedOn: fixture.collected_on,
        accepted: true,
        nodeError: null,
      });
    } catch (e) {
      failures.push(`${fixture.network} ${tx.hash}: ${(e as Error).message}`);
    }
  }
  observations.sort((a, b) => a.blockHeight - b.blockHeight || a.blockIndex - b.blockIndex);
  return { formatVersion: 1, network: fixture.network, cutoffBlockHeight: fixture.cutoff_block_height, observations };
}

function main(args: string[]): number {
  if (args.length === 0 || args.length % 2 !== 0) {
    process.stderr.write('usage: import-chain.ts <fixture.json> <txcbor.json> [<fixture.json> <txcbor.json> ...]\n');
    return 2;
  }
  const failures: string[] = [];
  const files: EvidenceFile[] = [];
  for (let i = 0; i < args.length; i += 2) files.push(importNetwork(args[i] as string, args[i + 1] as string, failures));
  if (failures.length > 0) {
    process.stderr.write(`${failures.join('\n')}\n${failures.length} transaction(s) failed; nothing written\n`);
    return 1;
  }
  const dir = join(ROOT, 'chain-evidence/cip88');
  const variants: Record<string, { network: string; txHash: string }[]> = Object.fromEntries(VARIANT_ORDER.map((v) => [v, []]));
  for (const file of files.sort((a, b) => (a.network < b.network ? -1 : 1))) {
    write(join(dir, `${file.network}.json`), file);
    for (const o of file.observations) {
      for (const v of encodingVariants(fromHex(o.metadatumHex))) {
        (variants[v] as { network: string; txHash: string }[]).push({ network: o.network, txHash: o.txHash });
      }
    }
  }
  for (const list of Object.values(variants)) {
    list.sort((a, b) => (a.network !== b.network ? (a.network < b.network ? -1 : 1) : a.txHash < b.txHash ? -1 : a.txHash > b.txHash ? 1 : 0));
  }
  write(join(dir, 'encodings.json'), { formatVersion: 1, variants });
  process.stdout.write(`wrote ${files.map((f) => `${f.network} (${f.observations.length})`).join(', ')}\n`);
  return 0;
}

process.exitCode = main(process.argv.slice(2));
