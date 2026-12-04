/**
 * Reading label-867 metadata out of a transaction and out of the evidence
 * files (case-format.md, "Observations" and "Locating the metadatum in a
 * transaction"). Every span is a span of the bytes as received; nothing is
 * re-encoded.
 */
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { blake2b256, bytesEqual, fromHex, toHex } from '../../reference/cip88/crypto.js';
import { decodeCbor, intKeyEntry, isInt, type ArrayItem, type Item, type MapItem } from '../../reference/cip88/cbor.js';
import { VARIANT_ORDER, type Variant } from './cbor-writer.js';

export const LABEL = 867n;

export interface Observation {
  network: string;
  txHash: string;
  blockHeight: number;
  blockIndex: number;
  slot: number;
  metadatumHex: string;
  bytesFrom: 'transaction' | 'db-sync';
  source: string;
  collectedOn: string;
  accepted: boolean;
  nodeError: string | null;
}

export interface EvidenceFile {
  formatVersion: 1;
  network: string;
  cutoffBlockHeight: number;
  observations: Observation[];
}

export interface Located {
  /** The span of the label-867 metadatum. */
  metadatum: Uint8Array;
  /** The span of the auxiliary data, as the transaction carries it. */
  auxiliaryData: Uint8Array;
  /** Body key 7, when the body has it. */
  auxiliaryDataHash: Uint8Array | null;
}

function slice(bytes: Uint8Array, item: Item): Uint8Array {
  return bytes.subarray(item.start, item.end);
}

/**
 * The four steps of "Locating the metadatum in a transaction". Throws when a
 * step does not apply or the auxiliary data hash in the body does not match.
 */
export function locateMetadatum(tx: Uint8Array): Located {
  const root = decodeCbor(tx);
  if (root.kind !== 'array' || root.items.length !== 4) throw new Error('the transaction is not a four-element array');
  const body = root.items[0] as Item;
  const aux = root.items[3] as Item;
  if (aux.kind !== 'map' && aux.kind !== 'array' && aux.kind !== 'tag') throw new Error('the transaction has no auxiliary data');
  let metadata: Item | undefined;
  if (aux.kind === 'map') {
    metadata = aux;
  } else if (aux.kind === 'array') {
    metadata = aux.items[0];
  } else {
    if (aux.tag !== 259n || aux.item.kind !== 'map') throw new Error('auxiliary data tagged other than 259 over a map');
    metadata = intKeyEntry(aux.item, 0n)?.value;
  }
  if (metadata === undefined || metadata.kind !== 'map') throw new Error('no metadata map in the auxiliary data');
  const matches = metadata.entries.filter((e) => isInt(e.key) && e.key.value === LABEL);
  if (matches.length !== 1) throw new Error(`${matches.length} entries for label 867`);
  const hashEntry = body.kind === 'map' ? intKeyEntry(body, 7n) : undefined;
  const hash = hashEntry !== undefined && hashEntry.value.kind === 'bytes' ? hashEntry.value.value : null;
  const auxBytes = slice(tx, aux);
  if (hash === null) throw new Error('the body has no auxiliary data hash');
  if (!bytesEqual(hash, blake2b256(auxBytes))) throw new Error('the auxiliary data hash does not match the auxiliary data bytes');
  return { metadatum: slice(tx, (matches[0] as { value: Item }).value), auxiliaryData: auxBytes, auxiliaryDataHash: hash };
}

/** Whether a head with additional information `ai` and argument `arg` is wider than it needs to be. */
function wide(ai: number, arg: bigint): boolean {
  if (ai === 24) return arg < 24n;
  if (ai === 25) return arg < 256n;
  if (ai === 26) return arg < 65536n;
  if (ai === 27) return arg < 4294967296n;
  return false;
}

/**
 * The encoding variants a metadatum uses ("Derivation"), detected on its
 * bytes: indefinite-length containers and strings, and any head of a
 * definite-length item, chunk or tag whose argument is wider than it needs.
 * Throws when the bytes are not one well-formed item.
 */
export function encodingVariants(bytes: Uint8Array): Variant[] {
  const used = new Set<Variant>();
  /** A frame is a container still open: items left, or null while indefinite. */
  const stack: { left: number | null }[] = [];
  let pos = 0;
  const need = (n: number): void => {
    if (pos + n > bytes.length) throw new Error('unexpected end of input');
  };
  const argument = (ai: number): bigint => {
    if (ai < 24) return BigInt(ai);
    const width = ai === 24 ? 1 : ai === 25 ? 2 : ai === 26 ? 4 : 8;
    need(width);
    let v = 0n;
    for (let i = 0; i < width; i++) v = (v << 8n) | BigInt(bytes[pos + i] as number);
    pos += width;
    return v;
  };
  /** An item has ended: close every definite container it was the last item of. */
  const complete = (): void => {
    for (;;) {
      const top = stack[stack.length - 1];
      if (top === undefined || top.left === null) return;
      top.left -= 1;
      if (top.left > 0) return;
      stack.pop();
    }
  };
  let done = false;
  while (!done) {
    need(1);
    const ib = bytes[pos++] as number;
    const major = ib >> 5;
    const ai = ib & 31;
    if (ai >= 28 && ai < 31) throw new Error('reserved additional information');
    if (ai === 31) {
      if (major === 7) {
        const top = stack.pop();
        if (top === undefined || top.left !== null) throw new Error('unexpected break');
        complete();
      } else if (major === 2 || major === 3) {
        used.add(major === 2 ? 'chunked-byte-string' : 'chunked-text-string');
        for (;;) {
          need(1);
          const cb = bytes[pos++] as number;
          if (cb === 0xff) break;
          const cai = cb & 31;
          if (cb >> 5 !== major || cai >= 28) throw new Error('bad string chunk');
          const len = argument(cai);
          if (wide(cai, len)) used.add('non-shortest-head');
          need(Number(len));
          pos += Number(len);
        }
        complete();
      } else if (major === 4 || major === 5) {
        used.add(major === 4 ? 'indefinite-length-array' : 'indefinite-length-map');
        stack.push({ left: null });
      } else {
        throw new Error('indefinite length on a major type that has none');
      }
    } else if (major === 7) {
      argument(ai);
      complete();
    } else {
      const arg = argument(ai);
      if (wide(ai, arg)) used.add('non-shortest-head');
      if (major === 0 || major === 1) {
        complete();
      } else if (major === 2 || major === 3) {
        need(Number(arg));
        pos += Number(arg);
        complete();
      } else if (major === 6) {
        stack.push({ left: 1 });
      } else if (arg === 0n) {
        complete();
      } else {
        stack.push({ left: Number(major === 4 ? arg : arg * 2n) });
      }
    }
    done = stack.length === 0;
  }
  if (pos !== bytes.length) throw new Error('bytes after the data item');
  return VARIANT_ORDER.filter((v) => used.has(v));
}

/** The scope (type, id) a metadatum belongs to ("chain"): nothing else is looked at. */
export function scopeOf(metadatum: Uint8Array): { type: bigint; id: string } | null {
  let root: Item;
  try {
    root = decodeCbor(metadatum);
  } catch {
    return null;
  }
  if (root.kind !== 'map') return null;
  const payload = intKeyEntry(root, 1n)?.value;
  if (payload === undefined || payload.kind !== 'map') return null;
  const scope = intKeyEntry(payload as MapItem, 1n)?.value;
  if (scope === undefined || scope.kind !== 'array') return null;
  const [t, id] = (scope as ArrayItem).items;
  if (t === undefined || id === undefined || t.kind !== 'uint' || id.kind !== 'bytes' || id.value.length !== 28) return null;
  return { type: t.value, id: toHex(id.value) };
}

/** Every evidence file under chain-evidence/cip88/, by network name. */
export function readEvidence(root: string): EvidenceFile[] {
  const dir = join(root, 'chain-evidence/cip88');
  if (!existsSync(dir)) return [];
  const out: EvidenceFile[] = [];
  for (const name of readdirSync(dir).sort()) {
    if (!name.endsWith('.json') || name === 'encodings.json') continue;
    const path = join(dir, name);
    const doc = JSON.parse(readFileSync(path, 'utf8')) as EvidenceFile;
    if (doc.formatVersion !== 1) throw new Error(`${path}: unknown formatVersion ${String(doc.formatVersion)}`);
    if (`${doc.network}.json` !== name) throw new Error(`${path}: network is ${doc.network}`);
    for (const o of doc.observations) {
      if (o.network !== doc.network) throw new Error(`${path}: observation ${o.txHash} is of ${o.network}`);
      fromHex(o.metadatumHex);
    }
    out.push(doc);
  }
  return out;
}
