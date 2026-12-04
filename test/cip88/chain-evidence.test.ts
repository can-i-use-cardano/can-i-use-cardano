/**
 * The chain-evidence readers (case-format.md, "Locating the metadatum in a
 * transaction" and "Observations"), and the committed evidence files.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { blake2b256, fromHex, toHex } from '../../reference/cip88/crypto.js';
import { encodingVariants, locateMetadatum, readEvidence, scopeOf } from '../../generators/cip88/chain-evidence.js';
import { ROOT } from '../../generators/cip88/generate.js';

/** A transaction `[{7: hash}, {}, true, aux]` around the given auxiliary data hex. */
function transaction(auxHex: string, hash?: string): Uint8Array {
  const h = hash ?? toHex(blake2b256(fromHex(auxHex)));
  return fromHex(`84a1075820${h}a0f5${auxHex}`);
}

describe('encodingVariants', () => {
  it('finds none in a plain metadatum', () => {
    expect(encodingVariants(fromHex('a2000101820102'))).toEqual([]);
  });
  it('finds each variant', () => {
    expect(encodingVariants(fromHex('9f0102ff'))).toEqual(['indefinite-length-array']);
    expect(encodingVariants(fromHex('bf0001ff'))).toEqual(['indefinite-length-map']);
    expect(encodingVariants(fromHex('5f41aa41bbff'))).toEqual(['chunked-byte-string']);
    expect(encodingVariants(fromHex('7f61616162ff'))).toEqual(['chunked-text-string']);
    expect(encodingVariants(fromHex('1800'))).toEqual(['non-shortest-head']);
    expect(encodingVariants(fromHex('8200190001'))).toEqual(['non-shortest-head']);
    expect(encodingVariants(fromHex('5f5800ff'))).toEqual(['chunked-byte-string', 'non-shortest-head']);
  });
  it('does not look inside byte strings', () => {
    expect(encodingVariants(fromHex('429fff'))).toEqual([]);
  });
  it('refuses bytes that are not one item', () => {
    expect(() => encodingVariants(fromHex('8201'))).toThrow();
    expect(() => encodingVariants(fromHex('0101'))).toThrow();
  });
});

describe('locateMetadatum', () => {
  const metadatum = 'a1010a';
  it('finds label 867 in the three forms of auxiliary data', () => {
    for (const aux of [`a1190363${metadatum}`, `82a1190363${metadatum}80`, `d90103a100a1190363${metadatum}`]) {
      expect(toHex(locateMetadatum(transaction(aux)).metadatum)).toBe(metadatum);
    }
  });
  it('refuses an auxiliary data hash that does not match', () => {
    expect(() => locateMetadatum(transaction(`a1190363${metadatum}`, '00'.repeat(32)))).toThrow(/hash/);
  });
  it('refuses a transaction without label 867', () => {
    expect(() => locateMetadatum(transaction('a1190364a0'))).toThrow(/label 867/);
  });
});

describe('scopeOf', () => {
  const id = '11'.repeat(28);
  it('reads the scope by shape alone', () => {
    expect(scopeOf(fromHex(`a101a1018200581c${id}`))).toEqual({ type: 0n, id });
  });
  it('gives null when the shape does not hold', () => {
    expect(scopeOf(fromHex('a0'))).toBeNull();
    expect(scopeOf(fromHex('a1613101'))).toBeNull();
  });
});

describe('the committed evidence', () => {
  const files = readEvidence(ROOT);
  const encodings = JSON.parse(readFileSync(join(ROOT, 'chain-evidence/cip88/encodings.json'), 'utf8')) as {
    variants: Record<string, { network: string; txHash: string }[]>;
  };
  it('is sorted by position, with strictly increasing positions', () => {
    for (const f of files) {
      f.observations.forEach((o, i) => {
        const p = f.observations[i - 1];
        if (p === undefined) return;
        expect(o.blockHeight > p.blockHeight || (o.blockHeight === p.blockHeight && o.blockIndex > p.blockIndex), o.txHash).toBe(true);
      });
    }
  });
  it('lists in encodings.json exactly the accepted observations that use each variant', () => {
    const want: Record<string, { network: string; txHash: string }[]> = {
      'indefinite-length-array': [],
      'indefinite-length-map': [],
      'chunked-byte-string': [],
      'chunked-text-string': [],
      'non-shortest-head': [],
    };
    for (const f of [...files].sort((a, b) => (a.network < b.network ? -1 : 1))) {
      for (const o of f.observations) {
        if (!o.accepted) continue;
        for (const v of encodingVariants(fromHex(o.metadatumHex))) (want[v] ?? []).push({ network: o.network, txHash: o.txHash });
      }
    }
    for (const list of Object.values(want)) list.sort((a, b) => (a.network + a.txHash < b.network + b.txHash ? -1 : 1));
    expect(encodings.variants).toEqual(want);
  });
});
