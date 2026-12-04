/**
 * Readings of rules.md that no generated case depends on, stated as tests of
 * the reference so a change to them is deliberate.
 */
import { describe, expect, it } from 'vitest';
import { decodeCbor } from '../../reference/cip88/cbor.js';
import { fromHex } from '../../reference/cip88/crypto.js';
import { matchNativeScript, satisfies, type NativeScript } from '../../reference/cip88/native-script.js';
import { evaluateSequence } from '../../reference/cip88/sequence.js';
import { validateRegistration } from '../../reference/cip88/validate.js';
import { encodeBytes } from '../../generators/cip88/cbor-writer.js';
import { arr, int, map } from '../../generators/cip88/tree.js';
import { METADATUM_BUDGET } from '../../generators/cip88/budget.js';

const h = (n: number) => 'ab'.repeat(27) + n.toString(16).padStart(2, '0');

function script(hex: string): NativeScript {
  const s = matchNativeScript(decodeCbor(fromHex(hex)));
  if (s === null) throw new Error('not a native script');
  return s;
}

describe('native script evaluation (rules.md, "Evaluation")', () => {
  const sig = (n: number) => `8200581c${h(n)}`;
  it('counts positions in atLeast, not distinct keys', () => {
    const s = script(`830302 82${sig(1)}${sig(1)}`.replace(/ /g, ''));
    expect(satisfies(s, new Set([h(1)]))).toBe(true);
    expect(satisfies(s, new Set())).toBe(false);
  });

  it('satisfies all [] and atLeast 0 with no keys, and never any []', () => {
    expect(satisfies(script('820180'), new Set())).toBe(true);
    expect(satisfies(script('83030080'), new Set())).toBe(true);
    expect(satisfies(script('820280'), new Set([h(1)]))).toBe(false);
  });

  it('counts time locks as satisfied', () => {
    expect(satisfies(script('8204190400'), new Set())).toBe(true);
    expect(satisfies(script('8205190400'), new Set())).toBe(true);
  });

  it('refuses nodes with extra elements, tags, or a threshold outside int64', () => {
    expect(matchNativeScript(decodeCbor(fromHex(`8300581c${h(1)}00`)))).toBeNull();
    expect(matchNativeScript(decodeCbor(fromHex('83031b800000000000000080')))).toBeNull();
    expect(matchNativeScript(decodeCbor(fromHex('83033b7fffffffffffffff80')))).not.toBeNull();
    expect(matchNativeScript(decodeCbor(fromHex('8204c100')))).toBeNull();
  });
});

describe('nesting as deep as the size budget allows (rules.md, "Decoding")', () => {
  const budget = METADATUM_BUDGET;

  it('judges a registration keyed by an array nested to the budget', () => {
    // {[[[...[]...]]]: 0}: no integer key 1, so PAYLOAD_MISSING after DEC-003 has compared the deep key.
    const depth = budget - 3;
    const b = new Uint8Array(budget).fill(0x81);
    b[0] = 0xa1;
    b[depth + 1] = 0x80;
    b[depth + 2] = 0x00;
    expect(validateRegistration(b)).toMatchObject({ outcome: 'invalid', reasonCode: 'PAYLOAD_MISSING' });
  });

  it('judges maps nested in keys to the budget, comparing each map\'s keys once', () => {
    // {{{...{0: 0}...: 0}: 0}: 0}, each level one 0xa1 head and one 0x00 value.
    const depth = (budget - 1) / 2;
    const b = new Uint8Array(2 * depth + 1).fill(0x00);
    b.fill(0xa1, 0, depth);
    expect(b.length).toBe(budget);
    const started = performance.now();
    expect(validateRegistration(b)).toMatchObject({ outcome: 'invalid', reasonCode: 'PAYLOAD_MISSING' });
    expect(performance.now() - started).toBeLessThan(5_000);
  });

  it('finds a duplicate key between two maps nested to the budget', () => {
    // {K: 0, K: 1} with K = {{...{0: 0}...: 0}: 0}: DEC-003 compares the two deep keys by value.
    const depth = Math.floor((budget - 5) / 4);
    const key = new Uint8Array(2 * depth + 1).fill(0x00);
    key.fill(0xa1, 0, depth);
    const b = new Uint8Array(1 + 2 * (key.length + 1));
    b[0] = 0xa2;
    b.set(key, 1);
    b[key.length + 1] = 0x00;
    b.set(key, key.length + 2);
    b[2 * key.length + 2] = 0x01;
    expect(b.length).toBeLessThanOrEqual(budget);
    expect(validateRegistration(b)).toMatchObject({ outcome: 'invalid', reasonCode: 'DUPLICATE_MAP_KEY' });
  });
});

describe('readings with no case of their own', () => {
  it('treats every map as core when the metadatum is not a map, so DEC-003 comes before ENV-001', () => {
    const bytes = encodeBytes(arr(map([1, int(0)], [1, int(0)])));
    expect(validateRegistration(bytes)).toMatchObject({ outcome: 'invalid', reasonCode: 'DUPLICATE_MAP_KEY' });
  });

  it('refuses a sequence whose steps are not in chain order', () => {
    const m = new Uint8Array([0xa0]);
    expect(() =>
      evaluateSequence([
        { blockHeight: 2n, blockIndex: 0n, metadatum: m },
        { blockHeight: 2n, blockIndex: 0n, metadatum: m },
      ]),
    ).toThrow();
  });
});
