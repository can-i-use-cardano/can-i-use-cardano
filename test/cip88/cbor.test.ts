import { describe, expect, it } from 'vitest';
import { CborError, decodeCbor, walk, type Item } from '../../reference/cip88/cbor.js';
import { fromHex, toHex } from '../../reference/cip88/crypto.js';
import { encode, encodeBytes, type Node } from '../../generators/cip88/cbor-writer.js';
import { arr, bytes, chunked, indef, int, map, raw, tagged, text } from '../../generators/cip88/tree.js';

function hex(node: Node): string {
  return toHex(encodeBytes(node));
}

describe('writer', () => {
  it('writes shortest heads unless a width is given', () => {
    expect(hex(int(0))).toBe('00');
    expect(hex(int(23))).toBe('17');
    expect(hex(int(24))).toBe('1818');
    expect(hex(int(256))).toBe('190100');
    expect(hex(int(2n ** 32n))).toBe('1b0000000100000000');
    expect(hex(int(2n ** 64n - 1n))).toBe('1bffffffffffffffff');
    expect(hex(int(-1))).toBe('20');
    expect(hex(int(-8))).toBe('27');
    expect(hex(int(-(2n ** 64n)))).toBe('3bffffffffffffffff');
    expect(hex(int(1, 1))).toBe('1801');
    expect(hex(int(-8, 1))).toBe('3807');
    expect(hex(int(100_000_000, 8))).toBe('1b0000000005f5e100');
  });

  it('refuses a width too small for the argument', () => {
    expect(() => encodeBytes(int(24, 0))).toThrow(RangeError);
  });

  it('writes definite and indefinite containers and strings', () => {
    expect(hex(arr(int(1), int(2)))).toBe('820102');
    expect(hex(indef(arr(int(1))))).toBe('9f01ff');
    expect(hex(map([1, int(2)], [text('a'), bytes('ff')]))).toBe('a20102616141ff');
    expect(hex(indef(map([0, int(0)])))).toBe('bf0000ff');
    expect(hex(chunked(bytes('010203'), [1, 2]))).toBe('5f4101420203ff');
    expect(hex(chunked(text('abc'), [2, 1]))).toBe('7f6261626163ff');
    expect(hex(tagged(259, map()))).toBe('d90103a0');
  });

  it('reports the encoding variants it used, in a fixed order', () => {
    expect(encode(arr(int(1))).variants).toEqual([]);
    expect(encode(arr(int(1, 1), indef(arr()), chunked(bytes('00'), [1]))).variants).toEqual([
      'indefinite-length-array',
      'chunked-byte-string',
      'non-shortest-head',
    ]);
    expect(encode(arr(chunked(text('a'), [1]), indef(map()))).variants).toEqual([
      'indefinite-length-map',
      'chunked-text-string',
    ]);
    // A chunk's own head is shortest; a non-shortest one would be the string's own variant.
    expect(encode(chunked(bytes('00'.repeat(30)), [30])).variants).toEqual(['chunked-byte-string']);
  });
});

describe('decoder', () => {
  it('round-trips writer output and keeps every span', () => {
    const tree = map(
      [0, int(2)],
      [1, indef(map([1, arr(int(1), bytes('00'.repeat(28)))], [4, int(100_000_000, 8)]))],
      [text('x'), chunked(text('héllo'), [3, 3])],
      [-1, chunked(bytes('0102'), [1, 1])],
      [2, tagged(24, arr())],
    );
    const b = encodeBytes(tree);
    const root = decodeCbor(b);
    expect(root.start).toBe(0);
    expect(root.end).toBe(b.length);
    // Every item's span re-reads as that item alone.
    walk(root, (item) => {
      const again = decodeCbor(b.subarray(item.start, item.end));
      expect(again.kind).toBe(item.kind);
      expect(again.end).toBe(item.end - item.start);
    });
    if (root.kind !== 'map') throw new Error('not a map');
    const payload = root.entries[1]?.value as Item;
    expect(payload.kind).toBe('map');
    expect(toHex(b.subarray(payload.start, payload.end)).startsWith('bf')).toBe(true);
    expect(toHex(b.subarray(payload.start, payload.end)).endsWith('ff')).toBe(true);
    const chunkedText = root.entries[2]?.value as Item;
    expect(chunkedText).toMatchObject({ kind: 'text', value: 'héllo', utf8Valid: true, indefinite: true });
    const nonce = (payload.kind === 'map' ? payload.entries[1]?.value : undefined) as Item;
    expect(nonce).toMatchObject({ kind: 'uint', value: 100_000_000n });
    expect(nonce.end - nonce.start).toBe(9);
  });

  it('keeps duplicate keys in encoded order', () => {
    const root = decodeCbor(fromHex('a3010001010200'));
    expect(root.kind === 'map' && root.entries.map((e) => (e.key as { value: bigint }).value)).toEqual([1n, 1n, 2n]);
  });

  it('decodes the integer range of major types 0 and 1', () => {
    expect(decodeCbor(fromHex('1bffffffffffffffff'))).toMatchObject({ kind: 'uint', value: 2n ** 64n - 1n });
    expect(decodeCbor(fromHex('3bffffffffffffffff'))).toMatchObject({ kind: 'nint', value: -(2n ** 64n) });
  });

  it('checks UTF-8 per chunk of an indefinite-length text string', () => {
    // "é" is c3 a9; split between two chunks it is not valid in either.
    const split = decodeCbor(fromHex('7f61c361a9ff'));
    expect(split).toMatchObject({ kind: 'text', utf8Valid: false });
    const whole = decodeCbor(fromHex('7f62c3a9ff'));
    expect(whole).toMatchObject({ kind: 'text', utf8Valid: true, value: 'é' });
    expect(decodeCbor(fromHex('62ff42'))).toMatchObject({ kind: 'text', utf8Valid: false });
  });

  it('reports tags, floats and simple values without judging them', () => {
    expect(decodeCbor(fromHex('d9010300'))).toMatchObject({ kind: 'tag', tag: 259n });
    expect(decodeCbor(fromHex('fb4197d78400000000'))).toMatchObject({ kind: 'float', size: 8 });
    expect(decodeCbor(fromHex('f5'))).toMatchObject({ kind: 'simple', value: 21 });
    expect(decodeCbor(fromHex('f820'))).toMatchObject({ kind: 'simple', value: 32 });
  });

  it.each([
    ['empty input', ''],
    ['truncated argument', '19ff'],
    ['truncated string', '43aabb'],
    ['truncated array', '820102'.slice(0, 4)],
    ['trailing byte', '0000'],
    ['reserved additional information 28', '1c'],
    ['reserved additional information 30', '5e'],
    ['indefinite unsigned integer', '1f'],
    ['indefinite tag', 'df'],
    ['break outside a container', 'ff'],
    ['break inside a definite array', '81ff'],
    ['break after a map key', 'bf01ff'],
    ['indefinite chunk inside an indefinite string', '5f5fffff'],
    ['text chunk inside a byte string', '5f6161ff'],
    ['simple value below 32 with a one-byte argument', 'f810'],
    ['unterminated indefinite array', '9f01'],
    ['length beyond the input', '9b00000000ffffffff'],
  ])('refuses %s', (_name, h) => {
    expect(() => decodeCbor(fromHex(h))).toThrow(CborError);
  });

  it('decodes nesting deeper than the call stack would allow', () => {
    const depth = 50_000;
    const b = new Uint8Array(depth + 1).fill(0x81);
    b[depth] = 0x80;
    let n = 0;
    walk(decodeCbor(b), () => {
      n += 1;
    });
    expect(n).toBe(depth + 1);
  });

  it('round-trips raw bytes written by the writer', () => {
    expect(toHex(encodeBytes(arr(raw('f5'), raw('fb4197d78400000000'))))).toBe('82f5fb4197d78400000000');
  });
});
