/**
 * The Sentinel adapter's rendering of a metadatum as cardano-db-sync's
 * `tx_metadata.json`, checked against every label-867 pair of db-sync bytes and
 * json that Sentinel's registration corpus collected from mainnet and preprod
 * (adapters/sentinel/fixtures/dbsync-metadata.json, which names its sources).
 */
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { fromHex } from '../../reference/cip88/crypto.js';
import { decodeMetadatum, NotAMetadatum, renderDbSyncJson } from '../../adapters/sentinel/metadatum-json.js';

interface Pair {
  network: string;
  txHash: string;
  bytesHex: string;
  json: unknown;
}

const fixture = JSON.parse(
  readFileSync(new URL('../../adapters/sentinel/fixtures/dbsync-metadata.json', import.meta.url), 'utf8'),
) as { pairs: Pair[] };

/** db-sync's bytes column holds the one-entry map {867: metadatum}. */
const LABEL_867_MAP_HEAD = 'a1190363';

/** Hex with optional spaces between items, for reading. */
function bytes(hex: string): Uint8Array {
  return fromHex(hex.replace(/ /g, ''));
}

function render(hex: string): string {
  const r = renderDbSyncJson(bytes(hex));
  if (r.kind !== 'json') throw new Error(`${r.kind}: ${r.reason}`);
  return r.text;
}

/** The value a JavaScript client parses from the text, written back in its own property order. */
function asParsed(text: string): string {
  return JSON.stringify(JSON.parse(text));
}

describe('the db-sync rendering of label-867 metadata', () => {
  it('has all 457 pairs', () => {
    expect(fixture.pairs).toHaveLength(457);
    expect(new Set(fixture.pairs.map((p) => `${p.network}:${p.txHash}`)).size).toBe(457);
  });

  it('reproduces db-sync json for every pair, values and property order', () => {
    const differing: string[] = [];
    for (const p of fixture.pairs) {
      expect(p.bytesHex.startsWith(LABEL_867_MAP_HEAD), p.txHash).toBe(true);
      const text = render(p.bytesHex.slice(LABEL_867_MAP_HEAD.length));
      if (asParsed(text) !== JSON.stringify(p.json)) differing.push(`${p.network} ${p.txHash}`);
    }
    expect(differing).toEqual([]);
  });

  it('writes bytes as 0x and lowercase hex, text as itself, integers as digits', () => {
    // {1: h'ABCD', 2: "0xab", 3: -5, 4: 18446744073709551615}
    expect(render('a40142abcd0264307861620324041bffffffffffffffff')).toBe(
      '{"1":"0xabcd","2":"0xab","3":-5,"4":18446744073709551615}',
    );
  });

  it('turns keys into strings, and keeps the last of keys that become the same string', () => {
    // {1: 1, "1": 2, h'01': 3}
    expect(render('a30101613102410103')).toBe('{"1":2,"0x01":3}');
    // {"1": 2, 1: 1}
    expect(render('a2 613102 0101')).toBe('{"1":1}');
  });

  it('orders keys as jsonb does: by byte length, then bytewise', () => {
    // {"b": 1, "aa": 2, -2: 3, -1: 4, 10: 5, 9: 6}
    expect(render('a661620162616102210320040a050906')).toBe('{"9":6,"b":1,"-1":4,"-2":3,"10":5,"aa":2}');
  });

  it('writes an array or map key as its compact aeson JSON text', () => {
    // {[1, h'ff']: 0, {"b": 1, "a": 2}: 1}
    expect(render('a2 820141ff 00 a26162016161 02 01')).toBe('{"[1,\\"0xff\\"]":0,"{\\"a\\":2,\\"b\\":1}":1}');
  });

  it('reads indefinite lengths, chunked strings and wide heads as their definite forms', () => {
    // [_ 1, (_ h'01', h'02'), (_ "a", "b")] and {_ 0: 1} and a nonce in eight bytes
    expect(render('9f 01 5f 4101 4102 ff 7f 6161 6162 ff ff')).toBe('[1,"0x0102","ab"]');
    expect(render('bf0001ff')).toBe('{"0":1}');
    expect(render('1b0000000000000005')).toBe('5');
  });

  it('stores NULL where the aeson text holds \\u000', () => {
    // "a\u0001", "\\u0001" (a backslash, then u0001), and a tab, which aeson writes as \t
    expect(renderDbSyncJson(bytes('626101')).kind).toBe('null');
    expect(renderDbSyncJson(bytes('665c7530303031')).kind).toBe('null');
    expect(renderDbSyncJson(bytes('620961')).kind).toBe('json');
    expect(renderDbSyncJson(bytes('62611f')).kind).toBe('json');
  });

  it('has no rendering for bytes no transaction can carry', () => {
    const none = (hex: string) => renderDbSyncJson(bytes(hex)).kind;
    expect(none('c4a0')).toBe('none'); // a tag
    expect(none('f93c00')).toBe('none'); // a float
    expect(none('f6')).toBe('none'); // null
    expect(none(`5841${'00'.repeat(65)}`)).toBe('none'); // 65 bytes
    expect(none('62c328')).toBe('none'); // invalid UTF-8
    expect(none('7f 61c3 61a9 ff')).toBe('none'); // a character split between chunks
    expect(none('a000')).toBe('none'); // a byte after the item
    expect(none('a201')).toBe('none'); // truncated
    expect(none('1c')).toBe('none'); // reserved additional information
    expect(none('c2420100')).toBe('none'); // a bignum
  });

  it('decodes nesting as deep as a transaction allows without exhausting the stack', () => {
    const depth = 16_000;
    const hex = `${'81'.repeat(depth)}00`;
    expect(() => decodeMetadatum(bytes(hex))).not.toThrow();
    expect(render(hex)).toBe(`${'['.repeat(depth)}0${']'.repeat(depth)}`);
  });

  it('refuses a break outside an indefinite container', () => {
    expect(() => decodeMetadatum(bytes('82ff'))).toThrow(NotAMetadatum);
  });
});
