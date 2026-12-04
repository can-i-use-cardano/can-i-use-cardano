/**
 * The CIP-151 v2 example (CIP-0088/CIPs/common/CIP88_Master_v2.example.json in
 * cardano-foundation/CIPs at commit 5674581, licensed CC-BY-4.0), checked as
 * rules.md, "A worked example", and the record case-format.md gives for it.
 */
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { calidusId } from '../../reference/cip88/calidus.js';
import { blake2b224, blake2b256, fromHex, toHex } from '../../reference/cip88/crypto.js';
import { recordJson } from '../../reference/cip88/json.js';
import { sigStructure, validateRegistration } from '../../reference/cip88/validate.js';
import { decodeCbor } from '../../reference/cip88/cbor.js';
import { encodeBytes, type Node } from '../../generators/cip88/cbor-writer.js';
import { bytes, int, map, text } from '../../generators/cip88/tree.js';

const WORKED_EXAMPLE =
  'a3000201a5018201581c4a930ad12820627500fbd68b071a22ef558acbdfbff53699f21152ce0280038102041a08d0bd7b07582057758911253f6b31df2a87c10eb08a2c9b8450768cb8dd0d378d93f7c2e220f00281a201a401010327200621582064e7344b00dcde14e6a498d79d96bfd72d73e2138802c41e6dd9b46662013f3002845829a201276761646472657373581c4a930ad12820627500fbd68b071a22ef558acbdfbff53699f21152ce0058209fbfa7da5a94f7de7fd9eb6976a3c72fa39e8d909b10fff8e83b7a6b238df9e058406b0ee625102b1e254698987f079e51f43585c45f837d408ce23b35619ed97c5a371c52834ba4a588e76d02bdccd9d368077a85bbfd7935588730300686ecec06';

/** JSON to a writer tree: "0x..." strings are byte strings, integer-like keys are integers, maps keep the key order shown. */
function fromJson(v: unknown): Node {
  if (typeof v === 'number') return int(v);
  if (typeof v === 'string') return v.startsWith('0x') ? bytes(v.slice(2)) : text(v);
  if (Array.isArray(v)) return { t: 'array', items: v.map(fromJson) };
  if (v !== null && typeof v === 'object') {
    return map(...Object.entries(v).map(([k, x]): [Node, Node] => [/^-?\d+$/.test(k) ? int(BigInt(k)) : text(k), fromJson(x)]));
  }
  throw new Error(`unexpected JSON value ${String(v)}`);
}

const json = JSON.parse(readFileSync(new URL('./fixtures/CIP88_Master_v2.example.json', import.meta.url), 'utf8')) as {
  '867': unknown;
};

describe('the CIP-151 v2 example', () => {
  const metadatum = encodeBytes(fromJson(json['867']));

  it('encodes to the 276-byte metadatum of the worked example', () => {
    expect(metadatum.length).toBe(276);
    expect(toHex(metadatum)).toBe(WORKED_EXAMPLE);
  });

  it('has its payload bytes at offsets 4 to 83 and its COSE payload is their hash', () => {
    const root = decodeCbor(metadatum);
    if (root.kind !== 'map') throw new Error('not a map');
    const payload = root.entries[1]?.value;
    expect(payload?.start).toBe(4);
    expect(payload?.end).toBe(84);
    expect(toHex(blake2b256(metadatum.subarray(4, 84)))).toBe(
      '9fbfa7da5a94f7de7fd9eb6976a3c72fa39e8d909b10fff8e83b7a6b238df9e0',
    );
  });

  it('builds a 90-byte Sig_structure', () => {
    const prot = fromHex('a201276761646472657373581c4a930ad12820627500fbd68b071a22ef558acbdfbff53699f21152ce');
    const s = sigStructure(prot, fromHex('9fbfa7da5a94f7de7fd9eb6976a3c72fa39e8d909b10fff8e83b7a6b238df9e0'));
    expect(s.length).toBe(90);
    expect(toHex(s).startsWith('846a5369676e6174757265315829a201')).toBe(true);
  });

  it('is a valid version-2 stake-pool registration with the record case-format.md gives', () => {
    const j = validateRegistration(metadatum);
    expect(j.outcome).toBe('valid');
    expect(j.reasonCode).toBeNull();
    expect(recordJson(j.record as NonNullable<typeof j.record>)).toEqual({
      version: 2,
      scope: { type: 1, id: '4a930ad12820627500fbd68b071a22ef558acbdfbff53699f21152ce' },
      method: 2,
      featureSet: [],
      nonce: 147897723,
      oracleUri: null,
      cipDetails: null,
      calidus: {
        key: '57758911253f6b31df2a87c10eb08a2c9b8450768cb8dd0d378d93f7c2e220f0',
        id: 'calidus15yt3nqapz799tvp2lt8adttt29k6xa2xnltahn655tu4sgcph42p7',
        revokes: false,
      },
      ignored: [],
      dropped: [],
    });
  });

  it("reproduces CIP-151's Calidus id example", () => {
    const key = fromHex('57758911253f6b31df2a87c10eb08a2c9b8450768cb8dd0d378d93f7c2e220f0');
    expect(toHex(blake2b224(key))).toBe('171983a1178a55b02afacfd6ad6b516da375469fd7dbcf54a2f95823');
    expect(calidusId(key)).toBe('calidus15yt3nqapz799tvp2lt8adttt29k6xa2xnltahn655tu4sgcph42p7');
  });

  it('refuses the example with S replaced by S plus the group order (R11, strict RFC 8032)', () => {
    const L = 2n ** 252n + 27742317777372353535851937790883648493n;
    const bad = metadatum.slice();
    const at = bad.length - 32;
    let s = 0n;
    for (let i = 31; i >= 0; i--) s = (s << 8n) | BigInt(bad[at + i] as number);
    s += L;
    for (let i = 0; i < 32; i++) bad[at + i] = Number((s >> BigInt(8 * i)) & 0xffn);
    expect(validateRegistration(bad)).toMatchObject({ outcome: 'invalid', reasonCode: 'SIGNATURE_INVALID' });
  });

  it('refuses the example once its signature has one bit changed', () => {
    const bad = metadatum.slice();
    bad[bad.length - 64] = (bad[bad.length - 64] as number) ^ 1;
    expect(validateRegistration(bad)).toMatchObject({ outcome: 'invalid', reasonCode: 'SIGNATURE_INVALID' });
  });
});
