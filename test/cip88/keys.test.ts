import { describe, expect, it } from 'vitest';
import { blake2b } from '@noble/hashes/blake2';
import { toHex } from '../../reference/cip88/crypto.js';
import { deriveKey, KEY_DOMAIN, signWith } from '../../generators/cip88/keys.js';

describe('test keys (rules.md, "Test keys")', () => {
  it('reproduces the check values for the label "example"', () => {
    expect(toHex(new TextEncoder().encode(`${KEY_DOMAIN}example`))).toBe(
      '63697038382d636f6e666f726d616e63653a6578616d706c65',
    );
    const k = deriveKey('example');
    expect(toHex(k.seed)).toBe('9602ca7cf1b8f5e6e676d49a8513456a8121795e07cc73bd0e09c7a5caa18ef7');
    expect(toHex(k.publicKey)).toBe('5b3c48853f218e90ce6494e188a5a4c7f6243953bafedc79fac5f0fe9ef411e0');
    expect(toHex(k.keyHash)).toBe('2845b792dac38117879fbe224e2791436472bb38b82ce18ca153c98b');
    expect(toHex(signWith('example', new Uint8Array([0xa0])))).toBe(
      'd1a9f2f1d31f2608d20a20954a5e2e1121236a3b1388b1f8fd9a50c36fdcff199a89e5a22d510a32c5dde74babafb7c62db28377ea6fa6c271c0b261ee6d0e0b',
    );
  });

  it('agrees with the labels case-format.md uses in its examples', () => {
    const pool = deriveKey('pool-cold-0');
    expect(toHex(pool.publicKey)).toBe('3281aa2dcf03355daad7545b826838af90fd35fda11f0a4bfaf2afee0b26c7a0');
    expect(toHex(pool.keyHash)).toBe('27a11f4baddbdfeff0ca4991fb97fd5fa31f80add7328097091b7e96');
    const policy = deriveKey('policy-0');
    expect(toHex(policy.seed)).toBe('842edbcbe89afdec583c7391c57ea47a06d3cf5eef99ecbe84cfea1fa0abacf7');
    expect(toHex(policy.publicKey)).toBe('e8bd9aeea08338dc50920d11c927d2cfa689e5f5e9d065be008353cfbee18f41');
    expect(toHex(policy.keyHash)).toBe('44f6c1a1df80c5d5667b31cf279a31cde7e7651fa4566ed1576df398');
    expect(toHex(deriveKey('calidus-0').publicKey)).toBe(
      '1924885089636996a5bbc7cc15a1dd4524e3ab3f6570198f3e3ea58e53baf605',
    );
  });

  it('derives the seed as blake2b-256 of the domain and label', () => {
    const k = deriveKey('policy-1');
    expect(k.seed).toEqual(blake2b(new TextEncoder().encode('cip88-conformance:policy-1'), { dkLen: 32 }));
  });

  it('refuses a label outside lowercase letters, digits and hyphens', () => {
    expect(() => deriveKey('Policy_0')).toThrow();
  });
});
