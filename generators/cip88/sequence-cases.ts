/**
 * The `sequence` cases: registrations in chain order from an empty state,
 * exercising NON-001 and the state rules STA-001 to STA-008.
 *
 * Steps sit at block height 1000 + i, index 0, slot 100000000 + 20i, unless a
 * step gives its own position. Each step lists the verdict the generator
 * expects, and the generator stops if the reference disagrees.
 */
import type { RegSpec } from './build.js';
import { policyIdOf, scriptBytes } from './build.js';
import type { SequenceDef } from './defs.js';
import { KeyRing } from './keys.js';
import { BASE_SPECS, NONCE } from './validate-cases.js';

const { V1_NATIVE, V2_NATIVE_M0, V2_NATIVE_COSE, V2_POOL_COSE } = BASE_SPECS;
const U64_MAX = 2n ** 64n - 1n;
const ZERO_KEY = new Uint8Array(32);

function at(spec: RegSpec, nonce: number | bigint, extra: Partial<RegSpec> = {}): RegSpec {
  return { ...spec, ...extra, nonce };
}

function withoutCalidus(spec: RegSpec): RegSpec {
  const { calidus: _calidus, ...rest } = spec;
  return rest;
}

/** The policy id of sig policy-0, which the pool-scope step below claims. */
function policy0Id(): Uint8Array {
  return policyIdOf(scriptBytes({ sig: 'policy-0' }, new KeyRing()));
}

export const SEQUENCES: SequenceDef[] = [
  {
    id: 'sequence/nonce-increasing',
    question: 'Does the validator make a later registration with a higher nonce the active one?',
    target: 'STA-004',
    steps: [
      { spec: at(V2_POOL_COSE, NONCE), expect: 'valid' },
      { spec: at(V2_POOL_COSE, NONCE + 20), expect: 'valid' },
    ],
  },
  {
    id: 'sequence/nonce-equal',
    question: 'Does the validator refuse a later registration whose nonce equals the earlier one?',
    target: 'NON-001',
    steps: [
      { spec: at(V1_NATIVE, NONCE), expect: 'valid' },
      { spec: at(V1_NATIVE, NONCE, { featureSet: [25, 68] }), expect: 'NON-001' },
    ],
  },
  {
    id: 'sequence/nonce-lower',
    question: 'Does the validator refuse a later registration whose nonce is lower than the earlier one?',
    target: 'NON-001',
    steps: [
      { spec: at(V1_NATIVE, NONCE + 20), expect: 'valid' },
      { spec: at(V1_NATIVE, NONCE), expect: 'NON-001' },
    ],
  },
  {
    id: 'sequence/invalid-does-not-raise-bar',
    question:
      'Does the validator leave the nonce bar where it was after a registration with a huge nonce that is not valid?',
    target: 'STA-003',
    steps: [
      { spec: at(V1_NATIVE, NONCE), expect: 'valid' },
      { spec: at(V1_NATIVE, 1_000_000_000_000, { witnesses: [{ signer: 'outsider-0' }] }), expect: 'AUT-003' },
      { spec: at(V1_NATIVE, NONCE + 40), expect: 'valid' },
    ],
  },
  {
    id: 'sequence/forged-calidus-not-applied',
    question:
      "Does the validator keep a pool's Calidus key when a later registration naming a new key is not signed by the cold key?",
    target: 'STA-003',
    steps: [
      { spec: at(V2_POOL_COSE, NONCE), expect: 'valid' },
      {
        spec: at(V2_POOL_COSE, NONCE + 20, { calidus: 'calidus-1', witnesses: [{ signer: 'outsider-0' }] }),
        expect: 'AUT-001',
      },
    ],
  },
  {
    id: 'sequence/scopes-are-independent',
    question: "Does the validator keep each scope's nonce apart, accepting lower nonces on other scopes?",
    target: 'STA-001',
    steps: [
      { spec: at(V1_NATIVE, NONCE + 40), expect: 'valid' },
      { spec: at(V2_POOL_COSE, NONCE), expect: 'valid' },
      {
        spec: at(V1_NATIVE, NONCE + 20, {
          scope: { native: { sig: 'policy-1' } },
          witnesses: [{ signer: 'policy-1' }],
        }),
        expect: 'valid',
      },
    ],
  },
  {
    id: 'sequence/pool-claims-policy-id',
    question:
      "Does the validator refuse a stake-pool registration that names a policy's 28 bytes as its pool id, leaving the policy's state alone?",
    target: 'AUT-001',
    steps: [
      { spec: at(V1_NATIVE, NONCE), expect: 'valid' },
      { spec: at(V2_POOL_COSE, NONCE + 20, { scope: { poolId: policy0Id() } }), expect: 'AUT-001' },
    ],
  },
  {
    id: 'sequence/v1-then-v2',
    question: 'Does the validator hold version-1 and version-2 registrations of one scope to one nonce sequence?',
    target: 'NON-001',
    steps: [
      { spec: at(V1_NATIVE, NONCE + 20), expect: 'valid' },
      { spec: at(V2_NATIVE_M0, NONCE), expect: 'NON-001' },
      { spec: at(V2_NATIVE_M0, NONCE + 40), expect: 'valid' },
    ],
  },
  {
    id: 'sequence/calidus-rotation',
    question: 'Does the validator make the Calidus key of the latest valid registration the active one?',
    target: 'STA-005',
    steps: [
      { spec: at(V2_POOL_COSE, NONCE), expect: 'valid' },
      { spec: at(V2_POOL_COSE, NONCE + 20, { calidus: 'calidus-1' }), expect: 'valid' },
    ],
  },
  {
    id: 'sequence/calidus-revocation',
    question: 'Does the validator revoke the Calidus key on the all-zero key, leaving no active key?',
    target: 'STA-007',
    steps: [
      { spec: at(V2_POOL_COSE, NONCE), expect: 'valid' },
      { spec: at(V2_POOL_COSE, NONCE + 20, { calidus: ZERO_KEY }), expect: 'valid' },
    ],
  },
  {
    id: 'sequence/calidus-revoke-then-set',
    question: 'Does the validator make a new Calidus key active after a revocation?',
    target: 'STA-007',
    steps: [
      { spec: at(V2_POOL_COSE, NONCE), expect: 'valid' },
      { spec: at(V2_POOL_COSE, NONCE + 20, { calidus: ZERO_KEY }), expect: 'valid' },
      { spec: at(V2_POOL_COSE, NONCE + 40, { calidus: 'calidus-1' }), expect: 'valid' },
    ],
  },
  {
    id: 'sequence/calidus-carry-forward',
    question: 'Does the validator keep the Calidus key when a later valid registration has no key 7?',
    target: 'STA-006',
    steps: [
      { spec: at(V2_POOL_COSE, NONCE), expect: 'valid' },
      { spec: withoutCalidus(at(V2_POOL_COSE, NONCE + 20)), expect: 'valid' },
    ],
  },
  {
    id: 'sequence/calidus-v1-leaves-unchanged',
    question:
      'Does the validator leave the Calidus key unchanged after a valid version-1 registration that carries a key 7?',
    target: 'STA-006',
    steps: [
      { spec: at(V2_NATIVE_COSE, NONCE, { calidus: 'calidus-0' }), expect: 'valid' },
      { spec: at(V1_NATIVE, NONCE + 20, { calidus: 'calidus-1' }), expect: 'valid' },
    ],
  },
  {
    id: 'sequence/calidus-id-pool-only',
    question:
      'Does the validator give a Calidus id to a stake-pool scope\'s key and none to the same key on a native-script scope?',
    target: 'STA-008',
    steps: [
      { spec: at(V2_NATIVE_COSE, NONCE, { calidus: 'calidus-0' }), expect: 'valid' },
      { spec: at(V2_POOL_COSE, NONCE), expect: 'valid' },
    ],
  },
  {
    id: 'sequence/nonce-maximal',
    question:
      'Does the validator accept the nonce 2^64-1 and then refuse every later registration of the scope, which cannot exceed it?',
    target: 'NON-001',
    steps: [
      { spec: at(V1_NATIVE, U64_MAX), expect: 'valid' },
      { spec: at(V1_NATIVE, U64_MAX, { featureSet: [25, 68] }), expect: 'NON-001' },
    ],
  },
  {
    id: 'sequence/same-block-order',
    question:
      'Does the validator order two registrations in one block by their position in the block, not by their nonces?',
    target: 'STA-002',
    steps: [
      {
        spec: at(V2_POOL_COSE, NONCE + 20),
        at: { blockHeight: 1000, blockIndex: 2, slot: 100_000_000 },
        expect: 'valid',
      },
      {
        spec: at(V2_POOL_COSE, NONCE, { calidus: 'calidus-1' }),
        at: { blockHeight: 1000, blockIndex: 5, slot: 100_000_000 },
        expect: 'NON-001',
      },
    ],
  },
];
