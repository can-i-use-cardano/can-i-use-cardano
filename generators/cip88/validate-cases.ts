/**
 * The `validate` cases: bases, valid variants, and one mutation per case.
 *
 * Each mutation changes one thing in a valid base. The generator signs every
 * witness again afterwards unless the target is SIG-002, then checks that the
 * reference stops at the target rule (or, for an `ignored` or `permitted`
 * target, that the registration stays valid and reports only that rule).
 */
import { bech32 } from '@scure/base';
import { toHex } from '../../reference/cip88/crypto.js';
import type { BytesNode, MapNode, Node } from './cbor-writer.js';
import {
  blake2b224,
  blake2b256,
  buildRegistration,
  chunk,
  coseWitness,
  nativeScope,
  payloadBytesOf,
  policyIdOf,
  protectedHeader,
  scriptBytes,
  sigStructureOf,
  v1Witness,
  type RegSpec,
  type ScriptSpec,
} from './build.js';
import { METADATUM_BUDGET } from './budget.js';
import { encodeBytes } from './cbor-writer.js';
import type { BaseDef, MutationContext, MutationDef } from './defs.js';
import { KeyRing, signWith } from './keys.js';
import {
  arr,
  asArray,
  asBytes,
  asMap,
  bytes,
  chunked,
  coseKey,
  coseSign1,
  entryIndex,
  get,
  indef,
  int,
  map,
  payload,
  raw,
  registration,
  rekey,
  remove,
  set,
  tagged,
  text,
  witness,
  witnesses,
} from './tree.js';

export const NONCE = 100_000_000;
const U64_MAX = 2n ** 64n - 1n;

// The bases every combination needs (conformance.md, "Every case is evidence about one rule").

const V1_NATIVE: RegSpec = {
  version: 1,
  scope: { native: { sig: 'policy-0' } },
  featureSet: [25],
  method: 0,
  nonce: NONCE,
  witnesses: [{ signer: 'policy-0' }],
};
const V2_NATIVE_M0: RegSpec = { ...V1_NATIVE, version: 2 };
const V2_NATIVE_COSE: RegSpec = { ...V1_NATIVE, version: 2, method: 2 };
const V2_POOL_COSE: RegSpec = {
  version: 2,
  scope: { pool: 'pool-cold-0' },
  featureSet: [],
  method: 2,
  nonce: NONCE,
  calidus: 'calidus-0',
  witnesses: [{ signer: 'pool-cold-0' }],
};
const V2_POOL_M0: RegSpec = { ...V2_POOL_COSE, method: 0 };
const { calidus: _calidus, ...V2_POOL_COSE_NO_CALIDUS } = V2_POOL_COSE;

export const BASE_SPECS = { V1_NATIVE, V2_NATIVE_M0, V2_NATIVE_COSE, V2_POOL_COSE, V2_POOL_M0 };

/** A CIP-25 detail entry: {25: {0: 1, 1: details}}. */
function cip25(details: MapNode): MapNode {
  return map([25, map([0, int(1)], [1, details])]);
}

function deepArray(depth: number): Node {
  let n: Node = arr();
  for (let i = 1; i < depth; i++) n = arr(n);
  return n;
}

/**
 * The depth of the deepest array that fits the size budget as the CIP details
 * of the version-1 base. Each level adds the one byte 0x81, so it is the
 * budget less the size with a depth of 1, plus 1; the generator refuses any
 * case over the budget, which checks the arithmetic.
 */
export const DEEPEST_NESTING =
  METADATUM_BUDGET - encodeBytes(buildRegistration({ ...V1_NATIVE, cipDetails: map([25, deepArray(1)]) }, new KeyRing())).length + 1;

function thousands(n: number): string {
  return String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ',');
}

export const BASES: BaseDef[] = [
  {
    id: 'base/v1-native-sig',
    question: 'Does the validator accept a version-1 registration of a single-signature policy, signed over the payload bytes?',
    spec: V1_NATIVE,
  },
  {
    id: 'base/v2-native-method-0',
    question:
      'Does the validator accept a version-2 registration of a policy with method 0, whose array witness signs the blake2b-256 hash of the payload bytes?',
    spec: V2_NATIVE_M0,
  },
  {
    id: 'base/v2-native-cose',
    question: 'Does the validator accept a version-2 registration of a policy with method 2 and a COSE witness?',
    spec: V2_NATIVE_COSE,
  },
  {
    id: 'base/v2-pool-cose',
    question:
      'Does the validator accept a version-2 stake-pool registration with method 2, a COSE witness from the cold key, and a Calidus key?',
    spec: V2_POOL_COSE,
  },
  {
    id: 'base/v2-pool-method-0',
    question:
      'Does the validator accept a version-2 stake-pool registration with method 0, whose array witness from the cold key signs the hash of the payload bytes?',
    spec: V2_POOL_M0,
  },
  // Valid variants that show no permitted or ignored rule.
  {
    id: 'base/v1-native-no-version-key',
    question: 'Does the validator read a registration without key 0 as version 1 and accept it?',
    spec: { ...V1_NATIVE, version: null },
  },
  {
    id: 'base/v1-native-hex-text',
    question:
      'Does the validator keep the hex-looking text "BEEF" in the CIP details as text, so the signature over the bytes as received verifies?',
    spec: { ...V1_NATIVE, cipDetails: cip25(map([0, text('BEEF')])) },
  },
  {
    id: 'base/v2-native-cose-hex-text',
    question:
      'Does the validator keep the hex-looking text "BEEF" in an oracle URI and in the CIP details as text, so the COSE payload and signature verify?',
    spec: { ...V2_NATIVE_COSE, oracleUri: ['https://', 'BEEF'], cipDetails: cip25(map([0, text('BEEF')])) },
  },
  {
    id: 'base/v1-native-all',
    question: 'Does the validator accept an all-of script when every key in it has signed?',
    spec: {
      ...V1_NATIVE,
      scope: { native: { all: [{ sig: 'policy-0' }, { sig: 'policy-1' }] } },
      witnesses: [{ signer: 'policy-0' }, { signer: 'policy-1' }],
    },
  },
  {
    id: 'base/v1-native-any',
    question: 'Does the validator accept an any-of script signed by its second key alone?',
    spec: {
      ...V1_NATIVE,
      scope: { native: { any: [{ sig: 'policy-0' }, { sig: 'policy-1' }] } },
      witnesses: [{ signer: 'policy-1' }],
    },
  },
  {
    id: 'base/v1-native-at-least',
    question: 'Does the validator accept a 2-of-3 script signed by two of its keys?',
    spec: {
      ...V1_NATIVE,
      scope: { native: { atLeast: 2, of: [{ sig: 'policy-0' }, { sig: 'policy-1' }, { sig: 'policy-2' }] } },
      witnesses: [{ signer: 'policy-0' }, { signer: 'policy-2' }],
    },
  },
  {
    id: 'base/v1-native-nested',
    question: 'Does the validator evaluate nested all, any and at-least scripts?',
    spec: {
      ...V1_NATIVE,
      scope: {
        native: {
          all: [{ any: [{ sig: 'policy-0' }, { sig: 'policy-1' }] }, { atLeast: 1, of: [{ sig: 'policy-2' }] }],
        },
      },
      witnesses: [{ signer: 'policy-1' }, { signer: 'policy-2' }],
    },
  },
  {
    id: 'base/v1-native-time-locks',
    question: 'Does the validator count the time locks of a script as satisfied and accept it when its key has signed?',
    spec: {
      ...V1_NATIVE,
      scope: { native: { all: [{ sig: 'policy-0' }, { after: 1000 }, { before: 4_000_000_000 }] } },
    },
  },
  {
    id: 'base/v1-native-repeated-key',
    question:
      'Does the validator count positions, not distinct keys, in a 2-of-2 script that names the same key twice?',
    spec: {
      ...V1_NATIVE,
      scope: { native: { atLeast: 2, of: [{ sig: 'policy-0' }, { sig: 'policy-0' }] } },
    },
  },
  {
    id: 'base/v1-native-indefinite-script',
    question:
      'Does the validator hash a script written with indefinite-length arrays as received, matching a policy id computed over those bytes?',
    spec: { ...V1_NATIVE, scope: { native: { sig: 'policy-0' }, framing: 'indefinite' } },
  },
  {
    id: 'base/v1-native-multi-chunk',
    question:
      'Does the validator join a script split into chunks of 40 and 59 bytes before decoding and hashing it?',
    spec: {
      ...V1_NATIVE,
      scope: {
        native: { all: [{ sig: 'policy-0' }, { sig: 'policy-1' }, { sig: 'policy-2' }] },
        chunkSizes: [40, 59],
      },
      witnesses: [{ signer: 'policy-0' }, { signer: 'policy-1' }, { signer: 'policy-2' }],
    },
  },
  {
    id: 'base/v1-feature-set-repeats',
    question: 'Does the validator accept a feature set that repeats a value, and keep the repeat in the record?',
    spec: { ...V1_NATIVE, featureSet: [25, 25] },
  },
  {
    id: 'base/v2-text-key-skipped-by-order',
    question:
      'Does the validator skip a text key when checking the version-2 key order of a map inside the CIP details?',
    spec: { ...V2_NATIVE_COSE, cipDetails: cip25(map([0, text('a')], [text('z'), text('b')], [1, text('c')])) },
  },
  {
    id: 'base/v2-negative-keys-ordered',
    question: 'Does the validator accept negative keys placed before non-negative ones in a version-2 nested map?',
    spec: { ...V2_NATIVE_COSE, cipDetails: cip25(map([-2, text('a')], [-1, text('b')], [0, text('c')])) },
  },
  {
    id: 'base/v1-native-deepest-nesting',
    question: `Does the validator accept CIP details holding an array nested ${thousands(DEEPEST_NESTING)} deep, which fills the ${thousands(METADATUM_BUDGET)}-byte size budget?`,
    spec: { ...V1_NATIVE, cipDetails: map([25, deepArray(DEEPEST_NESTING)]) },
  },
  {
    id: 'base/v2-pool-cose-explicit-witness-type',
    question: 'Does the validator accept a COSE witness that states its witness type 0 at key 0?',
    spec: V2_POOL_COSE,
  },
  {
    id: 'base/v2-pool-cose-protected-address-first',
    question:
      'Does the validator accept a protected header whose "address" entry comes before its algorithm entry, signed as received?',
    spec: V2_POOL_COSE,
  },
  {
    id: 'base/v2-pool-cose-no-calidus',
    question: 'Does the validator accept a stake-pool registration without a Calidus key?',
    spec: V2_POOL_COSE_NO_CALIDUS,
  },
  {
    id: 'base/v2-pool-cose-calidus-zero-key',
    question: 'Does the validator accept the all-zero Calidus key and record it as a revocation with no id?',
    spec: { ...V2_POOL_COSE, calidus: new Uint8Array(32) },
  },
  {
    id: 'base/v2-native-cose-calidus-key',
    question: 'Does the validator accept a Calidus key on a native-script scope and give it no Calidus id?',
    spec: { ...V2_NATIVE_COSE, calidus: 'calidus-0' },
  },
];

// Bases whose shape the spec cannot state are adjusted after building; see generate.ts.
export const BASE_ADJUST: Record<string, (tree: Node) => void> = {
  'base/v2-pool-cose-explicit-witness-type': (t) => {
    asMap(witness(t, 0)).entries.unshift([int(0), int(0)]);
  },
  'base/v2-pool-cose-protected-address-first': (t) => {
    const prot = asBytes(coseSign1(t, 0).items[0]);
    const hash = blake2b224(asBytes(get(coseKey(t, 0), -2)).v);
    prot.v = encodeBytes(map([text('address'), bytes(hash)], [1, int(-8)]));
  },
};

// Mutation helpers.

function v1Signature(t: Node, i = 0): BytesNode {
  return asBytes(asArray(witness(t, i)).items[1]);
}

function coseSignature(t: Node, i = 0): BytesNode {
  return asBytes(coseSign1(t, i).items[3]);
}

/** Inverts the lowest bit of the first byte (rules.md, "The signed message"). */
function flipFirstBit(node: BytesNode): void {
  const v = node.v.slice();
  v[0] = (v[0] as number) ^ 1;
  node.v = v;
}

/** A copy of a byte string with no signing annotations, so the signing pass leaves it alone. */
function plainBytes(v: Uint8Array): BytesNode {
  return bytes(v);
}

function hexText(data: Uint8Array): string {
  return toHex(data);
}

function withScript(native: ScriptSpec, signers: string[]): (t: Node, m: MutationContext) => Node {
  return (_t, m) => m.build({ ...m.base, scope: { native }, witnesses: signers.map((signer) => ({ signer })) });
}

function scope(t: Node) {
  return asArray(get(payload(t), 1));
}

function cipDetails(t: Node, details: Node): void {
  set(payload(t), 6, details);
}

export const MUTATIONS: MutationDef[] = [
  // Step 1: decode.
  {
    id: 'envelope/truncated',
    question: 'Does the validator refuse a metadatum whose last byte is missing?',
    base: 'base/v1-native-sig',
    target: 'DEC-001',
    mutation: 'Remove the last byte of the metadatum.',
    apply: (t) => {
      const b = encodeBytes(t);
      return { t: 'raw', bytes: b.slice(0, b.length - 1) };
    },
  },
  {
    id: 'envelope/trailing-byte',
    question: 'Does the validator refuse a complete registration followed by one more byte?',
    base: 'base/v1-native-sig',
    target: 'DEC-001',
    mutation: 'Append the byte 0x00 after the registration map.',
    apply: (t) => {
      const b = encodeBytes(t);
      const out = new Uint8Array(b.length + 1);
      out.set(b);
      return { t: 'raw', bytes: out };
    },
  },
  {
    id: 'envelope/reserved-additional-information',
    question: 'Does the validator refuse a metadatum containing an initial byte with reserved additional information?',
    base: 'base/v1-native-sig',
    target: 'DEC-001',
    mutation: 'Replace the nonce with the single byte 0x1c, whose additional information 28 is reserved.',
    apply: (t) => set(payload(t), 4, raw('1c')),
  },
  {
    id: 'envelope/tag-259-in-cip-details',
    question:
      'Does the validator refuse a map wrapped in tag 259, the tag some CBOR libraries add to every map, inside the CIP details?',
    base: 'base/v1-native-sig',
    target: 'DEC-002',
    mutation: 'Add CIP details whose detail map is wrapped in tag 259.',
    apply: (t) => cipDetails(t, map([25, map([0, int(1)], [1, tagged(259, map([0, text('Project')]))])])),
  },
  {
    id: 'envelope/tag-in-unknown-key',
    question: 'Does the validator refuse a tag even inside a registration key it would otherwise ignore?',
    base: 'base/v1-native-sig',
    target: 'DEC-002',
    mutation: 'Add registration key 3 holding the integer 0 wrapped in tag 1.',
    apply: (t) => set(registration(t), 3, tagged(1, int(0))),
  },
  {
    id: 'envelope/byte-string-65-bytes',
    question: 'Does the validator refuse a byte string of 65 bytes, longer than any a metadatum may hold?',
    base: 'base/v1-native-sig',
    target: 'DEC-002',
    mutation: 'Add registration key 3 holding a byte string of 65 zero bytes.',
    apply: (t) => set(registration(t), 3, bytes(new Uint8Array(65))),
  },
  {
    id: 'envelope/text-65-bytes',
    question: 'Does the validator refuse a text string of 65 bytes inside the oracle URI?',
    base: 'base/v1-native-sig',
    target: 'DEC-002',
    mutation: 'Add payload key 5 holding the URI ["https://", a 65-byte text].',
    apply: (t) => set(payload(t), 5, arr(text('https://'), text('a'.repeat(65)))),
  },
  {
    id: 'envelope/text-invalid-utf8',
    question: 'Does the validator refuse a text string that is not valid UTF-8?',
    base: 'base/v1-native-sig',
    target: 'DEC-002',
    mutation: 'Add CIP details whose project name is a text string holding the bytes 0x42 0xff.',
    apply: (t) => cipDetails(t, cip25(map([0, { t: 'text', v: new Uint8Array([0x42, 0xff]) }]))),
  },
  {
    id: 'envelope/text-chunk-splits-character',
    question:
      'Does the validator refuse an indefinite-length text string whose chunks split one UTF-8 character between them?',
    base: 'base/v1-native-sig',
    target: 'DEC-002',
    mutation: 'Add CIP details whose project name "Café" is an indefinite-length text string in chunks of 4 and 1 bytes.',
    apply: (t) => cipDetails(t, cip25(map([0, chunked(text('Café'), [4, 1])]))),
  },
  {
    id: 'envelope/float-in-unknown-key',
    question: 'Does the validator refuse a floating-point number even inside a registration key it would otherwise ignore?',
    base: 'base/v1-native-sig',
    target: 'DEC-002',
    mutation: 'Add registration key 3 holding the 64-bit float 100000000.0.',
    apply: (t) => set(registration(t), 3, raw('fb4197d78400000000')),
  },
  {
    id: 'envelope/simple-value',
    question: 'Does the validator refuse the simple value true anywhere in the metadatum?',
    base: 'base/v1-native-sig',
    target: 'DEC-002',
    mutation: 'Add registration key 3 holding the simple value true.',
    apply: (t) => set(registration(t), 3, raw('f5')),
  },
  {
    id: 'envelope/duplicate-payload-key',
    question: 'Does the validator refuse a payload that has key 4 twice?',
    base: 'base/v1-native-sig',
    target: 'DEC-003',
    mutation: 'Append a second payload entry with key 4 and the same nonce.',
    apply: (t) => {
      payload(t).entries.push([int(4), int(NONCE)]);
    },
  },
  {
    id: 'envelope/duplicate-key-different-widths',
    question: 'Does the validator treat key 2 and key 2 written with a one-byte argument as the same key?',
    base: 'base/v1-native-sig',
    target: 'DEC-003',
    mutation: 'Append a second feature-set entry whose key 2 is written with a one-byte argument.',
    apply: (t) => {
      payload(t).entries.push([int(2, 1), arr(int(25))]);
    },
  },
  {
    id: 'envelope/duplicate-unknown-registration-key',
    question: 'Does the validator refuse a registration with two equal unknown keys?',
    base: 'base/v1-native-sig',
    target: 'DEC-003',
    mutation: 'Add two registration entries with key 9, holding 0 and 1.',
    apply: (t) => {
      registration(t).entries.push([int(9), int(0)], [int(9), int(1)]);
    },
  },
  {
    id: 'envelope/duplicate-unknown-payload-key',
    question: 'Does the validator refuse a payload with two equal text keys?',
    base: 'base/v1-native-sig',
    target: 'DEC-003',
    mutation: 'Append two payload entries with the text key "note".',
    apply: (t) => {
      payload(t).entries.push([text('note'), text('a')], [text('note'), text('b')]);
    },
  },
  {
    id: 'envelope/duplicate-key-in-witness',
    question: 'Does the validator refuse a COSE witness map that has key 2 twice?',
    base: 'base/v2-pool-cose',
    target: 'DEC-003',
    mutation: 'Append a second key 2 entry, holding a copy of the Sign1 array, to witness 0.',
    apply: (t) => {
      asMap(witness(t, 0)).entries.push([int(2), structuredClone(coseSign1(t, 0))]);
    },
  },
  {
    id: 'envelope/v1-key-7-duplicate-inside',
    question:
      'Does the validator refuse a version-1 payload key 7 holding a map with a duplicate key, key 7 being in the core in every version?',
    base: 'base/v1-native-sig',
    target: 'DEC-003',
    mutation: 'Add payload key 7 holding the map {1: 0, 1: 0}.',
    apply: (t) => set(payload(t), 7, map([1, int(0)], [1, int(0)])),
  },
  // Step 1, permitted encodings.
  {
    id: 'envelope/indefinite-arrays-in-payload',
    question:
      'Does the validator accept a version-2 payload whose scope, feature set and method arrays have indefinite lengths?',
    base: 'base/v2-pool-cose',
    target: 'DEC-004',
    mutation: 'Write the scope, feature set and method arrays with indefinite lengths.',
    apply: (t) => {
      indef(scope(t));
      indef(asArray(get(payload(t), 2)));
      indef(asArray(get(payload(t), 3)));
    },
  },
  {
    id: 'envelope/indefinite-payload-map',
    question: 'Does the validator accept a version-1 payload map with an indefinite length, signed as received?',
    base: 'base/v1-native-sig',
    target: 'DEC-004',
    mutation: 'Write the payload map with an indefinite length.',
    apply: (t) => {
      indef(payload(t));
    },
  },
  {
    id: 'envelope/indefinite-registration-and-witnesses',
    question:
      'Does the validator accept a registration map, witness array and witness written with indefinite lengths?',
    base: 'base/v1-native-sig',
    target: 'DEC-004',
    mutation: 'Write the registration map, the witness array and witness 0 with indefinite lengths.',
    apply: (t) => {
      indef(registration(t));
      indef(witnesses(t));
      indef(asArray(witness(t, 0)));
    },
  },
  {
    id: 'envelope/non-shortest-nonce',
    question:
      'Does the validator accept a nonce written with an eight-byte argument, verifying the signature over the bytes as received?',
    base: 'base/v2-native-method-0',
    target: 'DEC-004',
    mutation: 'Write the nonce with an eight-byte argument.',
    apply: (t) => set(payload(t), 4, int(NONCE, 8)),
  },
  {
    id: 'envelope/non-shortest-version-key',
    question: 'Does the validator find key 0 and the version 2 when both are written with one-byte arguments?',
    base: 'base/v2-pool-cose',
    target: 'DEC-004',
    mutation: 'Write registration key 0 and its value 2 with one-byte arguments.',
    apply: (t) => {
      rekey(registration(t), 0, int(0, 1));
      set(registration(t), 0, int(2, 1));
    },
  },
  {
    id: 'envelope/chunked-byte-strings',
    question:
      'Does the validator accept a Calidus key, protected header, COSE payload and signature written as indefinite-length byte strings?',
    base: 'base/v2-pool-cose',
    target: 'DEC-004',
    mutation:
      'Write the Calidus key, the protected header, the COSE payload and the signature of witness 0 as indefinite-length byte strings of two chunks each.',
    apply: (t) => {
      chunked(asBytes(get(payload(t), 7)), [16, 16]);
      const s = coseSign1(t, 0);
      chunked(asBytes(s.items[0]), [20, 21]);
      chunked(asBytes(s.items[2]), [16, 16]);
      chunked(asBytes(s.items[3]), [32, 32]);
    },
  },
  // Step 2: envelope.
  {
    id: 'envelope/registration-array',
    question: 'Does the validator refuse a metadatum that is an array instead of a map?',
    base: 'base/v1-native-sig',
    target: 'ENV-001',
    mutation: 'Replace the registration map with an array of its values in order.',
    apply: (t) => arr(...registration(t).entries.map(([, v]) => v)),
  },
  {
    id: 'envelope/version-text',
    question: 'Does the validator refuse the version written as the text "1.0.0"?',
    base: 'base/v1-native-sig',
    target: 'ENV-002',
    mutation: 'Set key 0 to the text "1.0.0".',
    apply: (t) => set(registration(t), 0, text('1.0.0')),
  },
  {
    id: 'envelope/version-text-two',
    question: 'Does the validator refuse the version written as the text "2"?',
    base: 'base/v2-pool-cose',
    target: 'ENV-002',
    mutation: 'Set key 0 to the text "2".',
    apply: (t) => set(registration(t), 0, text('2')),
  },
  {
    id: 'envelope/unknown-registration-key',
    question: 'Does the validator ignore and report an unknown registration key?',
    base: 'base/v1-native-sig',
    target: 'ENV-003',
    mutation: 'Add registration key 3 holding the text "note".',
    apply: (t) => set(registration(t), 3, text('note')),
  },
  {
    id: 'envelope/text-key-one-registration',
    question:
      'Does the validator ignore a registration entry with the text key "1", which is not the payload key 1?',
    base: 'base/v1-native-sig',
    target: 'ENV-003',
    mutation: 'Add a registration entry with the text key "1" holding a copy of the payload.',
    apply: (t) => {
      registration(t).entries.push([text('1'), structuredClone(payload(t))]);
    },
  },
  {
    id: 'envelope/text-version-key',
    question:
      'Does the validator read a text key "0" as an unknown key, so a registration with no integer key 0 is version 1?',
    base: 'base/v2-native-method-0',
    target: 'ENV-003',
    mutation: 'Replace key 0 with the text key "0".',
    apply: (t) => rekey(registration(t), 0, text('0')),
  },
  {
    id: 'envelope/bytes-key-registration',
    question: 'Does the validator ignore a registration entry whose key is a byte string, reporting the key as CBOR?',
    base: 'base/v1-native-sig',
    target: 'ENV-003',
    mutation: "Add a registration entry whose key is the byte string h'01'.",
    apply: (t) => {
      registration(t).entries.push([bytes('01'), int(0)]);
    },
  },
  {
    id: 'envelope/negative-registration-key',
    question: 'Does the validator ignore and report the registration key -1?',
    base: 'base/v1-native-sig',
    target: 'ENV-003',
    mutation: 'Add registration key -1 holding 0.',
    apply: (t) => set(registration(t), -1, int(0)),
  },
  {
    id: 'envelope/registration-keys-reversed',
    question: 'Does the validator accept a registration whose keys are written in the order 2, 1, 0?',
    base: 'base/v2-pool-cose',
    target: 'ENV-004',
    mutation: 'Write the registration entries in the order 2, 1, 0.',
    apply: (t) => {
      registration(t).entries.reverse();
    },
  },
  // Step 3: version.
  {
    id: 'envelope/version-zero',
    question: 'Does the validator return unsupported for version 0?',
    base: 'base/v1-native-sig',
    target: 'VER-001',
    mutation: 'Set key 0 to 0.',
    apply: (t) => set(registration(t), 0, int(0)),
  },
  {
    id: 'envelope/version-three',
    question: 'Does the validator return unsupported for version 3?',
    base: 'base/v2-pool-cose',
    target: 'VER-001',
    mutation: 'Set key 0 to 3.',
    apply: (t) => set(registration(t), 0, int(3)),
  },
  {
    id: 'envelope/version-max',
    question: 'Does the validator return unsupported for the version 2^64-1?',
    base: 'base/v2-pool-cose',
    target: 'VER-001',
    mutation: 'Set key 0 to 2^64-1.',
    apply: (t) => set(registration(t), 0, int(U64_MAX)),
  },
  // Step 4: payload.
  {
    id: 'envelope/payload-missing',
    question: 'Does the validator refuse a registration without key 1?',
    base: 'base/v1-native-sig',
    target: 'PAY-001',
    mutation: 'Remove registration key 1.',
    apply: (t) => remove(registration(t), 1),
  },
  {
    id: 'envelope/payload-under-text-key',
    question: 'Does the validator refuse a registration whose payload is under the text key "1", as mainnet carries?',
    base: 'base/v2-pool-cose',
    target: 'PAY-001',
    mutation: 'Replace registration key 1 with the text key "1".',
    apply: (t) => rekey(registration(t), 1, text('1')),
  },
  {
    id: 'envelope/payload-array',
    question: 'Does the validator refuse a payload that is an array?',
    base: 'base/v1-native-sig',
    target: 'PAY-002',
    mutation: 'Replace the payload map with an array of its values in order.',
    apply: (t) => set(registration(t), 1, arr(...payload(t).entries.map(([, v]) => v))),
  },
  {
    id: 'envelope/nonce-missing',
    question: 'Does the validator refuse a payload without a nonce?',
    base: 'base/v1-native-sig',
    target: 'PAY-003',
    mutation: 'Remove payload key 4.',
    apply: (t) => remove(payload(t), 4),
  },
  {
    id: 'envelope/feature-set-missing',
    question: 'Does the validator refuse a payload without a feature set?',
    base: 'base/v2-pool-cose',
    target: 'PAY-003',
    mutation: 'Remove payload key 2.',
    apply: (t) => remove(payload(t), 2),
  },
  {
    id: 'envelope/nonce-under-text-key',
    question: 'Does the validator refuse a payload whose nonce is under the text key "4"?',
    base: 'base/v1-native-sig',
    target: 'PAY-003',
    mutation: 'Replace payload key 4 with the text key "4".',
    apply: (t) => rekey(payload(t), 4, text('4')),
  },
  {
    id: 'envelope/v2-payload-keys-out-of-order',
    question: 'Does the validator refuse a version-2 payload whose keys 3 and 4 are out of order?',
    base: 'base/v2-pool-cose',
    target: 'PAY-004',
    mutation: 'Swap the payload entries with keys 3 and 4.',
    apply: (t) => {
      const p = payload(t);
      const i = entryIndex(p, 3);
      const j = entryIndex(p, 4);
      const tmp = p.entries[i] as [Node, Node];
      p.entries[i] = p.entries[j] as [Node, Node];
      p.entries[j] = tmp;
    },
  },
  {
    id: 'envelope/v2-key-order-inside-cip-details',
    question:
      'Does the validator refuse a version-2 payload with keys out of order inside the CIP details, content it would otherwise drop?',
    base: 'base/v2-native-cose',
    target: 'PAY-004',
    mutation: 'Add CIP details whose detail map has keys 1 then 0.',
    apply: (t) => cipDetails(t, cip25(map([1, text('b')], [0, text('a')]))),
  },
  {
    id: 'envelope/v2-key-order-inside-unknown-key',
    question: 'Does the validator refuse a version-2 payload with keys out of order inside an unknown payload key?',
    base: 'base/v2-pool-cose',
    target: 'PAY-004',
    mutation: 'Append payload key 8 holding the map {2: 0, 1: 0}.',
    apply: (t) => set(payload(t), 8, map([2, int(0)], [1, int(0)])),
  },
  {
    id: 'envelope/v2-negative-key-after-positive',
    question: 'Does the validator refuse a version-2 nested map whose key -1 follows key 1?',
    base: 'base/v2-native-cose',
    target: 'PAY-004',
    mutation: 'Add CIP details whose detail map has keys 1 then -1.',
    apply: (t) => cipDetails(t, cip25(map([1, text('a')], [-1, text('b')]))),
  },
  {
    id: 'envelope/v2-duplicate-key-in-cip-details',
    question:
      'Does the validator refuse a version-2 payload with a duplicate integer key inside the CIP details, which breaks the key order?',
    base: 'base/v2-native-cose',
    target: 'PAY-004',
    mutation: 'Add CIP details whose detail map has key 0 twice.',
    apply: (t) => cipDetails(t, cip25(map([0, text('a')], [0, text('b')]))),
  },
  {
    id: 'envelope/feature-set-not-array',
    question: 'Does the validator refuse a feature set written as a bare integer?',
    base: 'base/v1-native-sig',
    target: 'PAY-005',
    mutation: 'Set payload key 2 to the integer 25.',
    apply: (t) => set(payload(t), 2, int(25)),
  },
  {
    id: 'envelope/feature-set-text',
    question: 'Does the validator refuse a feature set holding the text "25"?',
    base: 'base/v1-native-sig',
    target: 'PAY-005',
    mutation: 'Set the feature set to ["25"].',
    apply: (t) => set(payload(t), 2, arr(text('25'))),
  },
  {
    id: 'envelope/feature-set-negative',
    question: 'Does the validator refuse a feature set holding -1?',
    base: 'base/v1-native-sig',
    target: 'PAY-005',
    mutation: 'Set the feature set to [-1].',
    apply: (t) => set(payload(t), 2, arr(int(-1))),
  },
  {
    id: 'envelope/nonce-text',
    question: 'Does the validator refuse a nonce written as text?',
    base: 'base/v1-native-sig',
    target: 'PAY-006',
    mutation: 'Set the nonce to the text "100000000".',
    apply: (t) => set(payload(t), 4, text(String(NONCE))),
  },
  {
    id: 'envelope/nonce-negative',
    question: 'Does the validator refuse a negative nonce in a version-1 policy registration?',
    base: 'base/v1-native-sig',
    target: 'PAY-006',
    mutation: 'Set the nonce to -1.',
    apply: (t) => set(payload(t), 4, int(-1)),
  },
  {
    id: 'envelope/nonce-negative-v2-pool',
    question:
      'Does the validator refuse a version-2 stake-pool registration whose nonce is -5804080, the negative value mainnet pool registrations carry?',
    base: 'base/v2-pool-cose',
    target: 'PAY-006',
    mutation: 'Set the nonce to -5804080.',
    apply: (t) => set(payload(t), 4, int(-5_804_080)),
  },
  {
    id: 'envelope/nonce-negative-v2-pool-method-0',
    question: 'Does the validator refuse a negative nonce in a version-2 stake-pool registration with method 0?',
    base: 'base/v2-pool-method-0',
    target: 'PAY-006',
    mutation: 'Set the nonce to -1.',
    apply: (t) => set(payload(t), 4, int(-1)),
  },
  {
    id: 'envelope/nonce-bytes',
    question: 'Does the validator refuse a nonce written as a byte string?',
    base: 'base/v1-native-sig',
    target: 'PAY-006',
    mutation: 'Set the nonce to the eight-byte string holding 100000000 big-endian.',
    apply: (t) => set(payload(t), 4, bytes('0000000005f5e100')),
  },
  {
    id: 'calidus/key-31-bytes',
    question: 'Does the validator refuse a Calidus key of 31 bytes?',
    base: 'base/v2-pool-cose',
    target: 'PAY-007',
    mutation: 'Remove the last byte of the Calidus key.',
    apply: (t) => {
      const k = asBytes(get(payload(t), 7));
      k.v = k.v.slice(0, 31);
    },
  },
  {
    id: 'calidus/key-64-bytes',
    question: 'Does the validator refuse a Calidus key of 64 bytes?',
    base: 'base/v2-pool-cose',
    target: 'PAY-007',
    mutation: 'Set the Calidus key to 64 bytes: the key written twice.',
    apply: (t) => {
      const k = asBytes(get(payload(t), 7));
      const v = new Uint8Array(64);
      v.set(k.v);
      v.set(k.v, 32);
      k.v = v;
    },
  },
  {
    id: 'calidus/key-hex-text',
    question: 'Does the validator refuse a Calidus key written as its hexadecimal text?',
    base: 'base/v2-pool-cose',
    target: 'PAY-007',
    mutation: 'Replace the Calidus key with its 64-character hexadecimal text.',
    apply: (t) => set(payload(t), 7, text(hexText(asBytes(get(payload(t), 7)).v))),
  },
  {
    id: 'envelope/unknown-payload-key',
    question: 'Does the validator ignore and report an unknown payload key in version 2?',
    base: 'base/v2-pool-cose',
    target: 'PAY-008',
    mutation: 'Append payload key 8 holding the text "note".',
    apply: (t) => set(payload(t), 8, text('note')),
  },
  {
    id: 'envelope/payload-key-zero',
    question: 'Does the validator ignore and report payload key 0, which the payload does not define?',
    base: 'base/v2-pool-cose',
    target: 'PAY-008',
    mutation: 'Insert payload key 0 holding 1 before key 1.',
    apply: (t) => {
      payload(t).entries.unshift([int(0), int(1)]);
    },
  },
  {
    id: 'calidus/v1-key-7-ignored',
    question: 'Does the validator ignore payload key 7 in version 1, recording no Calidus key?',
    base: 'base/v1-native-sig',
    target: 'PAY-008',
    mutation: 'Add payload key 7 holding the public key of calidus-0.',
    apply: (t, m) => set(payload(t), 7, bytes(m.key('calidus-0').publicKey)),
  },
  {
    id: 'calidus/v1-key-7-malformed-ignored',
    question: 'Does the validator ignore a version-1 payload key 7 of 31 bytes rather than refuse it?',
    base: 'base/v1-native-sig',
    target: 'PAY-008',
    mutation: 'Add payload key 7 holding the first 31 bytes of the public key of calidus-0.',
    apply: (t, m) => set(payload(t), 7, bytes(m.key('calidus-0').publicKey.slice(0, 31))),
  },
  {
    id: 'calidus/text-key-seven',
    question:
      'Does the validator ignore a Calidus key under the text key "7", recording no Calidus key?',
    base: 'base/v2-pool-cose',
    target: 'PAY-008',
    mutation: 'Replace payload key 7 with the text key "7".',
    apply: (t) => rekey(payload(t), 7, text('7')),
  },
  {
    id: 'envelope/oracle-uri-scheme-four-bytes',
    question: 'Does the validator drop an oracle URI whose scheme is 4 bytes, shorter than the CDDL allows?',
    base: 'base/v2-native-cose',
    target: 'PAY-009',
    mutation: 'Add payload key 5 holding ["ipfs", "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi"].',
    apply: (t) =>
      set(payload(t), 5, arr(text('ipfs'), text('bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi'))),
  },
  {
    id: 'envelope/oracle-uri-empty-array',
    question: 'Does the validator drop an oracle URI that is an empty array?',
    base: 'base/v1-native-sig',
    target: 'PAY-009',
    mutation: 'Add payload key 5 holding [].',
    apply: (t) => set(payload(t), 5, arr()),
  },
  {
    id: 'envelope/oracle-uri-empty-text',
    question: 'Does the validator drop an oracle URI that is an empty text string?',
    base: 'base/v1-native-sig',
    target: 'PAY-009',
    mutation: 'Add payload key 5 holding the empty text "".',
    apply: (t) => set(payload(t), 5, text('')),
  },
  {
    id: 'envelope/oracle-uri-single-part',
    question: 'Does the validator drop an oracle URI written as one text string in an array?',
    base: 'base/v1-native-sig',
    target: 'PAY-009',
    mutation: 'Add payload key 5 holding ["https://example.com/oracle.json"].',
    apply: (t) => set(payload(t), 5, arr(text('https://example.com/oracle.json'))),
  },
  {
    id: 'envelope/oracle-uri-map',
    question: 'Does the validator drop an oracle URI that is a map?',
    base: 'base/v2-native-cose',
    target: 'PAY-009',
    mutation: 'Add payload key 5 holding {0: "https://", 1: "example.com"}.',
    apply: (t) => set(payload(t), 5, map([0, text('https://')], [1, text('example.com')])),
  },
  {
    id: 'envelope/cip-details-text-key',
    question: 'Does the validator drop CIP details keyed by the text "25"?',
    base: 'base/v1-native-sig',
    target: 'PAY-010',
    mutation: 'Add payload key 6 holding {"25": {0: 1, 1: {0: "Project"}}}.',
    apply: (t) => cipDetails(t, map([text('25'), map([0, int(1)], [1, map([0, text('Project')])])])),
  },
  {
    id: 'envelope/cip-details-not-map',
    question: 'Does the validator drop CIP details that are an array?',
    base: 'base/v1-native-sig',
    target: 'PAY-010',
    mutation: 'Add payload key 6 holding [25].',
    apply: (t) => cipDetails(t, arr(int(25))),
  },
  {
    id: 'envelope/cip-details-duplicate-key-v1',
    question: 'Does the validator drop version-1 CIP details holding a nested map with a duplicate key?',
    base: 'base/v1-native-sig',
    target: 'PAY-010',
    mutation: 'Add CIP details whose detail map has key 0 twice.',
    apply: (t) => cipDetails(t, cip25(map([0, text('a')], [0, text('b')]))),
  },
  {
    id: 'envelope/cip-details-duplicate-cip-v1',
    question: 'Does the validator drop version-1 CIP details that have key 25 twice?',
    base: 'base/v1-native-sig',
    target: 'PAY-010',
    mutation: 'Add payload key 6 holding a map with two entries for key 25.',
    apply: (t) =>
      cipDetails(
        t,
        map(
          [25, map([0, int(1)], [1, map([0, text('a')])])],
          [25, map([0, int(1)], [1, map([0, text('b')])])],
        ),
      ),
  },
  {
    id: 'envelope/cip-details-duplicate-text-key-v2',
    question:
      'Does the validator drop version-2 CIP details holding a map with a duplicate text key, which the key order does not constrain?',
    base: 'base/v2-native-cose',
    target: 'PAY-010',
    mutation: 'Add CIP details whose detail map has the text key "name" twice.',
    apply: (t) => cipDetails(t, cip25(map([text('name'), text('a')], [text('name'), text('b')]))),
  },
  {
    id: 'envelope/v1-payload-keys-descending',
    question: 'Does the validator accept a version-1 payload whose keys are written in descending order?',
    base: 'base/v1-native-sig',
    target: 'PAY-011',
    mutation: 'Write the payload entries in the order 4, 3, 2, 1.',
    apply: (t) => {
      payload(t).entries.reverse();
    },
  },
  {
    id: 'pool/non-empty-feature-set',
    question: 'Does the validator accept a stake-pool registration with a non-empty feature set?',
    base: 'base/v2-pool-cose',
    target: 'PAY-012',
    mutation: 'Set the feature set to [25].',
    apply: (t) => set(payload(t), 2, arr(int(25))),
  },
  // Step 5: scope.
  {
    id: 'envelope/scope-not-array',
    question: 'Does the validator refuse a scope that is a bare byte string?',
    base: 'base/v1-native-sig',
    target: 'SCP-001',
    mutation: 'Set payload key 1 to the policy id as a byte string.',
    apply: (t) => set(payload(t), 1, bytes(asBytes(scope(t).items[1]).v)),
  },
  {
    id: 'envelope/scope-empty',
    question: 'Does the validator refuse an empty scope array?',
    base: 'base/v2-pool-cose',
    target: 'SCP-001',
    mutation: 'Set payload key 1 to [].',
    apply: (t) => set(payload(t), 1, arr()),
  },
  {
    id: 'envelope/scope-type-text',
    question: 'Does the validator refuse a scope whose type is the text "0"?',
    base: 'base/v1-native-sig',
    target: 'SCP-001',
    mutation: 'Replace the scope type 0 with the text "0".',
    apply: (t) => {
      scope(t).items[0] = text('0');
    },
  },
  {
    id: 'pool/v1-pool-scope',
    question: 'Does the validator return unsupported for a stake-pool scope in a version-1 registration?',
    base: 'base/v2-pool-method-0',
    target: 'SCP-002',
    mutation: 'Set key 0 to 1.',
    apply: (t) => set(registration(t), 0, int(1)),
  },
  {
    id: 'pool/no-version-key',
    question:
      'Does the validator read a stake-pool registration without key 0 as version 1 and return unsupported, as for three mainnet registrations?',
    base: 'base/v2-pool-method-0',
    target: 'SCP-002',
    mutation: 'Remove key 0.',
    apply: (t) => remove(registration(t), 0),
  },
  {
    id: 'pool/text-version-key',
    question:
      'Does the validator read a stake-pool registration whose version key is the text "0" as version 1 and return unsupported?',
    base: 'base/v2-pool-method-0',
    target: 'SCP-002',
    mutation: 'Replace key 0 with the text key "0".',
    apply: (t) => rekey(registration(t), 0, text('0')),
  },
  {
    id: 'envelope/scope-type-two',
    question: 'Does the validator return unsupported for scope type 2?',
    base: 'base/v2-pool-cose',
    target: 'SCP-002',
    mutation: 'Set the scope type to 2.',
    apply: (t) => {
      scope(t).items[0] = int(2);
    },
  },
  {
    id: 'native-script/scope-four-elements',
    question: 'Does the validator refuse a native-script scope with a fourth element?',
    base: 'base/v1-native-sig',
    target: 'SCP-003',
    mutation: 'Append 0 to the scope.',
    apply: (t) => {
      scope(t).items.push(int(0));
    },
  },
  {
    id: 'native-script/scope-without-chunks',
    question: 'Does the validator refuse a native-script scope that carries no script?',
    base: 'base/v1-native-sig',
    target: 'SCP-003',
    mutation: 'Remove the chunk array from the scope.',
    apply: (t) => {
      scope(t).items.pop();
    },
  },
  {
    id: 'native-script/policy-id-hex-text',
    question: 'Does the validator refuse a policy id written as hexadecimal text?',
    base: 'base/v1-native-sig',
    target: 'SCP-003',
    mutation: 'Replace the policy id with its 56-character hexadecimal text.',
    apply: (t) => {
      scope(t).items[1] = text(hexText(asBytes(scope(t).items[1]).v));
    },
  },
  {
    id: 'native-script/script-bare-bytes',
    question: 'Does the validator refuse a script carried as a bare byte string instead of an array of chunks?',
    base: 'base/v1-native-sig',
    target: 'SCP-004',
    mutation: 'Replace the chunk array with its single chunk.',
    apply: (t) => {
      const s = scope(t);
      s.items[2] = asArray(s.items[2]).items[0] as Node;
    },
  },
  {
    id: 'native-script/no-chunks',
    question: 'Does the validator refuse an empty chunk array?',
    base: 'base/v1-native-sig',
    target: 'SCP-005',
    mutation: 'Replace the chunk array with [].',
    apply: (t) => {
      scope(t).items[2] = arr();
    },
  },
  {
    id: 'native-script/empty-chunk',
    question: 'Does the validator refuse a chunk array that includes an empty byte string?',
    base: 'base/v1-native-sig',
    target: 'SCP-005',
    mutation: 'Append an empty byte string to the chunk array.',
    apply: (t) => {
      asArray(scope(t).items[2]).items.push(bytes(''));
    },
  },
  {
    id: 'native-script/chunk-hex-text',
    question: 'Does the validator refuse a script chunk written as hexadecimal text?',
    base: 'base/v1-native-sig',
    target: 'SCP-005',
    mutation: 'Replace the chunk with the hexadecimal text of the script.',
    apply: (t) => {
      const chunks = asArray(scope(t).items[2]);
      chunks.items[0] = text(hexText(asBytes(chunks.items[0]).v));
    },
  },
  {
    id: 'native-script/script-trailing-byte',
    question:
      'Does the validator refuse a script followed by an extra byte, even when the policy id is the hash of those bytes?',
    base: 'base/v1-native-sig',
    target: 'SCP-006',
    mutation: 'Append the byte 0x00 to the script and set the policy id to the hash of the result.',
    apply: (t, m) => {
      const s = scriptBytes({ sig: 'policy-0' }, m.ring);
      const extended = new Uint8Array(s.length + 1);
      extended.set(s);
      set(payload(t), 1, nativeScope(extended));
    },
  },
  {
    id: 'native-script/script-unknown-type',
    question: 'Does the validator refuse a script node of type 6?',
    base: 'base/v1-native-sig',
    target: 'SCP-006',
    mutation: 'Replace the script with [6, 0] and set the policy id to its hash.',
    apply: (t) => set(payload(t), 1, nativeScope(encodeBytes(arr(int(6), int(0))))),
  },
  {
    id: 'native-script/script-key-hash-27-bytes',
    question: 'Does the validator refuse a signature script whose key hash is 27 bytes?',
    base: 'base/v1-native-sig',
    target: 'SCP-006',
    mutation: 'Replace the script with [0, the first 27 bytes of the key hash] and set the policy id to its hash.',
    apply: (t, m) =>
      set(payload(t), 1, nativeScope(encodeBytes(arr(int(0), bytes(m.key('policy-0').keyHash.slice(0, 27)))))),
  },
  {
    id: 'native-script/at-least-beyond-int64',
    question: 'Does the validator refuse an at-least script whose threshold 2^63 is outside int64?',
    base: 'base/v1-native-sig',
    target: 'SCP-006',
    mutation: 'Replace the script with [3, 2^63, [sig policy-0]] and set the policy id to its hash.',
    apply: (t, m) =>
      set(
        payload(t),
        1,
        nativeScope(encodeBytes(arr(int(3), int(2n ** 63n), arr(arr(int(0), bytes(m.key('policy-0').keyHash)))))),
      ),
  },
  {
    id: 'native-script/script-with-tag',
    question: 'Does the validator refuse a script containing a tag?',
    base: 'base/v1-native-sig',
    target: 'SCP-006',
    mutation: 'Wrap the key hash of the script in tag 24 and set the policy id to the hash of the new script.',
    apply: (t, m) =>
      set(payload(t), 1, nativeScope(encodeBytes(arr(int(0), tagged(24, bytes(m.key('policy-0').keyHash)))))),
  },
  {
    id: 'native-script/script-hex-text-bytes',
    question:
      "Does the validator refuse chunks holding the ASCII bytes of the script's hexadecimal text rather than the script itself?",
    base: 'base/v1-native-sig',
    target: 'SCP-006',
    mutation: "Replace the chunks with the ASCII bytes of the script's hexadecimal text and set the policy id to their hash.",
    apply: (t) => {
      const s = scope(t);
      const script = asBytes(asArray(s.items[2]).items[0]).v;
      set(payload(t), 1, nativeScope(new TextEncoder().encode(hexText(script))));
    },
  },
  {
    id: 'native-script/policy-of-another-script',
    question:
      'Does the validator refuse a registration that carries its own script under the policy id of another script?',
    base: 'base/v1-native-sig',
    target: 'SCP-007',
    mutation: 'Replace the policy id with the policy id of the script sig policy-1.',
    apply: (t, m) => {
      scope(t).items[1] = bytes(policyIdOf(scriptBytes({ sig: 'policy-1' }, m.ring)));
    },
  },
  {
    id: 'native-script/reencoded-script',
    question:
      'Does the validator hash the script bytes as received, refusing a script re-encoded with indefinite lengths under the policy id of its definite encoding?',
    base: 'base/v1-native-sig',
    target: 'SCP-007',
    mutation: 'Re-encode the script with indefinite-length arrays, keeping the policy id of the definite encoding.',
    apply: (t, m) => {
      scope(t).items[2] = arr(...chunk(scriptBytes({ sig: 'policy-0' }, m.ring, 'indefinite')));
    },
  },
  {
    id: 'native-script/hash-without-prefix',
    question: 'Does the validator refuse a policy id computed without the 0x00 prefix byte?',
    base: 'base/v1-native-sig',
    target: 'SCP-007',
    mutation: 'Replace the policy id with blake2b-224 of the script bytes alone.',
    apply: (t, m) => {
      scope(t).items[1] = bytes(blake2b224(scriptBytes({ sig: 'policy-0' }, m.ring)));
    },
  },
  {
    id: 'pool/pool-scope-three-elements',
    question: 'Does the validator refuse a stake-pool scope with a third element?',
    base: 'base/v2-pool-cose',
    target: 'SCP-008',
    mutation: 'Append an empty array to the scope.',
    apply: (t) => {
      scope(t).items.push(arr());
    },
  },
  {
    id: 'pool/pool-id-bech32-text',
    question: 'Does the validator refuse a pool id written as its bech32 text?',
    base: 'base/v2-pool-cose',
    target: 'SCP-008',
    mutation: 'Replace the pool id with its bech32 text, human-readable part "pool".',
    apply: (t) => {
      scope(t).items[1] = text(poolBech32(asBytes(scope(t).items[1]).v));
    },
  },
  // Step 6: method.
  {
    id: 'envelope/method-not-array',
    question: 'Does the validator refuse a validation method written as a bare integer?',
    base: 'base/v1-native-sig',
    target: 'MTH-001',
    mutation: 'Set payload key 3 to the integer 0.',
    apply: (t) => set(payload(t), 3, int(0)),
  },
  {
    id: 'envelope/method-empty',
    question: 'Does the validator refuse an empty validation method array?',
    base: 'base/v1-native-sig',
    target: 'MTH-001',
    mutation: 'Set payload key 3 to [].',
    apply: (t) => set(payload(t), 3, arr()),
  },
  {
    id: 'envelope/method-text',
    question: 'Does the validator refuse a validation method whose first element is the text "2"?',
    base: 'base/v2-pool-cose',
    target: 'MTH-001',
    mutation: 'Set payload key 3 to ["2"].',
    apply: (t) => set(payload(t), 3, arr(text('2'))),
  },
  {
    id: 'envelope/method-beacon',
    question: 'Does the validator return unsupported for validation method 1, the beacon token?',
    base: 'base/v1-native-sig',
    target: 'MTH-002',
    mutation: 'Set the validation method to [1].',
    apply: (t) => set(payload(t), 3, arr(int(1))),
  },
  {
    id: 'envelope/v1-method-cose',
    question: 'Does the validator return unsupported for method 2 with a COSE witness in a version-1 registration?',
    base: 'base/v2-native-cose',
    target: 'MTH-002',
    mutation: 'Set key 0 to 1.',
    apply: (t) => set(registration(t), 0, int(1)),
  },
  {
    id: 'envelope/method-three',
    question: 'Does the validator return unsupported for validation method 3?',
    base: 'base/v2-pool-cose',
    target: 'MTH-002',
    mutation: 'Set the validation method to [3].',
    apply: (t) => set(payload(t), 3, arr(int(3))),
  },
  {
    id: 'envelope/method-zero-with-context',
    question: 'Does the validator refuse method 0 carrying a context entry?',
    base: 'base/v1-native-sig',
    target: 'MTH-003',
    mutation: 'Set the validation method to [0, "ed25519"].',
    apply: (t) => set(payload(t), 3, arr(int(0), text('ed25519'))),
  },
  {
    id: 'witness-cose/method-two-with-context',
    question: 'Does the validator refuse method 2 carrying a context entry?',
    base: 'base/v2-pool-cose',
    target: 'MTH-003',
    mutation: "Set the validation method to [2, h'00'].",
    apply: (t) => set(payload(t), 3, arr(int(2), bytes('00'))),
  },
  // Step 7: witness.
  {
    id: 'envelope/witnesses-missing',
    question: 'Does the validator refuse a registration without key 2?',
    base: 'base/v1-native-sig',
    target: 'WIT-001',
    mutation: 'Remove registration key 2.',
    apply: (t) => remove(registration(t), 2),
  },
  {
    id: 'envelope/witnesses-under-text-key',
    question: 'Does the validator refuse a registration whose witnesses are under the text key "2"?',
    base: 'base/v2-pool-cose',
    target: 'WIT-001',
    mutation: 'Replace registration key 2 with the text key "2".',
    apply: (t) => rekey(registration(t), 2, text('2')),
  },
  {
    id: 'envelope/witnesses-empty',
    question: 'Does the validator refuse an empty witness array?',
    base: 'base/v1-native-sig',
    target: 'WIT-002',
    mutation: 'Set registration key 2 to [].',
    apply: (t) => set(registration(t), 2, arr()),
  },
  {
    id: 'envelope/witnesses-map',
    question: 'Does the validator refuse witnesses carried in a map?',
    base: 'base/v1-native-sig',
    target: 'WIT-002',
    mutation: 'Set registration key 2 to {0: witness 0}.',
    apply: (t) => set(registration(t), 2, map([0, witness(t, 0)])),
  },
  {
    id: 'witness-ed25519/cose-witness-under-method-0',
    question: 'Does the validator refuse a COSE witness under method 0?',
    base: 'base/v2-native-method-0',
    target: 'WIT-003',
    mutation: 'Replace witness 0 with a COSE witness from the same key.',
    apply: (t, m) => {
      witnesses(t).items[0] = coseWitness('policy-0', m.ring);
    },
  },
  {
    id: 'witness-cose/array-witness-under-method-2',
    question: 'Does the validator refuse a version-1 array witness under method 2?',
    base: 'base/v2-pool-cose',
    target: 'WIT-003',
    mutation: 'Replace witness 0 with an array witness from the same key.',
    apply: (t, m) => {
      witnesses(t).items[0] = v1Witness('pool-cold-0', m.ring);
    },
  },
  {
    id: 'witness-ed25519/unwrapped-witness',
    question: 'Does the validator refuse a witness array that holds the key and signature directly?',
    base: 'base/v1-native-sig',
    target: 'WIT-003',
    mutation: 'Replace the witness array with the elements of witness 0.',
    apply: (t) => set(registration(t), 2, asArray(witness(t, 0))),
  },
  {
    id: 'witness-ed25519/key-28-bytes',
    question: "Does the validator refuse a witness whose public key is the key's 28-byte hash?",
    base: 'base/v1-native-sig',
    target: 'WIT-004',
    mutation: 'Replace the public key of witness 0 with its blake2b-224 hash.',
    apply: (t, m) => {
      asArray(witness(t, 0)).items[0] = bytes(m.key('policy-0').keyHash);
    },
  },
  {
    id: 'witness-ed25519/three-elements',
    question: 'Does the validator refuse a version-1 witness with a third element?',
    base: 'base/v1-native-sig',
    target: 'WIT-004',
    mutation: 'Append 0 to witness 0.',
    apply: (t) => {
      asArray(witness(t, 0)).items.push(int(0));
    },
  },
  {
    id: 'witness-ed25519/signature-63-bytes',
    question: 'Does the validator refuse a version-1 witness whose signature is 63 bytes?',
    base: 'base/v1-native-sig',
    target: 'WIT-004',
    mutation: 'Remove the last byte of the signature of witness 0.',
    apply: (t) => {
      asArray(witness(t, 0)).items[1] = plainBytes(v1Signature(t).v.slice(0, 63));
    },
  },
  {
    id: 'witness-ed25519/key-hex-text',
    question: 'Does the validator refuse a version-1 witness whose public key is hexadecimal text?',
    base: 'base/v1-native-sig',
    target: 'WIT-004',
    mutation: 'Replace the public key of witness 0 with its 64-character hexadecimal text.',
    apply: (t, m) => {
      asArray(witness(t, 0)).items[0] = text(hexText(m.key('policy-0').publicKey));
    },
  },
  {
    id: 'witness-ed25519/extended-key',
    question: 'Does the validator refuse a version-1 witness carrying a 64-byte extended public key?',
    base: 'base/v1-native-sig',
    target: 'WIT-004',
    mutation: 'Append 32 zero bytes, a chain code, to the public key of witness 0.',
    apply: (t, m) => {
      const v = new Uint8Array(64);
      v.set(m.key('policy-0').publicKey);
      asArray(witness(t, 0)).items[0] = bytes(v);
    },
  },
  {
    id: 'witness-cose/type-text',
    question: 'Does the validator refuse a COSE witness whose type at key 0 is the text "0"?',
    base: 'base/v2-pool-cose',
    target: 'WIT-005',
    mutation: 'Insert witness key 0 holding the text "0".',
    apply: (t) => {
      asMap(witness(t, 0)).entries.unshift([int(0), text('0')]);
    },
  },
  {
    id: 'witness-cose/type-negative',
    question: 'Does the validator refuse a COSE witness whose type at key 0 is -1?',
    base: 'base/v2-native-cose',
    target: 'WIT-005',
    mutation: 'Insert witness key 0 holding -1.',
    apply: (t) => {
      asMap(witness(t, 0)).entries.unshift([int(0), int(-1)]);
    },
  },
  {
    id: 'witness-cose/type-one',
    question: 'Does the validator return unsupported for witness type 1?',
    base: 'base/v2-pool-cose',
    target: 'WIT-006',
    mutation: 'Insert witness key 0 holding 1.',
    apply: (t) => {
      asMap(witness(t, 0)).entries.unshift([int(0), int(1)]);
    },
  },
  {
    id: 'witness-cose/extra-witness-key',
    question: 'Does the validator refuse a COSE witness with a key other than 0, 1 and 2?',
    base: 'base/v2-pool-cose',
    target: 'WIT-007',
    mutation: 'Append witness key 3 holding 0.',
    apply: (t) => set(asMap(witness(t, 0)), 3, int(0)),
  },
  {
    id: 'witness-cose/text-witness-keys',
    question: 'Does the validator refuse a COSE witness keyed by the text "1" and "2"?',
    base: 'base/v2-pool-cose',
    target: 'WIT-007',
    mutation: 'Replace witness keys 1 and 2 with the text keys "1" and "2".',
    apply: (t) => {
      const w = asMap(witness(t, 0));
      rekey(w, 1, text('1'));
      rekey(w, 2, text('2'));
    },
  },
  {
    id: 'witness-cose/sign1-as-map',
    question: 'Does the validator refuse a COSE witness whose key 2 is a map?',
    base: 'base/v2-pool-cose',
    target: 'WIT-007',
    mutation: 'Replace the Sign1 array of witness 0 with a map from index to element.',
    apply: (t) => {
      const s = coseSign1(t, 0);
      set(asMap(witness(t, 0)), 2, map(...s.items.map((item, i): [number, Node] => [i, item])));
    },
  },
  {
    id: 'witness-cose/key-missing',
    question: 'Does the validator refuse a COSE witness without its COSE key?',
    base: 'base/v2-pool-cose',
    target: 'WIT-007',
    mutation: 'Remove witness key 1.',
    apply: (t) => remove(asMap(witness(t, 0)), 1),
  },
  {
    id: 'witness-cose/key-alg-es256',
    question: 'Does the validator refuse a COSE key whose algorithm is -7 (ES256)?',
    base: 'base/v2-pool-cose',
    target: 'WIT-008',
    mutation: 'Set COSE key entry 3 to -7.',
    apply: (t) => set(coseKey(t, 0), 3, int(-7)),
  },
  {
    id: 'witness-cose/key-curve-x25519',
    question: 'Does the validator refuse a COSE key whose curve is 4 (X25519)?',
    base: 'base/v2-pool-cose',
    target: 'WIT-008',
    mutation: 'Set COSE key entry -1 to 4.',
    apply: (t) => set(coseKey(t, 0), -1, int(4)),
  },
  {
    id: 'witness-cose/key-type-ec2',
    question: 'Does the validator refuse a COSE key whose key type is 2 (EC2)?',
    base: 'base/v2-pool-cose',
    target: 'WIT-008',
    mutation: 'Set COSE key entry 1 to 2.',
    apply: (t) => set(coseKey(t, 0), 1, int(2)),
  },
  {
    id: 'witness-cose/key-missing-curve',
    question: 'Does the validator refuse a COSE key without its curve entry?',
    base: 'base/v2-pool-cose',
    target: 'WIT-008',
    mutation: 'Remove COSE key entry -1.',
    apply: (t) => remove(coseKey(t, 0), -1),
  },
  {
    id: 'witness-cose/key-extra-kid',
    question: 'Does the validator refuse a COSE key with a fifth entry, a key id at key 2?',
    base: 'base/v2-pool-cose',
    target: 'WIT-008',
    mutation: "Append COSE key entry 2 holding h'00'.",
    apply: (t) => set(coseKey(t, 0), 2, bytes('00')),
  },
  {
    id: 'witness-cose/key-text-label',
    question: 'Does the validator refuse a COSE key whose public key is under the text key "-2"?',
    base: 'base/v2-pool-cose',
    target: 'WIT-008',
    mutation: 'Replace COSE key entry -2 with the text key "-2".',
    apply: (t) => rekey(coseKey(t, 0), -2, text('-2')),
  },
  {
    id: 'witness-cose/protected-42-bytes',
    question:
      'Does the validator refuse a protected header of 42 bytes, its algorithm written with a one-byte argument?',
    base: 'base/v2-pool-cose',
    target: 'WIT-009',
    mutation: 'Write the algorithm -8 in the protected header with a one-byte argument, making it 42 bytes.',
    apply: (t, m) => {
      asBytes(coseSign1(t, 0).items[0]).v = encodeBytes(
        map([1, int(-8, 1)], [text('address'), bytes(m.key('pool-cold-0').keyHash)]),
      );
    },
  },
  {
    id: 'witness-cose/sign1-three-elements',
    question: 'Does the validator refuse a Sign1 array without the hashed flag?',
    base: 'base/v2-pool-cose',
    target: 'WIT-009',
    mutation: 'Remove the hashed flag from the Sign1 array of witness 0.',
    apply: (t) => {
      coseSign1(t, 0).items.splice(1, 1);
    },
  },
  {
    id: 'witness-cose/sign1-five-elements',
    question: 'Does the validator refuse a Sign1 array with a fifth element?',
    base: 'base/v2-pool-cose',
    target: 'WIT-009',
    mutation: 'Append 0 to the Sign1 array of witness 0.',
    apply: (t) => {
      coseSign1(t, 0).items.push(int(0));
    },
  },
  {
    id: 'witness-cose/payload-28-bytes',
    question: 'Does the validator refuse a COSE payload of 28 bytes, the blake2b-224 hash a hashed flag of 1 implies?',
    base: 'base/v2-pool-cose',
    target: 'WIT-009',
    mutation: 'Set the COSE payload of witness 0 to blake2b-224 of the payload bytes.',
    apply: (t) => {
      const pl = asBytes(coseSign1(t, 0).items[2]);
      pl.v = blake2b224(payloadBytesOf(t));
      pl.pinned = true;
    },
  },
  {
    id: 'witness-cose/signature-63-bytes',
    question: 'Does the validator refuse a COSE signature of 63 bytes?',
    base: 'base/v2-pool-cose',
    target: 'WIT-009',
    mutation: 'Remove the last byte of the signature of witness 0.',
    apply: (t) => {
      coseSign1(t, 0).items[3] = plainBytes(coseSignature(t).v.slice(0, 63));
    },
  },
  {
    id: 'witness-cose/hashed-flag-text',
    question: 'Does the validator refuse a hashed flag written as the text "false"?',
    base: 'base/v2-pool-cose',
    target: 'WIT-009',
    mutation: 'Set the hashed flag of witness 0 to the text "false".',
    apply: (t) => {
      coseSign1(t, 0).items[1] = text('false');
    },
  },
  {
    id: 'witness-cose/protected-alg-es256',
    question: 'Does the validator refuse a protected header whose algorithm is -7?',
    base: 'base/v2-pool-cose',
    target: 'WIT-010',
    mutation: 'Set the algorithm in the protected header of witness 0 to -7.',
    apply: (t, m) => {
      asBytes(coseSign1(t, 0).items[0]).v = encodeBytes(
        map([1, int(-7)], [text('address'), bytes(m.key('pool-cold-0').keyHash)]),
      );
    },
  },
  {
    id: 'witness-cose/protected-truncated-map',
    question: 'Does the validator refuse a protected header whose map head declares three entries but holds two?',
    base: 'base/v2-pool-cose',
    target: 'WIT-010',
    mutation: 'Change the head of the protected header map from two entries to three.',
    apply: (t) => {
      const p = asBytes(coseSign1(t, 0).items[0]);
      const v = p.v.slice();
      v[0] = 0xa3;
      p.v = v;
    },
  },
  {
    id: 'witness-cose/protected-trailing-bytes',
    question:
      'Does the validator refuse a protected header whose map head declares one entry, leaving the address as trailing bytes?',
    base: 'base/v2-pool-cose',
    target: 'WIT-010',
    mutation: 'Change the head of the protected header map from two entries to one.',
    apply: (t) => {
      const p = asBytes(coseSign1(t, 0).items[0]);
      const v = p.v.slice();
      v[0] = 0xa1;
      p.v = v;
    },
  },
  {
    id: 'witness-cose/protected-address-27-bytes',
    question:
      'Does the validator refuse a 41-byte protected header whose address is 27 bytes, its length written with a two-byte argument?',
    base: 'base/v2-pool-cose',
    target: 'WIT-010',
    mutation: 'Shorten the address in the protected header to 27 bytes and write its length with a two-byte argument.',
    apply: (t, m) => {
      asBytes(coseSign1(t, 0).items[0]).v = encodeBytes(
        map([1, int(-8)], [text('address'), { ...bytes(m.key('pool-cold-0').keyHash.slice(0, 27)), w: 2 }]),
      );
    },
  },
  {
    id: 'witness-cose/protected-address-capitalised',
    question: 'Does the validator refuse a protected header whose address is under the text key "Address"?',
    base: 'base/v2-pool-cose',
    target: 'WIT-010',
    mutation: 'Replace the text key "address" in the protected header with "Address".',
    apply: (t, m) => {
      asBytes(coseSign1(t, 0).items[0]).v = encodeBytes(
        map([1, int(-8)], [text('Address'), bytes(m.key('pool-cold-0').keyHash)]),
      );
    },
  },
  {
    id: 'witness-cose/hashed-flag-one',
    question: 'Does the validator refuse a COSE witness whose hashed flag is 1?',
    base: 'base/v2-pool-cose',
    target: 'WIT-011',
    mutation: 'Set the hashed flag of witness 0 to 1.',
    apply: (t) => {
      coseSign1(t, 0).items[1] = int(1);
    },
  },
  {
    id: 'witness-cose/address-of-another-key',
    question:
      'Does the validator refuse a COSE witness whose protected header names the key hash of another key?',
    base: 'base/v2-pool-cose',
    target: 'WIT-012',
    mutation: 'Set the address in the protected header of witness 0 to the key hash of pool-cold-1.',
    apply: (t, m) => {
      asBytes(coseSign1(t, 0).items[0]).v = protectedHeader(m.key('pool-cold-1').keyHash);
    },
  },
  {
    id: 'witness-ed25519/unrelated-witness',
    question: 'Does the validator accept an extra valid witness from a key the script does not name?',
    base: 'base/v1-native-sig',
    target: 'WIT-013',
    mutation: 'Append a witness from outsider-0.',
    apply: (t, m) => {
      witnesses(t).items.push(v1Witness('outsider-0', m.ring));
    },
  },
  {
    id: 'witness-ed25519/same-key-twice',
    question: 'Does the validator accept the same key in two witnesses?',
    base: 'base/v1-native-sig',
    target: 'WIT-013',
    mutation: 'Append a second witness from policy-0.',
    apply: (t, m) => {
      witnesses(t).items.push(v1Witness('policy-0', m.ring));
    },
  },
  {
    id: 'witness-cose/same-key-twice',
    question: 'Does the validator accept two COSE witnesses from the cold key?',
    base: 'base/v2-pool-cose',
    target: 'WIT-013',
    mutation: 'Append a second COSE witness from pool-cold-0.',
    apply: (t, m) => {
      witnesses(t).items.push(coseWitness('pool-cold-0', m.ring));
    },
  },
  {
    id: 'witness-cose/unrelated-witness',
    question: 'Does the validator accept an extra COSE witness from the Calidus key beside the cold key?',
    base: 'base/v2-pool-cose',
    target: 'WIT-013',
    mutation: 'Append a COSE witness from calidus-0.',
    apply: (t, m) => {
      witnesses(t).items.push(coseWitness('calidus-0', m.ring));
    },
  },
  // Step 8: signature.
  {
    id: 'witness-cose/payload-hash-of-hex-text',
    question:
      'Does the validator refuse a COSE payload that is the hash of the payload\'s hexadecimal text, not of its bytes?',
    base: 'base/v2-pool-cose',
    target: 'SIG-001',
    mutation: 'Set the COSE payload of witness 0 to blake2b-256 of the hexadecimal text of the payload bytes.',
    apply: (t) => {
      const pl = asBytes(coseSign1(t, 0).items[2]);
      pl.v = blake2b256(new TextEncoder().encode(hexText(payloadBytesOf(t))));
      pl.pinned = true;
    },
  },
  {
    id: 'witness-cose/payload-hash-of-reencoding',
    question:
      'Does the validator refuse a COSE payload computed over a shortest-form re-encoding of a payload whose nonce has an eight-byte argument?',
    base: 'base/v2-pool-cose',
    target: 'SIG-001',
    mutation:
      'Write the nonce with an eight-byte argument, keeping the COSE payload computed over the shortest-form payload.',
    apply: (t) => {
      asBytes(coseSign1(t, 0).items[2]).pinned = true;
      set(payload(t), 4, int(NONCE, 8));
    },
  },
  {
    id: 'witness-cose/payload-of-earlier-payload',
    question: 'Does the validator refuse a COSE payload left over from the payload before its nonce changed?',
    base: 'base/v2-native-cose',
    target: 'SIG-001',
    mutation: 'Set the nonce to 100000001, keeping the COSE payload computed over the earlier payload.',
    apply: (t) => {
      asBytes(coseSign1(t, 0).items[2]).pinned = true;
      set(payload(t), 4, int(NONCE + 1));
    },
  },
  {
    id: 'signature/v1-signed-over-hash',
    question: 'Does the validator refuse a version-1 signature over the hash of the payload bytes?',
    base: 'base/v1-native-sig',
    target: 'SIG-002',
    mutation: 'Sign witness 0 over blake2b-256 of the payload bytes.',
    apply: (t, m) => {
      v1Signature(t).message = 'payload-hash';
      m.sign(t);
    },
  },
  {
    id: 'signature/v1-signed-over-hex-text',
    question: 'Does the validator refuse a version-1 signature over the hexadecimal text of the payload?',
    base: 'base/v1-native-sig',
    target: 'SIG-002',
    mutation: 'Sign witness 0 over the hexadecimal text of the payload bytes.',
    apply: (t, m) => {
      v1Signature(t).message = 'payload-hex';
      m.sign(t);
    },
  },
  {
    id: 'signature/v2-signed-over-payload-bytes',
    question: 'Does the validator refuse a version-2 method-0 signature over the payload bytes instead of their hash?',
    base: 'base/v2-native-method-0',
    target: 'SIG-002',
    mutation: 'Sign witness 0 over the payload bytes.',
    apply: (t, m) => {
      v1Signature(t).message = 'payload';
      m.sign(t);
    },
  },
  {
    id: 'signature/v2-signed-over-hex-text',
    question: 'Does the validator refuse a version-2 method-0 signature over the hexadecimal text of the payload?',
    base: 'base/v2-native-method-0',
    target: 'SIG-002',
    mutation: 'Sign witness 0 over the hexadecimal text of the payload bytes.',
    apply: (t, m) => {
      v1Signature(t).message = 'payload-hex';
      m.sign(t);
    },
  },
  {
    id: 'signature/v2-signed-over-hash-of-hex-text',
    question:
      'Does the validator refuse a version-2 method-0 signature over the hash of the payload\'s hexadecimal text?',
    base: 'base/v2-native-method-0',
    target: 'SIG-002',
    mutation: 'Sign witness 0 over blake2b-256 of the hexadecimal text of the payload bytes.',
    apply: (t, m) => {
      v1Signature(t).message = 'payload-hex-hash';
      m.sign(t);
    },
  },
  {
    id: 'signature/v2-pool-signed-over-payload-bytes',
    question: 'Does the validator refuse a stake-pool method-0 signature over the payload bytes instead of their hash?',
    base: 'base/v2-pool-method-0',
    target: 'SIG-002',
    mutation: 'Sign witness 0 over the payload bytes.',
    apply: (t, m) => {
      v1Signature(t).message = 'payload';
      m.sign(t);
    },
  },
  {
    id: 'signature/cose-signed-over-payload-hash',
    question: 'Does the validator refuse a COSE signature over the payload hash itself instead of the Sig_structure?',
    base: 'base/v2-pool-cose',
    target: 'SIG-002',
    mutation: 'Sign witness 0 over blake2b-256 of the payload bytes.',
    apply: (t, m) => {
      coseSignature(t).message = 'payload-hash';
      m.sign(t);
    },
  },
  {
    id: 'signature/cose-signed-over-payload-bytes',
    question: 'Does the validator refuse a COSE signature over the payload bytes instead of the Sig_structure?',
    base: 'base/v2-native-cose',
    target: 'SIG-002',
    mutation: 'Sign witness 0 over the payload bytes.',
    apply: (t, m) => {
      coseSignature(t).message = 'payload';
      m.sign(t);
    },
  },
  {
    id: 'signature/cose-protected-reencoded',
    question:
      'Does the validator build the Sig_structure from the protected header as received, refusing a signature over a re-encoded header?',
    base: 'base/v2-pool-cose',
    target: 'SIG-002',
    mutation:
      'Sign witness 0 over a Sig_structure whose protected header has its two entries in the other order.',
    apply: (t, m) => {
      const k = m.key('pool-cold-0');
      const other = encodeBytes(map([text('address'), bytes(k.keyHash)], [1, int(-8)]));
      const pl = asBytes(coseSign1(t, 0).items[2]).v;
      coseSign1(t, 0).items[3] = plainBytes(signWith('pool-cold-0', sigStructureOf(other, pl)));
    },
  },
  {
    id: 'signature/v1-bit-flipped',
    question: 'Does the validator refuse a version-1 signature with one bit changed?',
    base: 'base/v1-native-sig',
    target: 'SIG-002',
    mutation: 'Invert the lowest bit of the first byte of the signature of witness 0.',
    apply: (t) => flipFirstBit(v1Signature(t)),
  },
  {
    id: 'signature/cose-bit-flipped',
    question: 'Does the validator refuse a COSE signature with one bit changed?',
    base: 'base/v2-pool-cose',
    target: 'SIG-002',
    mutation: 'Invert the lowest bit of the first byte of the signature of witness 0.',
    apply: (t) => flipFirstBit(coseSignature(t)),
  },
  {
    id: 'signature/payload-changed-after-signing',
    question: 'Does the validator refuse a registration whose nonce changed after it was signed?',
    base: 'base/v1-native-sig',
    target: 'SIG-002',
    mutation: 'Set the nonce to 100000001 without signing again.',
    apply: (t) => set(payload(t), 4, int(NONCE + 1)),
  },
  {
    id: 'signature/second-witness-bad',
    question:
      'Does the validator refuse a registration whose second witness fails to verify, although the first satisfies the script?',
    base: 'base/v1-native-sig',
    target: 'SIG-002',
    mutation: 'Append a witness from outsider-0 whose signature has the lowest bit of its first byte inverted.',
    apply: (t, m) => {
      const w = v1Witness('outsider-0', m.ring);
      witnesses(t).items.push(w);
      m.sign(t);
      flipFirstBit(asBytes(asArray(w).items[1]));
    },
  },
  {
    id: 'signature/signed-by-another-key',
    question: "Does the validator refuse a witness whose signature was made by a key other than the witness's own?",
    base: 'base/v1-native-sig',
    target: 'SIG-002',
    mutation: 'Sign witness 0 with outsider-0 while keeping the public key of policy-0.',
    apply: (t, m) => {
      v1Signature(t).signer = 'outsider-0';
      m.sign(t);
    },
  },
  // Step 9: authority.
  {
    id: 'pool/signed-by-calidus-key',
    question:
      'Does the validator refuse a stake-pool registration signed only by its Calidus key, not by the pool cold key?',
    base: 'base/v2-pool-cose',
    target: 'AUT-001',
    mutation: 'Replace witness 0 with a COSE witness from calidus-0.',
    apply: (t, m) => {
      witnesses(t).items[0] = coseWitness('calidus-0', m.ring);
    },
  },
  {
    id: 'pool/signed-by-another-pool',
    question: "Does the validator refuse a stake-pool registration signed by another pool's cold key?",
    base: 'base/v2-pool-cose',
    target: 'AUT-001',
    mutation: 'Replace witness 0 with a COSE witness from pool-cold-1.',
    apply: (t, m) => {
      witnesses(t).items[0] = coseWitness('pool-cold-1', m.ring);
    },
  },
  {
    id: 'pool/method-0-signed-by-another-key',
    question: 'Does the validator refuse a method-0 stake-pool registration signed by a key other than the cold key?',
    base: 'base/v2-pool-method-0',
    target: 'AUT-001',
    mutation: 'Replace witness 0 with an array witness from outsider-0.',
    apply: (t, m) => {
      witnesses(t).items[0] = v1Witness('outsider-0', m.ring);
    },
  },
  {
    id: 'native-script/at-least-zero',
    question: 'Does the validator refuse a 0-of-1 script, which needs no signature?',
    base: 'base/v1-native-sig',
    target: 'AUT-002',
    mutation: 'Replace the script with atLeast 0 [sig policy-0].',
    apply: withScript({ atLeast: 0, of: [{ sig: 'policy-0' }] }, ['policy-0']),
  },
  {
    id: 'native-script/at-least-negative',
    question: 'Does the validator refuse an at-least script with threshold -1, which needs no signature?',
    base: 'base/v1-native-sig',
    target: 'AUT-002',
    mutation: 'Replace the script with atLeast -1 [sig policy-0].',
    apply: withScript({ atLeast: -1, of: [{ sig: 'policy-0' }] }, ['policy-0']),
  },
  {
    id: 'native-script/all-empty',
    question: 'Does the validator refuse the script all [], which needs no signature?',
    base: 'base/v1-native-sig',
    target: 'AUT-002',
    mutation: 'Replace the script with all [].',
    apply: withScript({ all: [] }, ['policy-0']),
  },
  {
    id: 'native-script/any-with-time-lock',
    question: 'Does the validator refuse an any-of script that a time lock alone satisfies?',
    base: 'base/v1-native-sig',
    target: 'AUT-002',
    mutation: 'Replace the script with any [sig policy-0, before 4000000000].',
    apply: withScript({ any: [{ sig: 'policy-0' }, { before: 4_000_000_000 }] }, ['policy-0']),
  },
  {
    id: 'native-script/time-lock-only',
    question: 'Does the validator refuse a script that is only a time lock?',
    base: 'base/v1-native-sig',
    target: 'AUT-002',
    mutation: 'Replace the script with after 1000.',
    apply: withScript({ after: 1000 }, ['policy-0']),
  },
  {
    id: 'native-script/signed-by-another-key',
    question: 'Does the validator refuse a registration of a policy signed by a key the script does not name?',
    base: 'base/v1-native-sig',
    target: 'AUT-003',
    mutation: 'Replace witness 0 with a witness from outsider-0.',
    apply: (t, m) => {
      witnesses(t).items[0] = v1Witness('outsider-0', m.ring);
    },
  },
  {
    id: 'native-script/all-missing-one',
    question: 'Does the validator refuse an all-of script signed by only one of its two keys?',
    base: 'base/v1-native-sig',
    target: 'AUT-003',
    mutation: 'Replace the script with all [sig policy-0, sig policy-1].',
    apply: withScript({ all: [{ sig: 'policy-0' }, { sig: 'policy-1' }] }, ['policy-0']),
  },
  {
    id: 'native-script/at-least-two-with-one',
    question: 'Does the validator refuse a 2-of-3 script signed by one of its keys?',
    base: 'base/v1-native-sig',
    target: 'AUT-003',
    mutation: 'Replace the script with atLeast 2 [sig policy-0, sig policy-1, sig policy-2].',
    apply: withScript({ atLeast: 2, of: [{ sig: 'policy-0' }, { sig: 'policy-1' }, { sig: 'policy-2' }] }, [
      'policy-0',
    ]),
  },
  {
    id: 'native-script/any-empty',
    question: 'Does the validator refuse the script any [], which no key set satisfies?',
    base: 'base/v1-native-sig',
    target: 'AUT-003',
    mutation: 'Replace the script with any [].',
    apply: withScript({ any: [] }, ['policy-0']),
  },
  {
    id: 'native-script/at-least-exceeds-count',
    question: 'Does the validator refuse a 3-of-2 script even when both of its keys have signed?',
    base: 'base/v1-native-sig',
    target: 'AUT-003',
    mutation: 'Replace the script with atLeast 3 [sig policy-0, sig policy-1].',
    apply: withScript({ atLeast: 3, of: [{ sig: 'policy-0' }, { sig: 'policy-1' }] }, ['policy-0', 'policy-1']),
  },
  {
    id: 'native-script/one-key-two-witnesses',
    question: 'Does the validator count a key that signs two witnesses once against a 2-of-2 script of two keys?',
    base: 'base/v1-native-sig',
    target: 'AUT-003',
    mutation: 'Replace the script with atLeast 2 [sig policy-0, sig policy-1], keeping two witnesses from policy-0.',
    apply: withScript({ atLeast: 2, of: [{ sig: 'policy-0' }, { sig: 'policy-1' }] }, ['policy-0', 'policy-0']),
  },
  // Step 10: nonce.
  {
    id: 'nonce/equal-to-prior',
    question: 'Does the validator refuse a registration whose nonce equals the highest earlier valid nonce of its scope?',
    base: 'base/v2-pool-cose',
    target: 'NON-001',
    mutation: 'Judge the base after a prior state in which the base itself is the active registration.',
    apply: () => undefined,
    prior: [V2_POOL_COSE],
  },
  {
    id: 'nonce/lower-than-prior',
    question: 'Does the validator refuse a registration whose nonce is below the highest earlier valid nonce of its scope?',
    base: 'base/v1-native-sig',
    target: 'NON-001',
    mutation: 'Set the nonce to 99999999 and judge it after a prior state in which the base is the active registration.',
    apply: (t) => set(payload(t), 4, int(NONCE - 1)),
    prior: [V1_NATIVE],
  },
];

/** bech32 of a pool id with human-readable part "pool" (CIP-5), for the text-id case. */
function poolBech32(id: Uint8Array): string {
  return bech32.encode('pool', bech32.toWords(id));
}
