/**
 * Registrations built from a declarative spec, and the signing pass.
 *
 * The builder writes the shapes CIP-88 and CIP-151 define, as rules.md reads
 * them: `{0: version, 1: payload, 2: [witnesses]}`, payload keys in ascending
 * order, the native script as an array of byte-string chunks of at most 64
 * bytes, a version-1 witness as `[publicKey, signature]` and a COSE witness as
 * `{1: COSE_Key, 2: [protected, 0, payload, signature]}`.
 *
 * Signing is a separate pass over the finished tree (`signTree`), so that a
 * mutation can change the tree first and the witnesses are then signed over
 * the messages the mutated registration defines. It works from the generator's
 * own reading of the tree and shares no code with the reference's verifier.
 */
import { blake2b } from '@noble/hashes/blake2';
import { toHex } from '../../reference/cip88/crypto.js';
import { encode, encodeBytes, type ArrayNode, type BytesNode, type MapNode, type MessageMode, type Node } from './cbor-writer.js';
import { signWith, type KeyRing } from './keys.js';
import { arr, bytes, indef, int, map, text } from './tree.js';

export type ScriptSpec =
  | { sig: string }
  | { all: ScriptSpec[] }
  | { any: ScriptSpec[] }
  | { atLeast: number; of: ScriptSpec[] }
  | { after: number | bigint }
  | { before: number | bigint };

export type ScopeSpec =
  | { native: ScriptSpec; framing?: 'definite' | 'indefinite'; chunkSizes?: number[] }
  | { pool: string }
  | { poolId: Uint8Array };

export interface WitnessSpec {
  signer: string;
  /** Defaults to the form the method takes: `array` for method 0, `cose` for method 2. */
  form?: 'array' | 'cose';
}

export interface RegSpec {
  /** Null leaves out key 0. */
  version: number | null;
  scope: ScopeSpec;
  featureSet: number[];
  method: number;
  nonce: number | bigint;
  oracleUri?: string[];
  cipDetails?: Node;
  /** A key label, or the literal key bytes (such as the zero key). */
  calidus?: string | Uint8Array;
  witnesses: WitnessSpec[];
}

export function blake2b224(data: Uint8Array): Uint8Array {
  return blake2b(data, { dkLen: 28 });
}

export function blake2b256(data: Uint8Array): Uint8Array {
  return blake2b(data, { dkLen: 32 });
}

/** A native script as a writer tree, definite or indefinite framing. */
export function scriptNode(spec: ScriptSpec, ring: KeyRing, framing: 'definite' | 'indefinite' = 'definite'): Node {
  const frame = (n: ArrayNode): ArrayNode => (framing === 'indefinite' ? indef(n) : n);
  if ('sig' in spec) return frame(arr(int(0), bytes(ring.key(spec.sig).keyHash)));
  if ('all' in spec) return frame(arr(int(1), frame(arr(...spec.all.map((s) => scriptNode(s, ring, framing))))));
  if ('any' in spec) return frame(arr(int(2), frame(arr(...spec.any.map((s) => scriptNode(s, ring, framing))))));
  if ('atLeast' in spec) {
    return frame(arr(int(3), int(spec.atLeast), frame(arr(...spec.of.map((s) => scriptNode(s, ring, framing))))));
  }
  if ('after' in spec) return frame(arr(int(4), int(spec.after)));
  return frame(arr(int(5), int(spec.before)));
}

export function scriptBytes(spec: ScriptSpec, ring: KeyRing, framing: 'definite' | 'indefinite' = 'definite'): Uint8Array {
  return encodeBytes(scriptNode(spec, ring, framing));
}

/** blake2b-224 of 0x00 followed by the script bytes (CIP-29). */
export function policyIdOf(script: Uint8Array): Uint8Array {
  const pre = new Uint8Array(script.length + 1);
  pre.set(script, 1);
  return blake2b224(pre);
}

/** Splits bytes into chunks of the given sizes, or of 64 bytes and a remainder. */
export function chunk(data: Uint8Array, sizes?: number[]): BytesNode[] {
  const out: BytesNode[] = [];
  let at = 0;
  if (sizes !== undefined) {
    if (sizes.reduce((a, b) => a + b, 0) !== data.length) throw new Error('chunk sizes do not cover the script');
    for (const s of sizes) {
      out.push(bytes(data.slice(at, at + s)));
      at += s;
    }
    return out;
  }
  while (at < data.length) {
    out.push(bytes(data.slice(at, at + 64)));
    at += 64;
  }
  return out;
}

/** The scope array for a native script: `[0, policyId, [chunks]]`. */
export function nativeScope(script: Uint8Array, chunkSizes?: number[]): Node {
  return arr(int(0), bytes(policyIdOf(script)), arr(...chunk(script, chunkSizes)));
}

export function scopeNode(spec: ScopeSpec, ring: KeyRing): Node {
  if ('native' in spec) return nativeScope(scriptBytes(spec.native, ring, spec.framing), spec.chunkSizes);
  if ('pool' in spec) return arr(int(1), bytes(ring.key(spec.pool).keyHash));
  return arr(int(1), bytes(spec.poolId));
}

/** A 64-byte signature placeholder, filled in by `signTree`. */
export function signatureNode(signer: string, message: MessageMode = 'auto'): BytesNode {
  return { t: 'bytes', v: new Uint8Array(64), role: 'signature', signer, message };
}

/** The protected header `{1: -8, "address": keyHash}`, 41 bytes. */
export function protectedHeader(keyHash: Uint8Array): Uint8Array {
  return encodeBytes(map([1, int(-8)], [text('address'), bytes(keyHash)]));
}

export function v1Witness(signer: string, ring: KeyRing): Node {
  return arr(bytes(ring.key(signer).publicKey), signatureNode(signer));
}

export function coseWitness(signer: string, ring: KeyRing): Node {
  const k = ring.key(signer);
  const w = map(
    [1, map([1, int(1)], [3, int(-8)], [-1, int(6)], [-2, bytes(k.publicKey)])],
    [
      2,
      arr(
        { ...bytes(protectedHeader(k.keyHash)), role: 'cose-protected' },
        int(0),
        { ...bytes(new Uint8Array(32)), role: 'cose-payload' },
        signatureNode(signer),
      ),
    ],
  );
  w.role = 'cose-witness';
  return w;
}

export function payloadNode(spec: RegSpec, ring: KeyRing): MapNode {
  const entries: [number, Node][] = [
    [1, scopeNode(spec.scope, ring)],
    [2, arr(...spec.featureSet.map((f) => int(f)))],
    [3, arr(int(spec.method))],
    [4, int(spec.nonce)],
  ];
  if (spec.oracleUri !== undefined) entries.push([5, arr(...spec.oracleUri.map((p) => text(p)))]);
  if (spec.cipDetails !== undefined) entries.push([6, spec.cipDetails]);
  if (spec.calidus !== undefined) {
    entries.push([7, bytes(typeof spec.calidus === 'string' ? ring.key(spec.calidus).publicKey : spec.calidus)]);
  }
  return map(...entries);
}

/** Builds and signs a registration. */
export function buildRegistration(spec: RegSpec, ring: KeyRing): Node {
  const entries: [number, Node][] = [];
  if (spec.version !== null) entries.push([0, int(spec.version)]);
  entries.push([1, payloadNode(spec, ring)]);
  const form = (w: WitnessSpec): 'array' | 'cose' => w.form ?? (spec.method === 2 ? 'cose' : 'array');
  entries.push([
    2,
    arr(...spec.witnesses.map((w) => (form(w) === 'cose' ? coseWitness(w.signer, ring) : v1Witness(w.signer, ring)))),
  ]);
  const tree = map(...entries);
  signTree(tree, ring);
  return tree;
}

// The signing pass.

function isIntKey(node: Node, k: bigint): boolean {
  return (node.t === 'uint' || node.t === 'nint') && node.v === k;
}

/** The generator's reading of the tree: the first entry with integer key 1 of the top-level map. */
export function payloadOf(tree: Node): Node | null {
  if (tree.t !== 'map') return null;
  return tree.entries.find(([k]) => isIntKey(k, 1n))?.[1] ?? null;
}

/** The payload bytes as the writer emits them inside the metadatum. */
export function payloadBytesOf(tree: Node): Uint8Array {
  const p = payloadOf(tree);
  return p === null ? new Uint8Array(0) : encodeBytes(p);
}

/** Version 1 unless the top-level map's first integer key 0 holds an unsigned integer. */
export function versionOf(tree: Node): bigint {
  if (tree.t !== 'map') return 1n;
  const v = tree.entries.find(([k]) => isIntKey(k, 0n))?.[1];
  return v !== undefined && v.t === 'uint' ? v.v : 1n;
}

/** The CBOR of ["Signature1", protected, h'', payload], written with the generator's own writer. */
export function sigStructureOf(protectedContent: Uint8Array, cosePayload: Uint8Array): Uint8Array {
  return encodeBytes(arr(text('Signature1'), bytes(protectedContent), bytes(new Uint8Array(0)), bytes(cosePayload)));
}

function hexText(data: Uint8Array): Uint8Array {
  return new TextEncoder().encode(toHex(data));
}

function childrenOf(n: Node): Node[] {
  if (n.t === 'array') return n.items;
  if (n.t === 'map') return n.entries.flat();
  if (n.t === 'tag') return [n.item];
  return [];
}

function findRole(root: Node, role: string): BytesNode | null {
  const stack = [root];
  for (;;) {
    const n = stack.pop();
    if (n === undefined) return null;
    if (n.role === role && n.t === 'bytes') return n;
    stack.push(...childrenOf(n));
  }
}

/** Replaces a byte string's content, keeping its chunking when the length allows. */
function setContent(node: BytesNode, value: Uint8Array): void {
  node.v = value;
  if (node.chunks !== undefined && node.chunks.reduce((a, b) => a + b, 0) !== value.length) delete node.chunks;
}

/**
 * Fills every COSE payload node (unless pinned) with blake2b-256 of the payload
 * bytes, then every signature node with its signer's signature over the message
 * its mode names:
 *
 * - `auto`: in a COSE witness, the Sig_structure over the witness's protected
 *   header content and COSE payload content; otherwise the payload bytes in
 *   version 1 and their blake2b-256 hash in any other version.
 * - `payload`, `payload-hash`: the payload bytes, or their hash.
 * - `payload-hex`, `payload-hex-hash`: the payload's hexadecimal text, or its hash.
 */
export function signTree(tree: Node, ring: KeyRing): void {
  const p = payloadBytesOf(tree);
  const h = blake2b256(p);
  const version = versionOf(tree);
  const stack: { node: Node; witness: Node | null }[] = [{ node: tree, witness: null }];
  const signatures: { node: BytesNode; witness: Node | null }[] = [];
  for (;;) {
    const top = stack.pop();
    if (top === undefined) break;
    const { node } = top;
    const witness = node.role === 'cose-witness' ? node : top.witness;
    if (node.t === 'bytes' && node.role === 'cose-payload' && node.pinned !== true) setContent(node, h);
    if (node.t === 'bytes' && node.role === 'signature') signatures.push({ node, witness });
    for (const c of childrenOf(node)) stack.push({ node: c, witness });
  }
  for (const { node, witness } of signatures) {
    if (node.signer === undefined) throw new Error('signature node without a signer');
    ring.key(node.signer);
    let message: Uint8Array;
    switch (node.message ?? 'auto') {
      case 'auto': {
        const prot = witness === null ? null : findRole(witness, 'cose-protected');
        const pl = witness === null ? null : findRole(witness, 'cose-payload');
        if (prot !== null && pl !== null) message = sigStructureOf(prot.v, pl.v);
        else message = version === 1n ? p : h;
        break;
      }
      case 'payload':
        message = p;
        break;
      case 'payload-hash':
        message = h;
        break;
      case 'payload-hex':
        message = hexText(p);
        break;
      case 'payload-hex-hash':
        message = blake2b256(hexText(p));
        break;
    }
    setContent(node, signWith(node.signer, message));
  }
}

export { encode };
