/**
 * Constructors and navigation for writer trees, used by bases and mutations.
 */
import { fromHex } from '../../reference/cip88/crypto.js';
import type { ArrayNode, BytesNode, MapNode, Node, TextNode, Width } from './cbor-writer.js';

const utf8 = new TextEncoder();

/** An integer node: uint for v >= 0, nint below. */
export function int(v: number | bigint, w?: Width): Node {
  const b = BigInt(v);
  const node: Node = b >= 0n ? { t: 'uint', v: b } : { t: 'nint', v: b };
  if (w !== undefined) node.w = w;
  return node;
}

export function bytes(v: Uint8Array | string): BytesNode {
  return { t: 'bytes', v: typeof v === 'string' ? fromHex(v) : v };
}

export function text(s: string): TextNode {
  return { t: 'text', v: utf8.encode(s) };
}

export function arr(...items: Node[]): ArrayNode {
  return { t: 'array', items };
}

export type Key = number | bigint | Node;

function keyNode(k: Key): Node {
  return typeof k === 'number' || typeof k === 'bigint' ? int(k) : k;
}

export function map(...entries: [Key, Node][]): MapNode {
  return { t: 'map', entries: entries.map(([k, v]) => [keyNode(k), v]) };
}

export function indef<T extends ArrayNode | MapNode>(node: T): T {
  node.indef = true;
  return node;
}

export function chunked<T extends BytesNode | TextNode>(node: T, sizes: number[]): T {
  node.chunks = sizes;
  return node;
}

/** A tag node. */
export function tagged(tag: number | bigint, item: Node): Node {
  return { t: 'tag', tag: BigInt(tag), item };
}

/** Bytes written as given, for simple values and floats. */
export function raw(hex: string): Node {
  return { t: 'raw', bytes: fromHex(hex) };
}

export function asMap(node: Node | undefined, what = 'node'): MapNode {
  if (node === undefined || node.t !== 'map') throw new Error(`${what} is not a map`);
  return node;
}

export function asArray(node: Node | undefined, what = 'node'): ArrayNode {
  if (node === undefined || node.t !== 'array') throw new Error(`${what} is not an array`);
  return node;
}

export function asBytes(node: Node | undefined, what = 'node'): BytesNode {
  if (node === undefined || node.t !== 'bytes') throw new Error(`${what} is not a byte string`);
  return node;
}

function isIntKey(node: Node, k: bigint): boolean {
  return (node.t === 'uint' || node.t === 'nint') && node.v === k;
}

/** Index of the first entry whose key is the integer `k`, or -1. */
export function entryIndex(m: MapNode, k: number | bigint): number {
  return m.entries.findIndex(([key]) => isIntKey(key, BigInt(k)));
}

export function get(m: MapNode, k: number | bigint): Node {
  const i = entryIndex(m, k);
  if (i < 0) throw new Error(`no key ${k}`);
  return (m.entries[i] as [Node, Node])[1];
}

/** Replaces the value of key `k`, or appends the entry when absent. */
export function set(m: MapNode, k: number | bigint, v: Node): void {
  const i = entryIndex(m, k);
  if (i < 0) m.entries.push([int(k), v]);
  else (m.entries[i] as [Node, Node])[1] = v;
}

export function remove(m: MapNode, k: number | bigint): void {
  const i = entryIndex(m, k);
  if (i < 0) throw new Error(`no key ${k}`);
  m.entries.splice(i, 1);
}

/** Replaces the key node of key `k`, keeping the value and the position. */
export function rekey(m: MapNode, k: number | bigint, newKey: Node): void {
  const i = entryIndex(m, k);
  if (i < 0) throw new Error(`no key ${k}`);
  (m.entries[i] as [Node, Node])[0] = newKey;
}

export function registration(tree: Node): MapNode {
  return asMap(tree, 'registration');
}

export function payload(tree: Node): MapNode {
  return asMap(get(registration(tree), 1), 'payload');
}

export function witnesses(tree: Node): ArrayNode {
  return asArray(get(registration(tree), 2), 'witness array');
}

export function witness(tree: Node, i: number): Node {
  const w = witnesses(tree).items[i];
  if (w === undefined) throw new Error(`no witness ${i}`);
  return w;
}

/** The COSE witness's key map (witness key 1). */
export function coseKey(tree: Node, i: number): MapNode {
  return asMap(get(asMap(witness(tree, i), 'witness'), 1), 'COSE key');
}

/** The COSE witness's Sign1 array (witness key 2). */
export function coseSign1(tree: Node, i: number): ArrayNode {
  return asArray(get(asMap(witness(tree, i), 'witness'), 2), 'COSE Sign1 array');
}
