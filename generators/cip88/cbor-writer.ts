/**
 * The generator's CBOR writer.
 *
 * A case often needs bytes no ordinary encoder would produce: an indefinite
 * length, a chunked string, a non-shortest head, keys out of order, a
 * duplicate key, a tag or a float. So the writer encodes an explicit tree in
 * which every node states its own framing, and map entries are a list written
 * in the order given. It is written from RFC 8949 and shares no code with the
 * reference's decoder, so the tests that round-trip one through the other
 * check both.
 *
 * Nodes can carry annotations (`role`, `signer`, `message`, `pinned`) that the
 * signing pass reads; the encoding ignores them.
 */

/** Width of a head's argument in bytes; 0 means the argument is in the initial byte. */
export type Width = 0 | 1 | 2 | 4 | 8;

/** Encoding forms beyond definite lengths and shortest heads, named and ordered as case-format.md, "Derivation", gives them. */
export const VARIANT_ORDER = [
  'indefinite-length-array',
  'indefinite-length-map',
  'chunked-byte-string',
  'chunked-text-string',
  'non-shortest-head',
] as const;

export type Variant = (typeof VARIANT_ORDER)[number];

/** What a signature node signs; see sign.ts. */
export type MessageMode = 'auto' | 'payload' | 'payload-hash' | 'payload-hex' | 'payload-hex-hash';

export type Role = 'cose-witness' | 'cose-protected' | 'cose-payload' | 'signature';

export interface Annotations {
  /** Width of the head's argument; the shortest when absent. */
  w?: Width;
  role?: Role;
  /** For a signature node, the label of the key that signs. */
  signer?: string;
  message?: MessageMode;
  /** For a COSE payload node, keep the content instead of recomputing it when signing. */
  pinned?: boolean;
}

export interface UintNode extends Annotations {
  t: 'uint';
  v: bigint;
}
export interface NintNode extends Annotations {
  t: 'nint';
  /** The integer itself, below zero. */
  v: bigint;
}
export interface BytesNode extends Annotations {
  t: 'bytes';
  v: Uint8Array;
  /** Chunk sizes of an indefinite-length string; definite when absent. */
  chunks?: number[];
}
export interface TextNode extends Annotations {
  t: 'text';
  /** UTF-8 bytes; may be invalid UTF-8 when a case needs it. */
  v: Uint8Array;
  chunks?: number[];
}
export interface ArrayNode extends Annotations {
  t: 'array';
  items: Node[];
  indef?: boolean;
}
export interface MapNode extends Annotations {
  t: 'map';
  entries: [Node, Node][];
  indef?: boolean;
}
export interface TagNode extends Annotations {
  t: 'tag';
  tag: bigint;
  item: Node;
}
/** Simple values and floats, written as given. */
export interface RawNode extends Annotations {
  t: 'raw';
  bytes: Uint8Array;
  variants?: Variant[];
}

export type Node = UintNode | NintNode | BytesNode | TextNode | ArrayNode | MapNode | TagNode | RawNode;

export interface Encoded {
  bytes: Uint8Array;
  variants: Variant[];
}

function shortestWidth(arg: bigint): Width {
  if (arg < 24n) return 0;
  if (arg < 0x100n) return 1;
  if (arg < 0x10000n) return 2;
  if (arg < 0x100000000n) return 4;
  return 8;
}

class Out {
  private buf = new Uint8Array(256);
  length = 0;
  readonly variants = new Set<Variant>();

  push(...bytes: number[]): void {
    this.append(Uint8Array.from(bytes));
  }

  append(bytes: Uint8Array): void {
    if (this.length + bytes.length > this.buf.length) {
      const next = new Uint8Array(Math.max(this.buf.length * 2, this.length + bytes.length));
      next.set(this.buf.subarray(0, this.length));
      this.buf = next;
    }
    this.buf.set(bytes, this.length);
    this.length += bytes.length;
  }

  head(major: number, arg: bigint, w?: Width): void {
    if (arg < 0n || arg > 0xffffffffffffffffn) throw new RangeError(`argument out of range: ${arg}`);
    const shortest = shortestWidth(arg);
    const width = w ?? shortest;
    if (width < shortest) throw new RangeError(`argument ${arg} does not fit width ${width}`);
    if (width > shortest) this.variants.add('non-shortest-head');
    if (width === 0) {
      this.push((major << 5) | Number(arg));
      return;
    }
    const ai = width === 1 ? 24 : width === 2 ? 25 : width === 4 ? 26 : 27;
    this.push((major << 5) | ai);
    for (let i = width - 1; i >= 0; i--) this.push(Number((arg >> BigInt(8 * i)) & 0xffn));
  }

  string(major: 2 | 3, v: Uint8Array, chunks: number[] | undefined, w: Width | undefined): void {
    if (chunks === undefined) {
      this.head(major, BigInt(v.length), w);
      this.append(v);
      return;
    }
    if (chunks.reduce((a, b) => a + b, 0) !== v.length) throw new Error('chunk sizes do not add up to the string');
    this.variants.add(major === 2 ? 'chunked-byte-string' : 'chunked-text-string');
    this.push((major << 5) | 31);
    let at = 0;
    for (const size of chunks) {
      this.head(major, BigInt(size));
      this.append(v.subarray(at, at + size));
      at += size;
    }
    this.push(0xff);
  }

  result(): Uint8Array {
    return this.buf.slice(0, this.length);
  }
}

const BREAK = new Uint8Array([0xff]);

/** Encodes a node tree, without recursion, and reports the variants it used. */
export function encode(root: Node): Encoded {
  const out = new Out();
  const tasks: (Node | Uint8Array)[] = [root];
  for (;;) {
    const task = tasks.pop();
    if (task === undefined) break;
    if (task instanceof Uint8Array) {
      out.append(task);
      continue;
    }
    const n = task;
    switch (n.t) {
      case 'uint':
        if (n.v < 0n) throw new RangeError('uint below zero');
        out.head(0, n.v, n.w);
        break;
      case 'nint':
        if (n.v >= 0n) throw new RangeError('nint not below zero');
        out.head(1, -1n - n.v, n.w);
        break;
      case 'bytes':
        out.string(2, n.v, n.chunks, n.w);
        break;
      case 'text':
        out.string(3, n.v, n.chunks, n.w);
        break;
      case 'array':
        if (n.indef) {
          out.variants.add('indefinite-length-array');
          out.push(0x9f);
          tasks.push(BREAK);
        } else {
          out.head(4, BigInt(n.items.length), n.w);
        }
        for (let i = n.items.length - 1; i >= 0; i--) tasks.push(n.items[i] as Node);
        break;
      case 'map':
        if (n.indef) {
          out.variants.add('indefinite-length-map');
          out.push(0xbf);
          tasks.push(BREAK);
        } else {
          out.head(5, BigInt(n.entries.length), n.w);
        }
        for (let i = n.entries.length - 1; i >= 0; i--) {
          const [k, v] = n.entries[i] as [Node, Node];
          tasks.push(v, k);
        }
        break;
      case 'tag':
        out.head(6, n.tag, n.w);
        tasks.push(n.item);
        break;
      case 'raw':
        out.append(n.bytes);
        for (const v of n.variants ?? []) out.variants.add(v);
        break;
    }
  }
  return { bytes: out.result(), variants: VARIANT_ORDER.filter((v) => out.variants.has(v)) };
}

export function encodeBytes(root: Node): Uint8Array {
  return encode(root).bytes;
}
