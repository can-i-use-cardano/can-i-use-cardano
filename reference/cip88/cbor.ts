/**
 * The suite's own CBOR decoder (RFC 8949).
 *
 * It decodes one data item and keeps, for every item, the offset of its first
 * byte and of the byte after its last, because the rules locate the payload
 * bytes, the protected header and the script by their spans in the bytes as
 * received and never re-encode anything (rules.md, "The payload bytes").
 *
 * It applies the well-formedness check of RFC 8949, Appendix C, and nothing
 * more: any argument width, definite or indefinite lengths. It does not reject
 * duplicate map keys, invalid UTF-8, tags, floats or simple values; those are
 * judged by the rules (DEC-002, DEC-003), so the decoder reports them instead.
 *
 * Decoding is iterative, so nesting as deep as a 16,384-byte transaction allows
 * does not exhaust the call stack.
 */

export interface Span {
  /** Offset of the item's first byte. */
  start: number;
  /** Offset of the byte after the item's last byte. */
  end: number;
}

export interface UintItem extends Span {
  kind: 'uint';
  value: bigint;
}

export interface NintItem extends Span {
  kind: 'nint';
  /** The integer itself, -1 - argument. */
  value: bigint;
}

export interface BytesItem extends Span {
  kind: 'bytes';
  /** The content, chunks joined in order for an indefinite-length string. */
  value: Uint8Array;
  indefinite: boolean;
}

export interface TextItem extends Span {
  kind: 'text';
  /** The content bytes, chunks joined in order. */
  bytes: Uint8Array;
  /** Every chunk (the whole string, when definite) is valid UTF-8 on its own. */
  utf8Valid: boolean;
  /** The decoded text, or '' when `utf8Valid` is false. */
  value: string;
  indefinite: boolean;
}

export interface ArrayItem extends Span {
  kind: 'array';
  items: Item[];
  indefinite: boolean;
}

export interface MapEntry {
  key: Item;
  value: Item;
}

export interface MapItem extends Span {
  kind: 'map';
  /** Entries in encoded order, duplicates kept. */
  entries: MapEntry[];
  indefinite: boolean;
}

export interface TagItem extends Span {
  kind: 'tag';
  tag: bigint;
  item: Item;
}

export interface SimpleItem extends Span {
  kind: 'simple';
  value: number;
}

export interface FloatItem extends Span {
  kind: 'float';
  /** Width of the encoding in bytes: 2, 4 or 8. */
  size: number;
}

export type Item =
  | UintItem
  | NintItem
  | BytesItem
  | TextItem
  | ArrayItem
  | MapItem
  | TagItem
  | SimpleItem
  | FloatItem;

export type IntItem = UintItem | NintItem;

export class CborError extends Error {
  readonly offset: number;
  constructor(message: string, offset: number) {
    super(`offset ${offset}: ${message}`);
    this.name = 'CborError';
    this.offset = offset;
  }
}

const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

function decodeUtf8(bytes: Uint8Array): string | null {
  try {
    return utf8.decode(bytes);
  } catch {
    return null;
  }
}

type Frame =
  | { kind: 'array'; item: ArrayItem; remaining: bigint | null }
  | { kind: 'map'; item: MapItem; remaining: bigint | null; key: Item | null }
  | { kind: 'tag'; item: TagItem };

class Reader {
  private readonly bytes: Uint8Array;
  pos = 0;

  constructor(bytes: Uint8Array) {
    this.bytes = bytes;
  }

  private byte(): number {
    const b = this.bytes[this.pos];
    if (b === undefined) throw new CborError('unexpected end of input', this.pos);
    return b;
  }

  private left(): number {
    return this.bytes.length - this.pos;
  }

  private take(n: bigint): Uint8Array {
    if (n > BigInt(this.left())) throw new CborError('unexpected end of input', this.pos);
    const out = this.bytes.slice(this.pos, this.pos + Number(n));
    this.pos += Number(n);
    return out;
  }

  /** The argument of a head whose additional information is below 28. */
  private argument(ai: number): bigint {
    if (ai < 24) return BigInt(ai);
    const width = ai === 24 ? 1 : ai === 25 ? 2 : ai === 26 ? 4 : 8;
    if (width > this.left()) throw new CborError('unexpected end of input', this.pos);
    let v = 0n;
    for (let i = 0; i < width; i++) v = (v << 8n) | BigInt(this.bytes[this.pos + i] as number);
    this.pos += width;
    return v;
  }

  private indefiniteString(major: 2 | 3, start: number): BytesItem | TextItem {
    const chunks: Uint8Array[] = [];
    let valid = true;
    for (;;) {
      const ib = this.byte();
      if (ib === 0xff) {
        this.pos += 1;
        break;
      }
      const chunkMajor = ib >> 5;
      const ai = ib & 0x1f;
      if (chunkMajor !== major) {
        throw new CborError('chunk of an indefinite-length string has another major type', this.pos);
      }
      if (ai === 31) throw new CborError('indefinite-length chunk inside an indefinite-length string', this.pos);
      if (ai >= 28) throw new CborError('reserved additional information', this.pos);
      this.pos += 1;
      const chunk = this.take(this.argument(ai));
      if (major === 3 && decodeUtf8(chunk) === null) valid = false;
      chunks.push(chunk);
    }
    const total = chunks.reduce((n, c) => n + c.length, 0);
    const joined = new Uint8Array(total);
    let at = 0;
    for (const c of chunks) {
      joined.set(c, at);
      at += c.length;
    }
    if (major === 2) return { kind: 'bytes', value: joined, indefinite: true, start, end: this.pos };
    const text = valid ? decodeUtf8(joined) : null;
    return {
      kind: 'text',
      bytes: joined,
      utf8Valid: valid && text !== null,
      value: text ?? '',
      indefinite: true,
      start,
      end: this.pos,
    };
  }

  readItem(): Item {
    const stack: Frame[] = [];
    for (;;) {
      const start = this.pos;
      const ib = this.byte();
      let done: Item;
      if (ib === 0xff) {
        const top = stack[stack.length - 1];
        if (top === undefined || top.kind === 'tag' || top.remaining !== null) {
          throw new CborError('break outside an indefinite-length array or map', start);
        }
        if (top.kind === 'map' && top.key !== null) {
          throw new CborError('break after a map key that has no value', start);
        }
        this.pos += 1;
        stack.pop();
        top.item.end = this.pos;
        done = top.item;
      } else {
        const major = ib >> 5;
        const ai = ib & 0x1f;
        this.pos += 1;
        if (ai >= 28 && ai <= 30) throw new CborError('reserved additional information', start);
        if (ai === 31) {
          if (major === 2 || major === 3) {
            done = this.indefiniteString(major, start);
          } else if (major === 4) {
            const item: ArrayItem = { kind: 'array', items: [], indefinite: true, start, end: -1 };
            stack.push({ kind: 'array', item, remaining: null });
            continue;
          } else if (major === 5) {
            const item: MapItem = { kind: 'map', entries: [], indefinite: true, start, end: -1 };
            stack.push({ kind: 'map', item, remaining: null, key: null });
            continue;
          } else {
            throw new CborError(`indefinite length is not allowed for major type ${major}`, start);
          }
        } else {
          const arg = this.argument(ai);
          switch (major) {
            case 0:
              done = { kind: 'uint', value: arg, start, end: this.pos };
              break;
            case 1:
              done = { kind: 'nint', value: -1n - arg, start, end: this.pos };
              break;
            case 2: {
              const value = this.take(arg);
              done = { kind: 'bytes', value, indefinite: false, start, end: this.pos };
              break;
            }
            case 3: {
              const content = this.take(arg);
              const text = decodeUtf8(content);
              done = {
                kind: 'text',
                bytes: content,
                utf8Valid: text !== null,
                value: text ?? '',
                indefinite: false,
                start,
                end: this.pos,
              };
              break;
            }
            case 4: {
              const item: ArrayItem = { kind: 'array', items: [], indefinite: false, start, end: this.pos };
              if (arg === 0n) {
                done = item;
                break;
              }
              if (arg > BigInt(this.left())) throw new CborError('unexpected end of input', this.pos);
              stack.push({ kind: 'array', item, remaining: arg });
              continue;
            }
            case 5: {
              const item: MapItem = { kind: 'map', entries: [], indefinite: false, start, end: this.pos };
              if (arg === 0n) {
                done = item;
                break;
              }
              if (2n * arg > BigInt(this.left())) throw new CborError('unexpected end of input', this.pos);
              stack.push({ kind: 'map', item, remaining: 2n * arg, key: null });
              continue;
            }
            case 6: {
              // The tagged item is filled in when it completes.
              const item = { kind: 'tag', tag: arg, start, end: -1 } as TagItem;
              stack.push({ kind: 'tag', item });
              continue;
            }
            default: {
              // Major type 7.
              if (ai < 24) {
                done = { kind: 'simple', value: ai, start, end: this.pos };
              } else if (ai === 24) {
                if (arg < 32n) {
                  throw new CborError('simple value below 32 encoded with a one-byte argument', start);
                }
                done = { kind: 'simple', value: Number(arg), start, end: this.pos };
              } else {
                done = { kind: 'float', size: ai === 25 ? 2 : ai === 26 ? 4 : 8, start, end: this.pos };
              }
            }
          }
        }
      }

      // Attach the completed item to its parents, closing every container it completes.
      for (;;) {
        const top = stack[stack.length - 1];
        if (top === undefined) return done;
        if (top.kind === 'tag') {
          top.item.item = done;
          top.item.end = this.pos;
          stack.pop();
          done = top.item;
          continue;
        }
        if (top.kind === 'array') {
          top.item.items.push(done);
        } else if (top.key === null) {
          top.key = done;
        } else {
          top.item.entries.push({ key: top.key, value: done });
          top.key = null;
        }
        if (top.remaining !== null) {
          top.remaining -= 1n;
          if (top.remaining === 0n) {
            top.item.end = this.pos;
            stack.pop();
            done = top.item;
            continue;
          }
        }
        break;
      }
    }
  }
}

/**
 * Decodes `bytes` as exactly one well-formed data item followed by no further
 * bytes (rules.md, "Decoding"). Throws `CborError` otherwise.
 */
export function decodeCbor(bytes: Uint8Array): Item {
  const reader = new Reader(bytes);
  const item = reader.readItem();
  if (reader.pos !== bytes.length) {
    throw new CborError('bytes after the data item', reader.pos);
  }
  return item;
}

export function isInt(item: Item): item is IntItem {
  return item.kind === 'uint' || item.kind === 'nint';
}

/** The first entry, in encoded order, whose key is the integer `k` (rules.md, "Key matching"). */
export function intKeyEntry(map: MapItem, k: bigint): MapEntry | undefined {
  return map.entries.find((e) => isInt(e.key) && e.key.value === k);
}

export function hasIntKey(map: MapItem, k: bigint): boolean {
  return intKeyEntry(map, k) !== undefined;
}

/**
 * Calls `visit` on `root` and every item inside it, map keys included, without
 * recursion. Children are visited after their parent.
 */
export function walk(root: Item, visit: (item: Item) => void): void {
  const stack: Item[] = [root];
  for (;;) {
    const item = stack.pop();
    if (item === undefined) return;
    visit(item);
    switch (item.kind) {
      case 'array':
        for (let i = item.items.length - 1; i >= 0; i--) stack.push(item.items[i] as Item);
        break;
      case 'map':
        for (let i = item.entries.length - 1; i >= 0; i--) {
          const e = item.entries[i] as MapEntry;
          stack.push(e.value, e.key);
        }
        break;
      case 'tag':
        stack.push(item.item);
        break;
      default:
        break;
    }
  }
}
