/**
 * The JSON that cardano-db-sync stores in `tx_metadata.json` for a label-867
 * metadatum, which is what Blockfrost serves as `json_metadata` and so what
 * Sentinel ingests. The README in this directory gives the sources.
 *
 * 1. The ledger decodes the metadatum (cardano-ledger, `decodeMetadatum` in
 *    `Cardano.Ledger.Metadata`): maps, arrays, integers of major type 0 or 1,
 *    byte strings and text strings of at most 64 bytes, definite or indefinite
 *    lengths, any argument width, duplicate map keys kept. Anything else (tags,
 *    floats, simple values, longer strings, invalid UTF-8, bytes after the
 *    item) cannot be in a transaction, so db-sync has no row for it.
 * 2. db-sync renders the value with `metadataValueToJsonNoSchema`
 *    (`Cardano.DbSync.Era.Shelley.Generic.Metadata`): an integer as a JSON
 *    number, a byte string as "0x" and lowercase hex, a text string as itself,
 *    an array as an array, a map as an object. A map key becomes a string: an
 *    integer by its decimal digits, a byte string as "0x" and hex, a text
 *    string as itself, an array or map as its own compact aeson JSON text.
 *    `Aeson.object` keeps the last of several entries with the same key string.
 * 3. `safeDecodeToJson` (`Cardano.DbSync.Era.Util`) stores NULL instead when
 *    the aeson text contains `\u000`, which aeson writes for U+0000 to U+0008,
 *    U+000B, U+000C, U+000E and U+000F, and which a backslash followed by
 *    "u000" in a text also produces.
 * 4. PostgreSQL stores the text as `jsonb`, which keeps the last of duplicate
 *    keys and orders object keys by byte length, then bytewise. The text this
 *    module returns uses that order.
 */

export type Metadatum =
  | { t: 'int'; v: bigint }
  | { t: 'bytes'; v: Uint8Array }
  | { t: 'text'; v: string }
  | { t: 'list'; v: Metadatum[] }
  | { t: 'map'; v: [Metadatum, Metadatum][] };

/** The bytes are not a ledger metadatum, so no transaction carries them. */
export class NotAMetadatum extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'NotAMetadatum';
  }
}

export type Rendering =
  /** db-sync stores this JSON. */
  | { kind: 'json'; text: string }
  /** db-sync stores a row with `json` NULL. */
  | { kind: 'null'; reason: string }
  /** No transaction can carry these bytes, so db-sync has no row. */
  | { kind: 'none'; reason: string };

const MAX_STRING = 64;
const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

function toHex(b: Uint8Array): string {
  let s = '';
  for (const x of b) s += x.toString(16).padStart(2, '0');
  return s;
}

type Frame =
  | { kind: 'list'; items: Metadatum[]; remaining: number | null }
  | { kind: 'map'; entries: [Metadatum, Metadatum][]; key: Metadatum | null; remaining: number | null };

/**
 * Decodes one metadatum, as the ledger's decoder accepts it, or throws
 * NotAMetadatum. Iterative, so nesting as deep as a transaction allows does
 * not exhaust the stack.
 */
export function decodeMetadatum(bytes: Uint8Array): Metadatum {
  let at = 0;
  const need = (n: number) => {
    if (at + n > bytes.length) throw new NotAMetadatum(`truncated at offset ${at}`);
  };
  const arg = (ai: number): bigint | null => {
    if (ai < 24) return BigInt(ai);
    if (ai === 31) return null;
    if (ai > 27) throw new NotAMetadatum(`reserved additional information ${ai} at offset ${at - 1}`);
    const n = 1 << (ai - 24);
    need(n);
    let v = 0n;
    for (let i = 0; i < n; i++) v = (v << 8n) | BigInt(bytes[at++] as number);
    return v;
  };
  const length = (v: bigint): number => {
    if (v > BigInt(bytes.length)) throw new NotAMetadatum(`a length of ${v} exceeds the input at offset ${at}`);
    return Number(v);
  };
  /** A byte or text string's content: definite, or indefinite as definite chunks of the same major type. */
  const stringContent = (major: number, a: bigint | null): Uint8Array[] => {
    if (a !== null) {
      const n = length(a);
      need(n);
      const chunk = bytes.subarray(at, at + n);
      at += n;
      return [chunk];
    }
    const chunks: Uint8Array[] = [];
    for (;;) {
      need(1);
      if (bytes[at] === 0xff) {
        at++;
        return chunks;
      }
      const head = bytes[at++] as number;
      if (head >> 5 !== major || (head & 31) === 31) throw new NotAMetadatum(`a chunk of an indefinite string is not a definite string of the same type at offset ${at - 1}`);
      chunks.push(...stringContent(major, arg(head & 31)));
    }
  };

  const stack: Frame[] = [];
  let result: Metadatum | null = null;
  const emit = (m: Metadatum) => {
    const top = stack[stack.length - 1];
    if (top === undefined) {
      result = m;
      return;
    }
    if (top.kind === 'list') top.items.push(m);
    else if (top.key === null) {
      top.key = m;
      return;
    } else {
      top.entries.push([top.key, m]);
      top.key = null;
    }
    if (top.remaining !== null) top.remaining--;
  };
  // Closes every definite container that is complete, innermost first.
  const close = () => {
    for (;;) {
      const top = stack[stack.length - 1];
      if (top === undefined || top.remaining !== 0) return;
      stack.pop();
      emit(top.kind === 'list' ? { t: 'list', v: top.items } : { t: 'map', v: top.entries });
    }
  };

  do {
    need(1);
    const head = bytes[at++] as number;
    const major = head >> 5;
    const ai = head & 31;
    if (head === 0xff) {
      const top = stack[stack.length - 1];
      if (top === undefined || top.remaining !== null || (top.kind === 'map' && top.key !== null)) {
        throw new NotAMetadatum(`an unexpected break at offset ${at - 1}`);
      }
      stack.pop();
      emit(top.kind === 'list' ? { t: 'list', v: top.items } : { t: 'map', v: top.entries });
      close();
      continue;
    }
    switch (major) {
      case 0:
      case 1: {
        const a = arg(ai);
        if (a === null) throw new NotAMetadatum(`an indefinite integer at offset ${at - 1}`);
        emit({ t: 'int', v: major === 0 ? a : -1n - a });
        break;
      }
      case 2: {
        const content = concat(stringContent(2, arg(ai)));
        if (content.length > MAX_STRING) throw new NotAMetadatum(`a byte string of ${content.length} bytes, over 64`);
        emit({ t: 'bytes', v: content });
        break;
      }
      case 3: {
        const chunks = stringContent(3, arg(ai));
        let text = '';
        let size = 0;
        for (const c of chunks) {
          size += c.length;
          try {
            text += utf8.decode(c);
          } catch {
            throw new NotAMetadatum('a text string that is not valid UTF-8');
          }
        }
        if (size > MAX_STRING) throw new NotAMetadatum(`a text string of ${size} bytes, over 64`);
        emit({ t: 'text', v: text });
        break;
      }
      case 4: {
        const a = arg(ai);
        stack.push({ kind: 'list', items: [], remaining: a === null ? null : length(a) });
        break;
      }
      case 5: {
        const a = arg(ai);
        stack.push({ kind: 'map', entries: [], key: null, remaining: a === null ? null : length(a) });
        break;
      }
      case 6:
        throw new NotAMetadatum(`a tag at offset ${at - 1}`);
      default:
        throw new NotAMetadatum(`a float or simple value at offset ${at - 1}`);
    }
    close();
  } while (stack.length > 0);
  if (at !== bytes.length) throw new NotAMetadatum(`${bytes.length - at} bytes after the metadatum`);
  return result as unknown as Metadatum;
}

function concat(parts: Uint8Array[]): Uint8Array {
  if (parts.length === 1) return parts[0] as Uint8Array;
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

/** aeson's Value, as `metadataValueToJsonNoSchema` builds it. Object keys are unique, the last entry kept. */
export type Json =
  | { t: 'num'; v: bigint }
  | { t: 'str'; v: string }
  | { t: 'arr'; v: Json[] }
  | { t: 'obj'; v: Map<string, Json> };

/** `metadataValueToJsonNoSchema`, iteratively. */
export function toJson(root: Metadatum): Json {
  type Work = { m: Metadatum; done: Json[]; next: number };
  const children = (m: Metadatum): Metadatum[] =>
    m.t === 'list' ? m.v : m.t === 'map' ? m.v.flatMap(([k, v]) => [k, v]) : [];
  const leaf = (m: Metadatum): Json | null =>
    m.t === 'int' ? { t: 'num', v: m.v } : m.t === 'bytes' ? { t: 'str', v: `0x${toHex(m.v)}` } : m.t === 'text' ? { t: 'str', v: m.v } : null;
  const build = (m: Metadatum, done: Json[]): Json => {
    if (m.t === 'list') return { t: 'arr', v: done };
    const obj = new Map<string, Json>();
    (m as Extract<Metadatum, { t: 'map' }>).v.forEach(([k], i) => {
      const value = done[2 * i + 1] as Json;
      const key = done[2 * i] as Json;
      // Map.prototype.set keeps the last value for a repeated key, as Aeson.object does.
      obj.set(keyString(k, key), value);
    });
    return { t: 'obj', v: obj };
  };
  const first = leaf(root);
  if (first !== null) return first;
  const stack: Work[] = [{ m: root, done: [], next: 0 }];
  for (;;) {
    const top = stack[stack.length - 1] as Work;
    const kids = children(top.m);
    if (top.next < kids.length) {
      const child = kids[top.next++] as Metadatum;
      const l = leaf(child);
      if (l !== null) top.done.push(l);
      else stack.push({ m: child, done: [], next: 0 });
      continue;
    }
    stack.pop();
    const built = build(top.m, top.done);
    const parent = stack[stack.length - 1];
    if (parent === undefined) return built;
    parent.done.push(built);
  }
}

/** `convKey`: the string a map key becomes. */
function keyString(k: Metadatum, asJson: Json): string {
  if (k.t === 'int') return k.v.toString();
  if (k.t === 'bytes') return `0x${toHex(k.v)}`;
  if (k.t === 'text') return k.v;
  return aesonText(asJson);
}

/** aeson's string escaping: `"`, `\`, \n, \r and \t by name, other characters below U+0020 as \u00XX, nothing else. */
function aesonString(s: string): string {
  let out = '"';
  for (const ch of s) {
    const c = ch.codePointAt(0) as number;
    if (ch === '"') out += '\\"';
    else if (ch === '\\') out += '\\\\';
    else if (ch === '\n') out += '\\n';
    else if (ch === '\r') out += '\\r';
    else if (ch === '\t') out += '\\t';
    else if (c < 0x20) out += `\\u${c.toString(16).padStart(4, '0')}`;
    else out += ch;
  }
  return `${out}"`;
}

const encoder = new TextEncoder();

function byBytes(a: string, b: string): number {
  return Buffer.compare(encoder.encode(a), encoder.encode(b));
}

/** jsonb's key order: shorter keys first by byte length, then bytewise. */
function byLengthThenBytes(a: string, b: string): number {
  const x = encoder.encode(a);
  const y = encoder.encode(b);
  return x.length !== y.length ? x.length - y.length : Buffer.compare(x, y);
}

/** Compact JSON text, with the given key order and string writer, iteratively. */
function writeJson(root: Json, order: (a: string, b: string) => number, str: (s: string) => string): string {
  const out: string[] = [];
  const work: (Json | string)[] = [root];
  while (work.length > 0) {
    const w = work.pop() as Json | string;
    if (typeof w === 'string') {
      out.push(w);
      continue;
    }
    if (w.t === 'num') out.push(w.v.toString());
    else if (w.t === 'str') out.push(str(w.v));
    else if (w.t === 'arr') {
      const parts: (Json | string)[] = ['['];
      w.v.forEach((x, i) => {
        if (i > 0) parts.push(',');
        parts.push(x);
      });
      parts.push(']');
      for (let i = parts.length - 1; i >= 0; i--) work.push(parts[i] as Json | string);
    } else {
      const parts: (Json | string)[] = ['{'];
      [...w.v.keys()].sort(order).forEach((k, i) => {
        if (i > 0) parts.push(',');
        parts.push(`${str(k)}:`, w.v.get(k) as Json);
      });
      parts.push('}');
      for (let i = parts.length - 1; i >= 0; i--) work.push(parts[i] as Json | string);
    }
  }
  return out.join('');
}

/** `Aeson.encode`: keys in the order of aeson's ordered KeyMap (by code point), aeson's escaping. */
export function aesonText(j: Json): string {
  return writeJson(j, byBytes, aesonString);
}

/** The JSON as jsonb holds it: keys ordered by byte length, then bytewise; standard escaping. */
export function jsonbText(j: Json): string {
  return writeJson(j, byLengthThenBytes, (s) => JSON.stringify(s));
}

/** What db-sync stores in `tx_metadata.json` for these metadatum bytes. */
export function renderDbSyncJson(metadatum: Uint8Array): Rendering {
  let m: Metadatum;
  try {
    m = decodeMetadatum(metadatum);
  } catch (e) {
    if (e instanceof NotAMetadatum) return { kind: 'none', reason: e.message };
    throw e;
  }
  const json = toJson(m);
  if (aesonText(json).includes('\\u000')) {
    return { kind: 'null', reason: 'the aeson text contains \\u000, which safeDecodeToJson stores as NULL' };
  }
  return { kind: 'json', text: jsonbText(json) };
}
