/**
 * Native scripts carried in a native-script scope (rules.md, "Native scripts").
 *
 * The script is decoded from its bytes under "Decoding" and matched against
 * `native_script` (conway.cddl:385-416) as rules.md writes it out. It is hashed
 * as received, never re-encoded. Evaluation counts time locks as satisfied (D8)
 * and follows the ledger's `evalTimelock` otherwise.
 */
import { decodeCbor, isInt, type Item } from './cbor.js';
import { blake2b224, concatBytes, toHex } from './crypto.js';

export type NativeScript =
  | { type: 'sig'; keyHash: Uint8Array }
  | { type: 'all'; scripts: NativeScript[] }
  | { type: 'any'; scripts: NativeScript[] }
  | { type: 'atLeast'; n: bigint; scripts: NativeScript[] }
  | { type: 'after'; slot: bigint }
  | { type: 'before'; slot: bigint };

const INT64_MIN = -(2n ** 63n);
const INT64_MAX = 2n ** 63n - 1n;

/** blake2b-224 of 0x00 followed by the script bytes (CIP-29, Specification, CBOR). */
export function nativeScriptHash(scriptBytes: Uint8Array): Uint8Array {
  return blake2b224(concatBytes(new Uint8Array([0x00]), scriptBytes));
}

/** Matches a decoded item against the grammar, without recursion. Null when it does not match. */
export function matchNativeScript(root: Item): NativeScript | null {
  let result: NativeScript | null = null;
  const jobs: { item: Item; place: (s: NativeScript) => void }[] = [
    {
      item: root,
      place: (s) => {
        result = s;
      },
    },
  ];
  for (;;) {
    const job = jobs.pop();
    if (job === undefined) break;
    const { item, place } = job;
    if (item.kind !== 'array') return null;
    const [tag, a, b] = item.items;
    if (tag === undefined || tag.kind !== 'uint') return null;
    const n = item.items.length;
    switch (tag.value) {
      case 0n:
        if (n !== 2 || a === undefined || a.kind !== 'bytes' || a.value.length !== 28) return null;
        place({ type: 'sig', keyHash: a.value });
        break;
      case 1n:
      case 2n: {
        if (n !== 2 || a === undefined || a.kind !== 'array') return null;
        const scripts: NativeScript[] = new Array<NativeScript>(a.items.length);
        place(tag.value === 1n ? { type: 'all', scripts } : { type: 'any', scripts });
        a.items.forEach((child, i) =>
          jobs.push({
            item: child,
            place: (s) => {
              scripts[i] = s;
            },
          }),
        );
        break;
      }
      case 3n: {
        if (n !== 3 || a === undefined || !isInt(a) || a.value < INT64_MIN || a.value > INT64_MAX) return null;
        if (b === undefined || b.kind !== 'array') return null;
        const scripts: NativeScript[] = new Array<NativeScript>(b.items.length);
        place({ type: 'atLeast', n: a.value, scripts });
        b.items.forEach((child, i) =>
          jobs.push({
            item: child,
            place: (s) => {
              scripts[i] = s;
            },
          }),
        );
        break;
      }
      case 4n:
      case 5n:
        if (n !== 2 || a === undefined || a.kind !== 'uint') return null;
        place(tag.value === 4n ? { type: 'after', slot: a.value } : { type: 'before', slot: a.value });
        break;
      default:
        return null;
    }
  }
  return result;
}

/** Decodes script bytes: one well-formed item, nothing after it, matching the grammar. */
export function decodeNativeScript(scriptBytes: Uint8Array): NativeScript | null {
  let item: Item;
  try {
    item = decodeCbor(scriptBytes);
  } catch {
    return null;
  }
  return matchNativeScript(item);
}

function children(s: NativeScript): NativeScript[] {
  return s.type === 'all' || s.type === 'any' || s.type === 'atLeast' ? s.scripts : [];
}

/**
 * sat(script, K) from rules.md, "Evaluation", over a set of key hashes given as
 * lowercase hex. Evaluated without recursion.
 */
export function satisfies(root: NativeScript, keyHashes: ReadonlySet<string>): boolean {
  const value = new Map<NativeScript, boolean>();
  const stack: { node: NativeScript; expanded: boolean }[] = [{ node: root, expanded: false }];
  for (;;) {
    const top = stack[stack.length - 1];
    if (top === undefined) break;
    if (!top.expanded) {
      top.expanded = true;
      for (const c of children(top.node)) stack.push({ node: c, expanded: false });
      continue;
    }
    stack.pop();
    const s = top.node;
    let v: boolean;
    switch (s.type) {
      case 'sig':
        v = keyHashes.has(toHex(s.keyHash));
        break;
      case 'after':
      case 'before':
        v = true;
        break;
      case 'all':
        v = s.scripts.every((c) => value.get(c) === true);
        break;
      case 'any':
        v = s.scripts.some((c) => value.get(c) === true);
        break;
      case 'atLeast':
        v = s.n <= BigInt(s.scripts.filter((c) => value.get(c) === true).length);
        break;
    }
    value.set(s, v);
  }
  return value.get(root) === true;
}
