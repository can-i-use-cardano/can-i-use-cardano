/**
 * The reference validator for one label-867 metadatum (rules.md).
 *
 * The steps and the rules inside each step run in the order rules.md and
 * rules.json give. A rule is evaluated over every item it names before the next
 * rule runs, and the first rule that does not hold gives the verdict and the
 * reason code. `ignored` rules only add reports to the record; `permitted` and
 * `derive` rules never stop evaluation.
 */
import {
  CborError,
  decodeCbor,
  intKeyEntry,
  isInt,
  walk,
  type ArrayItem,
  type Item,
  type MapEntry,
  type MapItem,
} from './cbor.js';
import { calidusId, isZeroKey } from './calidus.js';
import { blake2b224, blake2b256, bytesEqual, concatBytes, toHex, verifyEd25519 } from './crypto.js';
import { decodeNativeScript, nativeScriptHash, satisfies, type NativeScript } from './native-script.js';
import { rule } from './rules.js';

export type Verdict = 'valid' | 'invalid' | 'unsupported';

/** A segment of a reported path (case-format.md, "The extracted record"). */
export type PathSegment = { int: bigint } | { text: string } | { cborHex: string };

export interface Report {
  path: PathSegment[];
  reasonCode: string;
  /** Byte offset, in the metadatum, of the key of the entry the report names. */
  keyOffset: number;
}

export interface CalidusRecord {
  key: Uint8Array;
  id: string | null;
  revokes: boolean;
}

export interface RegistrationRecord {
  version: bigint;
  scope: { type: bigint; id: Uint8Array };
  method: bigint;
  featureSet: bigint[];
  nonce: bigint;
  oracleUri: string[] | null;
  cipDetails: bigint[] | null;
  calidus: CalidusRecord | null;
  ignored: Report[];
  dropped: Report[];
}

export interface Judgement {
  outcome: Verdict;
  reasonCode: string | null;
  /** The rule that stopped evaluation, or null when the outcome is valid. */
  ruleId: string | null;
  record: RegistrationRecord | null;
}

/** What validation needs to know about earlier registrations: the scope's highest valid nonce. */
export interface NonceContext {
  highestNonce(scopeType: bigint, scopeIdHex: string): bigint | null;
}

export const EMPTY_CONTEXT: NonceContext = { highestNonce: () => null };

/** Thrown inside the evaluation to stop at a rule; caught by `validateRegistration`. */
class Stop {
  readonly ruleId: string;
  constructor(ruleId: string) {
    this.ruleId = ruleId;
  }
}

function stop(ruleId: string): never {
  throw new Stop(ruleId);
}

function check(holds: boolean, ruleId: string): void {
  if (!holds) stop(ruleId);
}

function code(ruleId: string): string {
  const c = rule(ruleId).reasonCode;
  if (c === null) throw new Error(`rule ${ruleId} has no reason code`);
  return c;
}

// Step 1 helpers.

/** DEC-002: a value of the ledger's `metadatum` type. */
function isMetadatum(root: Item): boolean {
  let ok = true;
  walk(root, (item) => {
    switch (item.kind) {
      case 'uint':
      case 'nint':
      case 'array':
      case 'map':
        break;
      case 'bytes':
        if (item.value.length > 64) ok = false;
        break;
      case 'text':
        if (!item.utf8Valid || item.bytes.length > 64) ok = false;
        break;
      default:
        ok = false;
    }
  });
  return ok;
}

/**
 * A number for each value such that two values have equal numbers exactly when
 * they are equal under rules.md, "Value equality". A composite value is named
 * by its children's numbers, and every value is numbered once, so the work is
 * linear in the size of the metadatum at any depth of nesting, in keys as well
 * as values. Computed without recursion. Only metadatum kinds occur here,
 * because DEC-002 runs first.
 */
class ValueIds {
  private readonly ids = new Map<Item, number>();
  private readonly interned = new Map<string, number>();

  of(root: Item): number {
    const stack: { item: Item; expanded: boolean }[] = [{ item: root, expanded: false }];
    for (;;) {
      const top = stack[stack.length - 1];
      if (top === undefined) break;
      const item = top.item;
      if (this.ids.has(item)) {
        stack.pop();
        continue;
      }
      if (!top.expanded) {
        top.expanded = true;
        if (item.kind === 'array') for (const c of item.items) stack.push({ item: c, expanded: false });
        if (item.kind === 'map') {
          for (const e of item.entries) stack.push({ item: e.key, expanded: false }, { item: e.value, expanded: false });
        }
        continue;
      }
      stack.pop();
      this.ids.set(item, this.intern(this.signature(item)));
    }
    return this.ids.get(root) as number;
  }

  private signature(item: Item): string {
    const id = (c: Item): number => this.ids.get(c) as number;
    switch (item.kind) {
      case 'uint':
      case 'nint':
        return `i${item.value}`;
      case 'bytes':
        return `b${toHex(item.value)}`;
      case 'text':
        return `t${toHex(item.bytes)}`;
      case 'array':
        return `a${item.items.map(id).join(',')}`;
      case 'map':
        return `m${item.entries
          .map((e) => `${id(e.key)}=${id(e.value)}`)
          .sort()
          .join(',')}`;
      default:
        throw new Error(`value equality is not defined here for ${item.kind}`);
    }
  }

  private intern(signature: string): number {
    let n = this.interned.get(signature);
    if (n === undefined) {
      n = this.interned.size;
      this.interned.set(signature, n);
    }
    return n;
  }
}

function hasDuplicateKey(map: MapItem, ids: ValueIds): boolean {
  const seen = new Set<number>();
  for (const e of map.entries) {
    const n = ids.of(e.key);
    if (seen.has(n)) return true;
    seen.add(n);
  }
  return false;
}

function anyMapHasDuplicateKey(root: Item, ids: ValueIds): boolean {
  let found = false;
  walk(root, (item) => {
    if (!found && item.kind === 'map' && hasDuplicateKey(item, ids)) found = true;
  });
  return found;
}

function isIntKey(key: Item, values: readonly bigint[]): boolean {
  return isInt(key) && values.includes(key.value);
}

/**
 * DEC-003. The core is every map except one that is, or lies within, the value
 * of a registration entry whose key is not the integer 0, 1 or 2, or the value
 * of a payload entry whose key is not the integer 1, 2, 3, 4 or 7. When the
 * metadatum is not a map it has no registration entries, so every map is in
 * the core.
 */
function coreHasDuplicateKey(root: Item, ids: ValueIds): boolean {
  if (root.kind !== 'map') return anyMapHasDuplicateKey(root, ids);
  if (hasDuplicateKey(root, ids)) return true;
  for (const e of root.entries) {
    if (anyMapHasDuplicateKey(e.key, ids)) return true;
    if (!isIntKey(e.key, [0n, 1n, 2n])) continue;
    const isPayloadEntry = isInt(e.key) && e.key.value === 1n;
    if (isPayloadEntry && e.value.kind === 'map') {
      const payload = e.value;
      if (hasDuplicateKey(payload, ids)) return true;
      for (const pe of payload.entries) {
        if (anyMapHasDuplicateKey(pe.key, ids)) return true;
        if (isIntKey(pe.key, [1n, 2n, 3n, 4n, 7n]) && anyMapHasDuplicateKey(pe.value, ids)) return true;
      }
    } else if (anyMapHasDuplicateKey(e.value, ids)) {
      return true;
    }
  }
  return false;
}

// Step 4 helpers.

/** rules.md, "Key order in version 2", for every map within `root`, itself included. */
function keyOrderHolds(root: Item): boolean {
  let ok = true;
  walk(root, (item) => {
    if (!ok || item.kind !== 'map') return;
    let last: bigint | null = null;
    for (const e of item.entries) {
      if (!isInt(e.key)) continue;
      if (last !== null && e.key.value <= last) {
        ok = false;
        return;
      }
      last = e.key.value;
    }
  });
  return ok;
}

/** PAY-009: an array of at least two text strings, the first 5 to 64 bytes, the others 1 to 64. */
function isUri(item: Item): boolean {
  if (item.kind !== 'array' || item.items.length < 2) return false;
  return item.items.every(
    (part, i) => part.kind === 'text' && part.bytes.length >= (i === 0 ? 5 : 1) && part.bytes.length <= 64,
  );
}

/** PAY-010: a map whose keys are all unsigned integers, with no duplicate keys in any map at any depth. */
function isCipDetails(item: Item, ids: ValueIds): boolean {
  if (item.kind !== 'map') return false;
  if (!item.entries.every((e) => e.key.kind === 'uint')) return false;
  return !anyMapHasDuplicateKey(item, ids);
}

function segment(key: Item, metadatum: Uint8Array): PathSegment {
  if (isInt(key)) return { int: key.value };
  if (key.kind === 'text') return { text: key.value };
  return { cborHex: toHex(metadatum.subarray(key.start, key.end)) };
}

// Step 7 and 8 helpers.

interface V1Witness {
  form: 'array';
  publicKey: Uint8Array;
  signature: Uint8Array;
}

interface CoseWitness {
  form: 'cose';
  map: MapItem;
  publicKey: Uint8Array;
  protectedContent: Uint8Array;
  hashed: bigint;
  cosePayload: Uint8Array;
  signature: Uint8Array;
  address: Uint8Array;
}

const SIGNATURE1 = new TextEncoder().encode('Signature1');

function bstrHead(length: number): Uint8Array {
  if (length < 24) return new Uint8Array([0x40 | length]);
  if (length < 0x100) return new Uint8Array([0x58, length]);
  return new Uint8Array([0x59, length >> 8, length & 0xff]);
}

/** ["Signature1", protected, h'', payload], definite lengths and shortest heads (rules.md, "The signed message"). */
export function sigStructure(protectedContent: Uint8Array, cosePayload: Uint8Array): Uint8Array {
  return concatBytes(
    new Uint8Array([0x84, 0x60 | SIGNATURE1.length]),
    SIGNATURE1,
    bstrHead(protectedContent.length),
    protectedContent,
    new Uint8Array([0x40]),
    bstrHead(cosePayload.length),
    cosePayload,
  );
}

function isBytesOfLength(item: Item | undefined, length: number): item is Item & { kind: 'bytes' } {
  return item !== undefined && item.kind === 'bytes' && item.value.length === length;
}

function entryValue(map: MapItem, k: bigint): Item | undefined {
  return intKeyEntry(map, k)?.value;
}

/** WIT-008: exactly the four COSE_Key entries 1: 1, 3: -8, -1: 6, -2: bytes(32). */
function coseKeyHolds(key: MapItem): boolean {
  if (key.entries.length !== 4) return false;
  if (!key.entries.every((e) => isIntKey(e.key, [1n, 3n, -1n, -2n]))) return false;
  const kty = entryValue(key, 1n);
  const alg = entryValue(key, 3n);
  const crv = entryValue(key, -1n);
  const x = entryValue(key, -2n);
  return (
    kty !== undefined &&
    isInt(kty) &&
    kty.value === 1n &&
    alg !== undefined &&
    isInt(alg) &&
    alg.value === -8n &&
    crv !== undefined &&
    isInt(crv) &&
    crv.value === 6n &&
    isBytesOfLength(x, 32)
  );
}

/** WIT-010: the protected header decodes to exactly {1: -8, "address": bytes(28)}. Returns the address. */
function protectedAddress(content: Uint8Array): Uint8Array | null {
  let header: Item;
  try {
    header = decodeCbor(content);
  } catch (e) {
    if (e instanceof CborError) return null;
    throw e;
  }
  if (header.kind !== 'map' || header.entries.length !== 2) return null;
  let alg: MapEntry | undefined;
  let address: MapEntry | undefined;
  for (const e of header.entries) {
    if (isInt(e.key) && e.key.value === 1n) alg = e;
    else if (e.key.kind === 'text' && e.key.utf8Valid && e.key.value === 'address') address = e;
  }
  if (alg === undefined || address === undefined) return null;
  if (!isInt(alg.value) || alg.value.value !== -8n) return null;
  if (address.value.kind !== 'bytes' || address.value.value.length !== 28) return null;
  return address.value.value;
}

function evaluate(metadatum: Uint8Array, context: NonceContext): RegistrationRecord {
  // Step 1: decode.
  let root: Item;
  try {
    root = decodeCbor(metadatum);
  } catch (e) {
    if (e instanceof CborError) stop('DEC-001');
    throw e;
  }
  check(isMetadatum(root), 'DEC-002');
  const ids = new ValueIds();
  check(!coreHasDuplicateKey(root, ids), 'DEC-003');
  // DEC-004 is permitted: any well-formed encoding is accepted.

  // Step 2: envelope.
  if (root.kind !== 'map') stop('ENV-001');
  const registration: MapItem = root;
  const versionEntry = intKeyEntry(registration, 0n);
  check(versionEntry === undefined || versionEntry.value.kind === 'uint', 'ENV-002');
  const ignored: Report[] = [];
  for (const e of registration.entries) {
    if (!isIntKey(e.key, [0n, 1n, 2n])) {
      ignored.push({ path: [segment(e.key, metadatum)], reasonCode: code('ENV-003'), keyOffset: e.key.start });
    }
  }
  // ENV-004 is permitted: registration entries may appear in any order.

  // Step 3: version.
  const version = versionEntry === undefined ? 1n : (versionEntry.value as Item & { kind: 'uint' }).value;
  check(version === 1n || version === 2n, 'VER-001');

  // Step 4: payload.
  const payloadEntry = intKeyEntry(registration, 1n);
  if (payloadEntry === undefined) stop('PAY-001');
  if (payloadEntry.value.kind !== 'map') stop('PAY-002');
  const payload: MapItem = payloadEntry.value;
  const payloadBytes = metadatum.subarray(payload.start, payload.end);
  const payloadPath = segment(payloadEntry.key, metadatum);
  check([1n, 2n, 3n, 4n].every((k) => intKeyEntry(payload, k) !== undefined), 'PAY-003');
  check(version !== 2n || keyOrderHolds(payload), 'PAY-004');
  const featureSet = entryValue(payload, 2n) as Item;
  check(featureSet.kind === 'array' && featureSet.items.every((f) => f.kind === 'uint'), 'PAY-005');
  const nonceItem = entryValue(payload, 4n) as Item;
  if (nonceItem.kind !== 'uint') stop('PAY-006');
  const nonce = nonceItem.value;
  const calidusEntry = intKeyEntry(payload, 7n);
  check(version !== 2n || calidusEntry === undefined || isBytesOfLength(calidusEntry.value, 32), 'PAY-007');
  const definedKeys = version === 1n ? [1n, 2n, 3n, 4n, 5n, 6n] : [1n, 2n, 3n, 4n, 5n, 6n, 7n];
  for (const e of payload.entries) {
    if (!isIntKey(e.key, definedKeys)) {
      ignored.push({
        path: [payloadPath, segment(e.key, metadatum)],
        reasonCode: code('PAY-008'),
        keyOffset: e.key.start,
      });
    }
  }
  const dropped: Report[] = [];
  let oracleUri: string[] | null = null;
  const uriEntry = intKeyEntry(payload, 5n);
  if (uriEntry !== undefined) {
    if (isUri(uriEntry.value)) {
      oracleUri = (uriEntry.value as ArrayItem).items.map((p) => (p.kind === 'text' ? p.value : ''));
    } else {
      dropped.push({
        path: [payloadPath, segment(uriEntry.key, metadatum)],
        reasonCode: code('PAY-009'),
        keyOffset: uriEntry.key.start,
      });
    }
  }
  let cipDetails: bigint[] | null = null;
  const detailsEntry = intKeyEntry(payload, 6n);
  if (detailsEntry !== undefined) {
    if (isCipDetails(detailsEntry.value, ids)) {
      cipDetails = (detailsEntry.value as MapItem).entries.map((e) => (e.key as Item & { kind: 'uint' }).value);
    } else {
      dropped.push({
        path: [payloadPath, segment(detailsEntry.key, metadatum)],
        reasonCode: code('PAY-010'),
        keyOffset: detailsEntry.key.start,
      });
    }
  }
  // PAY-011 and PAY-012 are permitted.

  // Step 5: scope.
  const scope = entryValue(payload, 1n) as Item;
  if (scope.kind !== 'array' || scope.items[0]?.kind !== 'uint') stop('SCP-001');
  const scopeType = (scope.items[0] as Item & { kind: 'uint' }).value;
  check(version === 1n ? scopeType === 0n : scopeType === 0n || scopeType === 1n, 'SCP-002');
  let script: NativeScript | null = null;
  if (scopeType === 0n) {
    check(scope.items.length === 3 && isBytesOfLength(scope.items[1], 28), 'SCP-003');
    const chunks = scope.items[2] as Item;
    if (chunks.kind !== 'array') stop('SCP-004');
    check(
      chunks.items.length >= 1 &&
        chunks.items.every((c) => c.kind === 'bytes' && c.value.length >= 1 && c.value.length <= 64),
      'SCP-005',
    );
    const scriptBytes = concatBytes(...chunks.items.map((c) => (c as Item & { kind: 'bytes' }).value));
    script = decodeNativeScript(scriptBytes);
    check(script !== null, 'SCP-006');
    const policyId = (scope.items[1] as Item & { kind: 'bytes' }).value;
    check(bytesEqual(nativeScriptHash(scriptBytes), policyId), 'SCP-007');
  }
  if (scopeType === 1n) {
    check(scope.items.length === 2 && isBytesOfLength(scope.items[1], 28), 'SCP-008');
  }
  const scopeId = (scope.items[1] as Item & { kind: 'bytes' }).value;

  // Step 6: method.
  const methodItem = entryValue(payload, 3n) as Item;
  if (methodItem.kind !== 'array' || methodItem.items[0]?.kind !== 'uint') stop('MTH-001');
  const method = (methodItem.items[0] as Item & { kind: 'uint' }).value;
  check(version === 1n ? method === 0n : method === 0n || method === 2n, 'MTH-002');
  check(methodItem.items.length === 1, 'MTH-003');

  // Step 7: witness.
  const witnessEntry = intKeyEntry(registration, 2n);
  if (witnessEntry === undefined) stop('WIT-001');
  if (witnessEntry.value.kind !== 'array' || witnessEntry.value.items.length < 1) stop('WIT-002');
  const witnessItems = witnessEntry.value.items;
  check(
    witnessItems.every((w) => (method === 0n ? w.kind === 'array' : w.kind === 'map')),
    'WIT-003',
  );
  let witnesses: (V1Witness | CoseWitness)[];
  if (method === 0n) {
    check(
      witnessItems.every(
        (w) => w.kind === 'array' && w.items.length === 2 && isBytesOfLength(w.items[0], 32) && isBytesOfLength(w.items[1], 64),
      ),
      'WIT-004',
    );
    witnesses = witnessItems.map((w) => {
      const [pk, sig] = (w as ArrayItem).items as [Item & { kind: 'bytes' }, Item & { kind: 'bytes' }];
      return { form: 'array', publicKey: pk.value, signature: sig.value };
    });
  } else {
    const maps = witnessItems as MapItem[];
    check(
      maps.every((w) => {
        const t = intKeyEntry(w, 0n);
        return t === undefined || t.value.kind === 'uint';
      }),
      'WIT-005',
    );
    check(
      maps.every((w) => {
        const t = intKeyEntry(w, 0n);
        return t === undefined || (t.value as Item & { kind: 'uint' }).value === 0n;
      }),
      'WIT-006',
    );
    check(
      maps.every(
        (w) =>
          entryValue(w, 1n)?.kind === 'map' &&
          entryValue(w, 2n)?.kind === 'array' &&
          w.entries.every((e) => isIntKey(e.key, [0n, 1n, 2n])),
      ),
      'WIT-007',
    );
    check(
      maps.every((w) => coseKeyHolds(entryValue(w, 1n) as MapItem)),
      'WIT-008',
    );
    check(
      maps.every((w) => {
        const a = entryValue(w, 2n) as ArrayItem;
        return (
          a.items.length === 4 &&
          isBytesOfLength(a.items[0], 41) &&
          a.items[1]?.kind === 'uint' &&
          isBytesOfLength(a.items[2], 32) &&
          isBytesOfLength(a.items[3], 64)
        );
      }),
      'WIT-009',
    );
    const addresses = maps.map((w) => protectedAddress(((entryValue(w, 2n) as ArrayItem).items[0] as Item & { kind: 'bytes' }).value));
    check(
      addresses.every((a) => a !== null),
      'WIT-010',
    );
    witnesses = maps.map((w, i) => {
      const key = entryValue(w, 1n) as MapItem;
      const [prot, hashed, pl, sig] = (entryValue(w, 2n) as ArrayItem).items as [
        Item & { kind: 'bytes' },
        Item & { kind: 'uint' },
        Item & { kind: 'bytes' },
        Item & { kind: 'bytes' },
      ];
      return {
        form: 'cose',
        map: w,
        publicKey: (entryValue(key, -2n) as Item & { kind: 'bytes' }).value,
        protectedContent: prot.value,
        hashed: hashed.value,
        cosePayload: pl.value,
        signature: sig.value,
        address: addresses[i] as Uint8Array,
      };
    });
    const cose = witnesses as CoseWitness[];
    check(
      cose.every((w) => w.hashed === 0n),
      'WIT-011',
    );
    check(
      cose.every((w) => bytesEqual(w.address, blake2b224(w.publicKey))),
      'WIT-012',
    );
  }
  // WIT-013 is permitted: unrelated keys and repeated keys are allowed.

  // Step 8: signature.
  const payloadHash = blake2b256(payloadBytes);
  if (method === 2n) {
    check(
      (witnesses as CoseWitness[]).every((w) => bytesEqual(w.cosePayload, payloadHash)),
      'SIG-001',
    );
  }
  check(
    witnesses.every((w) => {
      const message =
        w.form === 'cose'
          ? sigStructure(w.protectedContent, w.cosePayload)
          : version === 1n
            ? payloadBytes
            : payloadHash;
      return verifyEd25519(w.signature, message, w.publicKey);
    }),
    'SIG-002',
  );

  // Step 9: authority.
  const keySet = new Set(witnesses.map((w) => toHex(blake2b224(w.publicKey))));
  if (scopeType === 1n) {
    check(keySet.has(toHex(scopeId)), 'AUT-001');
  }
  if (scopeType === 0n) {
    const s = script as NativeScript;
    check(!satisfies(s, new Set()), 'AUT-002');
    check(satisfies(s, keySet), 'AUT-003');
  }

  // Step 10: nonce.
  const highest = context.highestNonce(scopeType, toHex(scopeId));
  check(highest === null || nonce > highest, 'NON-001');

  // The record.
  let calidus: CalidusRecord | null = null;
  if (version === 2n && calidusEntry !== undefined) {
    const key = (calidusEntry.value as Item & { kind: 'bytes' }).value;
    const revokes = isZeroKey(key);
    calidus = { key, id: scopeType === 1n && !revokes ? calidusId(key) : null, revokes };
  }
  ignored.sort((a, b) => a.keyOffset - b.keyOffset);
  dropped.sort((a, b) => a.keyOffset - b.keyOffset);
  return {
    version,
    scope: { type: scopeType, id: scopeId },
    method,
    featureSet: (featureSet as ArrayItem).items.map((f) => (f as Item & { kind: 'uint' }).value),
    nonce,
    oracleUri,
    cipDetails,
    calidus,
    ignored,
    dropped,
  };
}

/** Judges one label-867 metadatum, given the highest valid nonce of each scope so far. */
export function validateRegistration(metadatum: Uint8Array, context: NonceContext = EMPTY_CONTEXT): Judgement {
  try {
    const record = evaluate(metadatum, context);
    return { outcome: 'valid', reasonCode: null, ruleId: null, record };
  } catch (e) {
    if (!(e instanceof Stop)) throw e;
    const r = rule(e.ruleId);
    if (r.outcome !== 'invalid' && r.outcome !== 'unsupported') {
      throw new Error(`rule ${r.id} has outcome ${r.outcome} and cannot stop evaluation`);
    }
    return { outcome: r.outcome, reasonCode: r.reasonCode, ruleId: r.id, record: null };
  }
}
