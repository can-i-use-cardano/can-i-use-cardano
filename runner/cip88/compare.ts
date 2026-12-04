/**
 * Comparison of records and scope states, limited to the fields an adapter
 * declares (case-format.md, "The manifest": fields not listed are not
 * compared).
 *
 * A field is a name from the record or the state, or a dotted sub-field such as
 * `calidus.key`, for a subject that reports part of a field. Integers are
 * compared by value, so either written form matches ("Conventions", Integers).
 */
import type { JsonInt, StateMismatch } from './types.js';

/** Record fields and the sub-fields a manifest may list instead of a whole field. */
export const RECORD_FIELDS = [
  'version',
  'scope',
  'scope.type',
  'scope.id',
  'method',
  'featureSet',
  'nonce',
  'oracleUri',
  'cipDetails',
  'calidus',
  'calidus.key',
  'calidus.id',
  'calidus.revokes',
  'ignored',
  'dropped',
] as const;

/** State fields and sub-fields. A state entry's scope identifies it and is always compared. */
export const STATE_FIELDS = ['highestNonce', 'activeStep', 'calidus', 'calidus.status', 'calidus.key', 'calidus.id'] as const;

const RECORD_LEAVES = [
  'version',
  'scope.type',
  'scope.id',
  'method',
  'featureSet',
  'nonce',
  'oracleUri',
  'cipDetails',
  'calidus.key',
  'calidus.id',
  'calidus.revokes',
  'ignored',
  'dropped',
];
const STATE_LEAVES = ['highestNonce', 'activeStep', 'calidus.status', 'calidus.key', 'calidus.id'];

function covers(listed: readonly string[], leaf: string): boolean {
  return listed.some((f) => f === leaf || leaf.startsWith(`${f}.`));
}

/** True when the listed fields cover every record field. */
export function coversAllRecordFields(listed: readonly string[]): boolean {
  return RECORD_LEAVES.every((leaf) => covers(listed, leaf));
}

/** True when the listed fields cover every state field. */
export function coversAllStateFields(listed: readonly string[]): boolean {
  return STATE_LEAVES.every((leaf) => covers(listed, leaf));
}

/** The canonical decimal form of an integer in either written form, or a marker that never equals one. */
export function normInt(v: unknown): string {
  if (typeof v === 'number' && Number.isInteger(v)) return BigInt(v).toString();
  if (typeof v === 'string' && /^-?[0-9]+$/.test(v)) return BigInt(v).toString();
  return `not an integer: ${String(JSON.stringify(v))}`;
}

function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

/** The value at a dotted field; null when a parent is null. */
function fieldValue(obj: Record<string, unknown>, field: string): unknown {
  let v: unknown = obj;
  for (const part of field.split('.')) {
    if (v === null) return null;
    if (!isObject(v)) return undefined;
    v = v[part];
  }
  return v;
}

/** Whether `obj` carries `field`: its top-level key is present and every parent on the way is an object or null. */
export function hasField(obj: Record<string, unknown>, field: string): boolean {
  let v: unknown = obj;
  for (const part of field.split('.')) {
    if (v === null) return true;
    if (!isObject(v) || !(part in v)) return false;
    v = v[part];
  }
  return true;
}

function intArray(v: unknown): unknown {
  return Array.isArray(v) ? v.map(normInt) : v;
}

function segment(s: unknown): unknown {
  return isObject(s) ? s : normInt(s);
}

function reports(v: unknown): unknown {
  if (!Array.isArray(v)) return v;
  return v.map((r) =>
    isObject(r) ? { path: Array.isArray(r.path) ? r.path.map(segment) : r.path, reasonCode: r.reasonCode } : r,
  );
}

function canonRecordField(field: string, v: unknown): unknown {
  switch (field) {
    case 'version':
    case 'method':
    case 'nonce':
    case 'scope.type':
      return normInt(v);
    case 'scope':
      return isObject(v) ? { type: normInt(v.type), id: v.id } : v;
    case 'featureSet':
      return intArray(v);
    case 'cipDetails':
      return v === null ? null : intArray(v);
    case 'calidus':
      return isObject(v) ? { key: v.key, id: v.id, revokes: v.revokes } : v;
    case 'ignored':
    case 'dropped':
      return reports(v);
    default:
      return v;
  }
}

function canonStateField(field: string, v: unknown): unknown {
  switch (field) {
    case 'highestNonce':
    case 'activeStep':
      return normInt(v);
    case 'calidus':
      return isObject(v) ? { status: v.status, key: v.key, id: v.id } : v;
    default:
      return v;
  }
}

function same(a: unknown, b: unknown): boolean {
  return JSON.stringify(a) === JSON.stringify(b);
}

/** The listed record fields whose values differ, in the order listed. */
export function recordMismatch(
  listed: readonly string[],
  expected: Record<string, unknown>,
  observed: Record<string, unknown>,
): string[] {
  return listed.filter(
    (f) => !same(canonRecordField(f, fieldValue(expected, f)), canonRecordField(f, fieldValue(observed, f))),
  );
}

export function scopeKey(scope: unknown): string {
  if (!isObject(scope)) return `malformed scope ${String(JSON.stringify(scope))}`;
  return `${normInt(scope.type)}:${String(scope.id)}`;
}

/** Sort order of state entries: scope type, then id (case-format.md, "Scope state"). */
function compareScopes(a: { type: JsonInt; id: string }, b: { type: JsonInt; id: string }): number {
  const ta = BigInt(normInt(a.type).startsWith('not') ? 0 : normInt(a.type));
  const tb = BigInt(normInt(b.type).startsWith('not') ? 0 : normInt(b.type));
  if (ta !== tb) return ta < tb ? -1 : 1;
  return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
}

/**
 * Each difference between two final states in the listed fields: a scope that
 * one side has and the other lacks is reported with field `scope`.
 */
export function stateMismatch(
  listed: readonly string[],
  expected: readonly Record<string, unknown>[],
  observed: readonly Record<string, unknown>[],
): StateMismatch[] {
  const exp = new Map(expected.map((s) => [scopeKey(s.scope), s]));
  const obs = new Map(observed.map((s) => [scopeKey(s.scope), s]));
  const out: StateMismatch[] = [];
  const scopeOf = (s: Record<string, unknown>) => {
    const sc = s.scope as { type: JsonInt; id: string };
    return { type: sc.type, id: sc.id };
  };
  for (const [key, e] of exp) {
    const o = obs.get(key);
    if (o === undefined) {
      out.push({ scope: scopeOf(e), field: 'scope' });
      continue;
    }
    for (const f of listed) {
      if (!same(canonStateField(f, fieldValue(e, f)), canonStateField(f, fieldValue(o, f)))) {
        out.push({ scope: scopeOf(e), field: f });
      }
    }
  }
  for (const [key, o] of obs) if (!exp.has(key)) out.push({ scope: scopeOf(o), field: 'scope' });
  return out.sort((a, b) => compareScopes(a.scope, b.scope));
}
