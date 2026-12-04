/**
 * The JSON forms of case-format.md: integers, hex, paths, records and states.
 */
import { toHex } from './crypto.js';
import type { ScopeState } from './sequence.js';
import type { PathSegment, RegistrationRecord, Report } from './validate.js';

export type JsonInt = number | string;

const MAX_SAFE = 2n ** 53n - 1n;

/** A JSON number when |v| <= 2^53-1, otherwise the decimal digits as a string ("Conventions", Integers). */
export function jsonInt(v: bigint): JsonInt {
  return v <= MAX_SAFE && v >= -MAX_SAFE ? Number(v) : v.toString();
}

/** Reads either integer form. */
export function readJsonInt(v: JsonInt): bigint {
  if (typeof v === 'number') {
    if (!Number.isSafeInteger(v)) throw new Error(`not a safe integer: ${v}`);
    return BigInt(v);
  }
  if (!/^-?[0-9]+$/.test(v)) throw new Error(`not an integer string: ${v}`);
  return BigInt(v);
}

export type PathSegmentJson = JsonInt | { text: string } | { cborHex: string };

export function pathSegmentJson(s: PathSegment): PathSegmentJson {
  if ('int' in s) return jsonInt(s.int);
  if ('text' in s) return { text: s.text };
  return { cborHex: s.cborHex };
}

export interface ReportJson {
  path: PathSegmentJson[];
  reasonCode: string;
}

function reportJson(r: Report): ReportJson {
  return { path: r.path.map(pathSegmentJson), reasonCode: r.reasonCode };
}

export interface RecordJson {
  version: JsonInt;
  scope: { type: JsonInt; id: string };
  method: JsonInt;
  featureSet: JsonInt[];
  nonce: JsonInt;
  oracleUri: string[] | null;
  cipDetails: JsonInt[] | null;
  calidus: { key: string; id: string | null; revokes: boolean } | null;
  ignored: ReportJson[];
  dropped: ReportJson[];
}

export function recordJson(r: RegistrationRecord): RecordJson {
  return {
    version: jsonInt(r.version),
    scope: { type: jsonInt(r.scope.type), id: toHex(r.scope.id) },
    method: jsonInt(r.method),
    featureSet: r.featureSet.map(jsonInt),
    nonce: jsonInt(r.nonce),
    oracleUri: r.oracleUri === null ? null : [...r.oracleUri],
    cipDetails: r.cipDetails === null ? null : r.cipDetails.map(jsonInt),
    calidus:
      r.calidus === null ? null : { key: toHex(r.calidus.key), id: r.calidus.id, revokes: r.calidus.revokes },
    ignored: r.ignored.map(reportJson),
    dropped: r.dropped.map(reportJson),
  };
}

export interface ScopeStateJson {
  scope: { type: JsonInt; id: string };
  highestNonce: JsonInt;
  activeStep: number;
  calidus: { status: string; key: string | null; id: string | null };
}

export function scopeStateJson(s: ScopeState): ScopeStateJson {
  return {
    scope: { type: jsonInt(s.scope.type), id: toHex(s.scope.id) },
    highestNonce: jsonInt(s.highestNonce),
    activeStep: s.activeStep,
    calidus: { status: s.calidus.status, key: s.calidus.key === null ? null : toHex(s.calidus.key), id: s.calidus.id },
  };
}
