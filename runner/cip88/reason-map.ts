/**
 * A subject's reason map (case-format.md, "The reason map"): entries tried in
 * order against the subject's own error text, the first match giving the
 * reason code. The map is a pure function of that text.
 */
import type { ReasonMap, ReasonMapEntry } from './types.js';

const MATCHES = new Set(['exact', 'prefix', 'regex']);

/** Checks a parsed reason map file, and compiles every regex once so a bad pattern fails before any case runs. */
export function readReasonMap(value: unknown, codes: ReadonlySet<string>): ReasonMap {
  if (typeof value !== 'object' || value === null) throw new Error('reason map is not an object');
  const map = value as Partial<ReasonMap>;
  if (map.formatVersion !== 1) throw new Error(`reason map formatVersion ${String(map.formatVersion)} is not known`);
  if (!Array.isArray(map.entries)) throw new Error('reason map has no entries array');
  map.entries.forEach((e: Partial<ReasonMapEntry>, i) => {
    if (typeof e.match !== 'string' || !MATCHES.has(e.match)) throw new Error(`reason map entry ${i}: match must be exact, prefix or regex`);
    if (typeof e.text !== 'string') throw new Error(`reason map entry ${i}: text must be a string`);
    if (typeof e.reasonCode !== 'string' || !codes.has(e.reasonCode)) {
      throw new Error(`reason map entry ${i}: ${String(e.reasonCode)} is not a reason code in rules.json`);
    }
    if (e.match === 'regex') new RegExp(e.text);
  });
  return map as ReasonMap;
}

/** The reason code the map gives `text`, or null when no entry matches or there is no text. */
export function applyReasonMap(map: ReasonMap, text: string | null): string | null {
  if (text === null) return null;
  for (const e of map.entries) {
    const hit =
      e.match === 'exact' ? text === e.text : e.match === 'prefix' ? text.startsWith(e.text) : new RegExp(e.text).test(text);
    if (hit) return e.reasonCode;
  }
  return null;
}
