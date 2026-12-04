/**
 * The reference evaluates rules in the order rules.json gives, and names every
 * rule rules.json lists with an `invalid` or `unsupported` outcome.
 */
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { RULES } from '../../reference/cip88/rules.js';

const source = readFileSync(new URL('../../reference/cip88/validate.ts', import.meta.url), 'utf8');

describe('rules.json and the reference', () => {
  it('lists every rule once, in evaluation order, with state rules apart', () => {
    const ordered = RULES.evaluationOrder.flatMap((s) => s.rules);
    const ids = RULES.rules.map((r) => r.id);
    expect([...ordered, ...RULES.stateRules]).toEqual(ids);
  });

  it('names the rules that stop or report, in evaluation order', () => {
    const named = RULES.rules
      .filter((r) => r.outcome === 'invalid' || r.outcome === 'unsupported' || r.outcome === 'ignored')
      .map((r) => r.id);
    // validate.ts names a rule only as a quoted id, in a check(), stop() or code() call, in the order it evaluates them.
    const quoted = [...source.matchAll(/'([A-Z]{3}-\d{3})'/g)].map((m) => m[1]);
    expect(quoted.filter((id, i) => quoted.indexOf(id) === i)).toEqual(named);
  });

  it('gives every invalid and unsupported rule a reason code, and no other rule one', () => {
    for (const r of RULES.rules) {
      if (r.outcome === 'invalid' || r.outcome === 'unsupported' || r.outcome === 'ignored') {
        expect(r.reasonCode, r.id).toMatch(/^[A-Z0-9_]+$/);
      } else {
        expect(r.reasonCode, r.id).toBeNull();
      }
    }
    const codes = RULES.rules.map((r) => r.reasonCode).filter((c) => c !== null);
    expect(new Set(codes).size).toBe(codes.length);
  });

  it('has no open question in this rules version', () => {
    expect(RULES.openQuestions).toEqual([]);
  });
});
