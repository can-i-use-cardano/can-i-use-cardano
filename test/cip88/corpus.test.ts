/**
 * The corpus check (conformance.md, "The checks"): the files on disk are what
 * the generator writes, generation is deterministic, every rule has a case,
 * keys derive from their labels, the index digest holds, and the reference
 * reproduces every expectation from the case file alone.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { sha256 } from '@noble/hashes/sha2';
import { describe, expect, it } from 'vitest';
import { fromHex, toHex } from '../../reference/cip88/crypto.js';
import { readJsonInt, recordJson, scopeStateJson } from '../../reference/cip88/json.js';
import { RULES, rule } from '../../reference/cip88/rules.js';
import { evaluateSequence, type ChainStep } from '../../reference/cip88/sequence.js';
import { deriveKey } from '../../generators/cip88/keys.js';
import { acceptedVariants, caseRules, generate, ROOT, staleFiles, type CaseFile } from '../../generators/cip88/generate.js';
import { METADATUM_BUDGET } from '../../generators/cip88/budget.js';
import { DEEPEST_NESTING } from '../../generators/cip88/validate-cases.js';

const first = generate();

interface IndexEntry {
  id: string;
  kind: string;
  feature: string;
  path: string;
  rules: string[];
  pending: boolean;
}

const index = JSON.parse(first.files.get('cases/cip88/index.json') as string) as {
  digest: string;
  caseCount: number;
  cases: IndexEntry[];
};

function steps(c: CaseFile): ChainStep[] {
  return c.intent.steps.map((s) => ({
    blockHeight: readJsonInt(s.blockHeight),
    blockIndex: readJsonInt(s.blockIndex),
    metadatum: fromHex(s.metadatumHex),
  }));
}

describe('the cip88 corpus', () => {
  it('is deterministic', () => {
    const second = generate();
    expect([...second.files.keys()]).toEqual([...first.files.keys()]);
    for (const [path, text] of first.files) expect(second.files.get(path), path).toBe(text);
  });

  it('matches the files on disk (the check mode)', () => {
    for (const [path, text] of first.files) {
      expect(readFileSync(join(ROOT, path), 'utf8'), path).toBe(text);
    }
    expect(staleFiles(first)).toEqual([]);
  });

  it('has a case for every rule in rules.json', () => {
    const covered = new Set(index.cases.flatMap((c) => c.rules));
    const missing = RULES.rules.map((r) => r.id).filter((id) => !covered.has(id));
    expect(missing).toEqual([]);
  });

  it('exercises every derive rule in a sequence case and every other rule as a target', () => {
    for (const r of RULES.rules) {
      const targeting = first.cases.filter((c) => c.derivation?.target === r.id);
      if (r.outcome === 'derive') {
        expect(targeting.some((c) => c.kind === 'sequence'), r.id).toBe(true);
      } else {
        expect(targeting.some((c) => c.kind === 'validate'), r.id).toBe(true);
      }
    }
  });

  it('expects the target rule of every mutation case', () => {
    for (const c of first.cases) {
      if (c.kind !== 'validate' || c.derivation === null || c.derivation.target === null) continue;
      const r = rule(c.derivation.target);
      const e = c.expect as { outcome: string; reasonCode: string | null; rules: string[] };
      expect(e.rules, c.id).toEqual([r.id]);
      if (r.outcome === 'invalid' || r.outcome === 'unsupported') {
        expect([e.outcome, e.reasonCode], c.id).toEqual([r.outcome, r.reasonCode]);
      } else {
        expect(e.outcome, c.id).toBe('valid');
      }
      expect(c.derivation.resigned, c.id).toBe(r.id !== 'SIG-002');
    }
  });

  it('lists keys that derive from their labels', () => {
    for (const c of first.cases) {
      for (const k of c.fixture.keys) {
        const d = deriveKey(k.label);
        expect([k.publicKeyHex, k.keyHashHex], `${c.id} ${k.label}`).toEqual([toHex(d.publicKey), toHex(d.keyHash)]);
      }
    }
  });

  it('has an index whose digest covers every case file in id order', () => {
    const h = sha256.create();
    for (const e of index.cases) h.update(new TextEncoder().encode(first.files.get(e.path) as string));
    expect(index.digest).toBe(toHex(h.digest()));
    expect(index.caseCount).toBe(first.cases.length);
    expect(index.cases.map((e) => e.id)).toEqual([...index.cases.map((e) => e.id)].sort());
    for (const e of index.cases) {
      const c = first.cases.find((x) => x.id === e.id) as CaseFile;
      expect(e.rules, e.id).toEqual(caseRules(c));
      const accepted = acceptedVariants();
      expect(e.pending, e.id).toBe(c.derivation !== null && c.derivation.encodingVariants.some((v) => !accepted.has(v)));
    }
  });

  it('reproduces every expectation with the reference from the case file alone', () => {
    for (const c of first.cases) {
      const prior = evaluateSequence(
        c.fixture.priorSteps.map((s) => ({
          blockHeight: readJsonInt(s.blockHeight),
          blockIndex: readJsonInt(s.blockIndex),
          metadatum: fromHex(s.metadatumHex),
        })),
      );
      expect(prior.finalState.map(scopeStateJson), c.id).toEqual(c.fixture.priorState);
      const result = evaluateSequence(steps(c), prior.finalState);
      const got = result.judgements.map((j) => ({
        outcome: j.outcome,
        reasonCode: j.reasonCode,
        record: j.record === null ? null : recordJson(j.record),
      }));
      if (c.kind === 'validate') {
        const e = c.expect as { outcome: string; reasonCode: string | null; record: unknown };
        expect(got, c.id).toEqual([{ outcome: e.outcome, reasonCode: e.reasonCode, record: e.record }]);
      } else {
        const e = c.expect as { steps: { outcome: string; reasonCode: string | null; record: unknown }[]; finalState: unknown };
        expect(got, c.id).toEqual(e.steps.map((s) => ({ outcome: s.outcome, reasonCode: s.reasonCode, record: s.record })));
        expect(result.finalState.map(scopeStateJson), c.id).toEqual(e.finalState);
      }
    }
  });

  it('keeps every metadatum within the size budget, and one case fills it exactly', () => {
    expect(METADATUM_BUDGET).toBe(16_155);
    let largest = 0;
    for (const c of first.cases) {
      for (const s of [...c.fixture.priorSteps, ...c.intent.steps]) {
        expect(s.metadatumHex.length / 2, c.id).toBeLessThanOrEqual(METADATUM_BUDGET);
        largest = Math.max(largest, s.metadatumHex.length / 2);
      }
    }
    expect(largest).toBe(METADATUM_BUDGET);
    const deepest = first.cases.find((c) => c.id === 'cip88/base/v1-native-deepest-nesting') as CaseFile;
    const hex = deepest.intent.steps[0]?.metadatumHex as string;
    expect(hex.length / 2).toBe(METADATUM_BUDGET);
    expect(hex.includes('81'.repeat(DEEPEST_NESTING - 1) + '80')).toBe(true);
    expect(hex.includes('81'.repeat(DEEPEST_NESTING) + '80')).toBe(false);
    expect(deepest.expect).toMatchObject({ outcome: 'valid', rules: [] });
  });

  it('lists in each valid step the rules behind its reports', () => {
    const ruleOf = new Map(RULES.rules.map((r) => [r.reasonCode, r.id]));
    for (const c of first.cases) {
      const steps = 'steps' in c.expect ? c.expect.steps : [c.expect as { outcome: string; rules: string[]; record: unknown }];
      for (const s of steps as { outcome: string; rules: string[]; record: { ignored: { reasonCode: string }[]; dropped: { reasonCode: string }[] } | null }[]) {
        if (s.outcome !== 'valid' || s.record === null) {
          expect(s.rules.length, c.id).toBe(1);
          continue;
        }
        const behind = [...s.record.ignored, ...s.record.dropped].map((x) => ruleOf.get(x.reasonCode) as string);
        for (const id of behind) expect(s.rules, c.id).toContain(id);
        expect(s.rules, c.id).toEqual([...new Set(s.rules)].sort());
      }
    }
  });

  it('writes feature rows with the fields case-format.md lists, in its order', () => {
    const fields = ['formatVersion', 'id', 'title', 'description', 'spec', 'status', 'links', 'categories', 'notes', 'questions', 'network', 'rules', 'cases'];
    for (const [path, text] of first.files) {
      if (!path.startsWith('features/')) continue;
      const row = JSON.parse(text) as Record<string, unknown> & { rules: string[]; cases: string[]; id: string };
      expect(Object.keys(row), path).toEqual(fields);
      expect(row.rules, path).toEqual(RULES.rules.filter((r) => r.feature === row.id).map((r) => r.id).sort());
      expect(row.cases, path).toEqual(first.cases.filter((c) => c.feature === row.id).map((c) => c.id));
    }
  });

  it('writes files in the case-format conventions', () => {
    for (const [path, text] of first.files) {
      expect(text.endsWith('\n') && !text.endsWith('\n\n'), path).toBe(true);
      expect(/[ \t]$/m.test(text), path).toBe(false);
      expect(text.includes('\r'), path).toBe(false);
    }
  });
});
