/**
 * The runner's scoring of one validator case and the claims of a run, on
 * hand-built cases and responses (case-format.md, "Results"; conformance.md,
 * "Validator levels" and "Partial claims").
 */
import { describe, expect, it } from 'vitest';
import { applyReasonMap, readReasonMap } from '../../runner/cip88/reason-map.js';
import { scoreValidatorCase, validatorClaims, type AdapterRun, type ScoredCase } from '../../runner/cip88/score.js';
import {
  STATUS_ORDER,
  type ExpectedStep,
  type IndexEntry,
  type Manifest,
  type RecordJson,
  type ReasonMap,
  type ResponseStep,
  type ScopeStateJson,
  type ValidatorCase,
} from '../../runner/cip88/types.js';

const POLICY = 'b631d15150f976a53e20a3b74a9bfe0e9c5e8befc08441279ed5aa90';
const POOL = '27a11f4baddbdfeff0ca4991fb97fd5fa31f80add7328097091b7e96';
const ALL_RECORD = ['version', 'scope', 'method', 'featureSet', 'nonce', 'oracleUri', 'cipDetails', 'calidus', 'ignored', 'dropped'];
const ALL_STATE = ['highestNonce', 'activeStep', 'calidus'];

const RECORD: RecordJson = {
  version: 1,
  scope: { type: 0, id: POLICY },
  method: 0,
  featureSet: [25],
  nonce: 100000000,
  oracleUri: null,
  cipDetails: null,
  calidus: null,
  ignored: [],
  dropped: [],
};

function step(i: number) {
  return { blockHeight: i + 1, blockIndex: 0, slot: i + 1, txHash: null, metadatumHex: 'a0' };
}

function validateCase(expect: ExpectedStep, priorState: ScopeStateJson[] = []): ValidatorCase {
  return {
    formatVersion: 1,
    id: 'cip88/test/one',
    feature: 'cip88',
    kind: 'validate',
    question: '',
    questions: [],
    fixture: {
      network: 'preprod',
      slot: null,
      utxo: null,
      parameters: null,
      ledgerState: null,
      keys: [],
      priorState,
      priorSteps: priorState.length > 0 ? [step(0)] : [],
    },
    intent: { steps: [step(1)] },
    expect,
    derivation: null,
    onchain: [],
  };
}

function sequenceCase(steps: ExpectedStep[], finalState: ScopeStateJson[]): ValidatorCase {
  return {
    ...validateCase(steps[0] as ExpectedStep),
    id: 'cip88/test/seq',
    kind: 'sequence',
    intent: { steps: steps.map((_, i) => step(i)) },
    expect: { steps, finalState },
  };
}

const valid: ExpectedStep = { outcome: 'valid', reasonCode: null, rules: [], record: RECORD };
const badSig: ExpectedStep = { outcome: 'invalid', reasonCode: 'SIGNATURE_INVALID', rules: [], record: null };

function manifest(reports: Partial<Manifest['reports']> = {}): Manifest {
  return {
    formatVersion: 1,
    subject: 'test',
    role: 'validator',
    contract: 'cip88-validator/1',
    path: 'default',
    command: ['true'],
    timeoutSeconds: 1,
    reports: { reasonCode: 'native', record: ALL_RECORD, state: ALL_STATE, priorState: 'seed', output: [], ...reports },
    reasonMap: null,
  };
}

const MAP: ReasonMap = readReasonMap(
  {
    formatVersion: 1,
    entries: [
      { match: 'prefix', text: 'bad signature', reasonCode: 'SIGNATURE_INVALID' },
      { match: 'regex', text: '^nonce [0-9]+ too low$', reasonCode: 'NONCE_NOT_INCREASING' },
    ],
  },
  new Set(['SIGNATURE_INVALID', 'NONCE_NOT_INCREASING']),
);

function answer(c: ValidatorCase, steps: ResponseStep[], finalState: unknown[] | null = null, stderr = ''): AdapterRun {
  return { kind: 'exited', stdout: JSON.stringify({ contract: 'cip88-validator/1', caseId: c.id, steps, finalState }), stderr };
}

const ok = (record: Record<string, unknown> = { ...RECORD }): ResponseStep => ({ outcome: 'valid', reasonCode: null, detail: null, record });
const no = (outcome: ResponseStep['outcome'], reasonCode: string | null, detail: string | null = null): ResponseStep => ({
  outcome,
  reasonCode,
  detail,
  record: null,
});

function state(nonce: number | string, activeStep: number, key: string | null = null): ScopeStateJson {
  return {
    scope: { type: 1, id: POOL },
    highestNonce: nonce,
    activeStep,
    calidus: key === null ? { status: 'none', key: null, id: null } : { status: 'active', key, id: null },
  };
}

describe('scoring one validator case', () => {
  it('passes when outcome, reason code and record agree', () => {
    const c = validateCase(valid);
    const { result, untested } = scoreValidatorCase(c, manifest(), null, answer(c, [ok()]));
    expect(untested).toBeNull();
    expect(result.status).toBe('pass');
    expect(result.levels).toEqual({ L1: true, L2: true, L3: null });
    expect(result.log).toBeNull();
  });

  it('gives verdict when the honored-or-not answer differs, either way', () => {
    const c1 = validateCase(valid);
    expect(scoreValidatorCase(c1, manifest(), null, answer(c1, [no('invalid', 'SIGNATURE_INVALID')])).result.status).toBe('verdict');
    const c2 = validateCase(badSig);
    expect(scoreValidatorCase(c2, manifest(), null, answer(c2, [ok()])).result.status).toBe('verdict');
  });

  it('counts an error as not honored: verdict on a valid step, exact on an invalid one', () => {
    const c1 = validateCase(valid);
    const r1 = scoreValidatorCase(c1, manifest(), null, answer(c1, [no('error', null, 'TypeError: x')])).result;
    expect(r1.status).toBe('verdict');
    expect(r1.steps[0]?.observed).toEqual({ outcome: 'error', reasonCode: null, detail: 'TypeError: x' });
    const c2 = validateCase(badSig);
    const r2 = scoreValidatorCase(c2, manifest(), null, answer(c2, [no('error', null)])).result;
    expect(r2.status).toBe('exact');
    expect(r2.levels).toEqual({ L1: true, L2: false, L3: null });
    // With no reason codes reported, L2 is not assessed and the error meets L1.
    const none = manifest({ reasonCode: 'none' });
    expect(scoreValidatorCase(c2, none, null, answer(c2, [no('error', null)])).result.status).toBe('pass');
  });

  it('gives exact for a different outcome among the refusals, reason code or record', () => {
    const c = validateCase(badSig);
    expect(scoreValidatorCase(c, manifest(), null, answer(c, [no('unsupported', 'SIGNATURE_INVALID')])).result.status).toBe('exact');
    expect(scoreValidatorCase(c, manifest(), null, answer(c, [no('invalid', 'NONCE_NOT_INCREASING')])).result.status).toBe('exact');
    const v = validateCase(valid);
    const r = scoreValidatorCase(v, manifest(), null, answer(v, [ok({ ...RECORD, featureSet: [25, 27] })])).result;
    expect(r.status).toBe('exact');
    expect(r.steps[0]?.recordMismatch).toEqual(['featureSet']);
  });

  it('compares integers by value in either written form', () => {
    const c = validateCase(valid);
    const r = scoreValidatorCase(c, manifest(), null, answer(c, [ok({ ...RECORD, nonce: '100000000', scope: { type: '0', id: POLICY } })]));
    expect(r.result.status).toBe('pass');
  });

  it('compares only the record fields the manifest lists, including a sub-field', () => {
    const c = validateCase({ ...valid, record: { ...RECORD, calidus: { key: 'aa', id: 'calidus1x', revokes: false } } });
    const m = manifest({ record: ['nonce', 'calidus.key'] });
    const r = scoreValidatorCase(c, m, null, answer(c, [ok({ nonce: 100000000, calidus: { key: 'aa' } })]));
    expect(r.result.status).toBe('pass');
    const wrong = scoreValidatorCase(c, m, null, answer(c, [ok({ nonce: 100000000, calidus: { key: 'bb' } })]));
    expect(wrong.result.steps[0]?.recordMismatch).toEqual(['calidus.key']);
  });

  it('gives state when the final state differs, ahead of exact, and verdict ahead of both', () => {
    const c = sequenceCase([valid, valid], [state(7, 1, 'aa')]);
    const good = [ok(), ok()];
    expect(scoreValidatorCase(c, manifest(), null, answer(c, good, [state('7', 1, 'aa')])).result.status).toBe('pass');

    const r = scoreValidatorCase(c, manifest(), null, answer(c, [ok(), ok({ ...RECORD, nonce: 1 })], [state(7, 0, 'aa')])).result;
    expect(r.status).toBe('state');
    expect(r.levels).toEqual({ L1: true, L2: false, L3: false });
    expect(r.stateMismatch).toEqual([{ scope: { type: 1, id: POOL }, field: 'activeStep' }]);

    const missing = scoreValidatorCase(c, manifest(), null, answer(c, good, [])).result;
    expect(missing.stateMismatch).toEqual([{ scope: { type: 1, id: POOL }, field: 'scope' }]);

    const v = scoreValidatorCase(c, manifest(), null, answer(c, [ok(), no('invalid', 'SIGNATURE_INVALID')], [state(8, 0)])).result;
    expect(v.status).toBe('verdict');
  });

  it('compares only the state fields the manifest lists', () => {
    const c = sequenceCase([valid], [state(7, 0, 'aa')]);
    const m = manifest({ state: ['highestNonce', 'calidus.key'] });
    const r = scoreValidatorCase(c, m, null, answer(c, [ok()], [{ ...state(7, 5, 'aa'), calidus: { status: 'x', key: 'aa', id: 'y' } }]));
    expect(r.result.status).toBe('pass');
  });

  it('takes a mapped reason code only when it is what the map gives the detail', () => {
    const c = validateCase(badSig);
    const m = manifest({ reasonCode: 'mapped' });
    const mapped = scoreValidatorCase(c, m, MAP, answer(c, [no('invalid', 'SIGNATURE_INVALID', 'bad signature for key 1')]));
    expect(mapped.result.status).toBe('pass');
    const unmapped = scoreValidatorCase(c, m, MAP, answer(c, [no('invalid', null, 'no valid signatures')]));
    expect(unmapped.result.status).toBe('exact');
    // An adapter that reports a code its own map does not give is not scored.
    const disagrees = scoreValidatorCase(c, m, MAP, answer(c, [no('invalid', 'SIGNATURE_INVALID', 'no valid signatures')]));
    expect(disagrees.untested).toBe('adapter');
    expect(disagrees.result.status).toBe('untested');
    expect(disagrees.result.log).toMatch(/^runner: step 0: reasonCode "SIGNATURE_INVALID" is not what the reason map gives/);
  });

  it('marks the case untested when the adapter fails, keeping its standard error', () => {
    const c = validateCase(valid);
    const failed = scoreValidatorCase(c, manifest(), null, { kind: 'failed', reason: 'exited with status 1', stderr: 'boom\n' });
    expect(failed).toMatchObject({ untested: 'adapter', result: { status: 'untested', log: 'boom\nrunner: exited with status 1' } });
    expect(failed.result.levels).toEqual({ L1: null, L2: null, L3: null });
    expect(failed.result.steps).toEqual([{ expected: { outcome: 'valid', reasonCode: null }, observed: null, recordMismatch: [] }]);

    const notJson = scoreValidatorCase(c, manifest(), null, { kind: 'exited', stdout: 'hello', stderr: '' });
    expect(notJson.untested).toBe('adapter');
    expect(notJson.result.log).toMatch(/^runner: the response does not parse as JSON/);
  });

  it('refuses responses that break the contract or the manifest', () => {
    const c = validateCase(valid);
    const problem = (run: AdapterRun, m = manifest()) => scoreValidatorCase(c, m, null, run).result.log;
    const send = (v: unknown): AdapterRun => ({ kind: 'exited', stdout: JSON.stringify(v), stderr: '' });
    const base = { contract: 'cip88-validator/1', caseId: c.id, steps: [ok()], finalState: null };
    expect(problem(send({ ...base, caseId: 'other' }))).toMatch(/caseId/);
    expect(problem(send({ ...base, steps: [ok(), ok()] }))).toMatch(/2 steps; the request had 1/);
    expect(problem(send({ ...base, steps: [{ ...ok(), outcome: 'accepted' }] }))).toMatch(/outcome "accepted"/);
    expect(problem(send({ ...base, steps: [ok({ nonce: 1 })] }))).toMatch(/the record lacks version/);
    expect(problem(send({ ...base, steps: [{ ...no('invalid', null), record: { ...RECORD } }] }))).toMatch(/not valid has a record/);
    expect(problem(send({ ...base, steps: [no('invalid', 'X')] }), manifest({ reasonCode: 'none' }))).toMatch(/reports none/);
    const seq = sequenceCase([valid], [state(1, 0)]);
    expect(scoreValidatorCase(seq, manifest(), null, answer(seq, [ok()], null)).result.log).toMatch(/finalState is null/);
  });

  it('keeps the adapter log on a scored case', () => {
    const c = validateCase(valid);
    expect(scoreValidatorCase(c, manifest(), null, answer(c, [ok()], null, 'note\n')).result.log).toBe('note\n');
  });

  it('marks a case not run for want of prior state as untested by declaration', () => {
    const c = validateCase(valid, [state(1, 0)]);
    const r = scoreValidatorCase(c, manifest({ priorState: 'none' }), null, { kind: 'not-run', reason: 'needs prior state' });
    expect(r.untested).toBe('declared');
    expect(r.result.status).toBe('untested');
  });
});

describe('the claims of a run', () => {
  const entry = (id: string, kind: IndexEntry['kind'] = 'validate', pending = false): IndexEntry => ({
    id,
    kind,
    feature: 'cip88',
    path: '',
    rules: [],
    pending,
  });
  const scored = (status: ScoredCase['result']['status'], L1: boolean | null, L2: boolean | null, L3: boolean | null, untested: ScoredCase['untested'] = null): ScoredCase => ({
    result: { id: '', status, levels: { L1, L2, L3 }, steps: [], stateMismatch: null, log: null },
    untested,
  });
  const pass = scored('pass', true, true, null);
  const passSeq = scored('pass', true, true, true);

  it('claims every level a full adapter passes', () => {
    expect(validatorClaims(manifest(), [{ entry: entry('a'), scored: pass }, { entry: entry('b', 'sequence'), scored: passSeq }])).toEqual(['L1', 'L2', 'L3']);
  });

  it('says what a partial adapter left out, in the fixed phrases', () => {
    const m = manifest({ reasonCode: 'mapped', record: ['nonce', 'calidus.key'], state: ['highestNonce'], priorState: 'none' });
    expect(validatorClaims(m, [{ entry: entry('a'), scored: pass }, { entry: entry('b', 'sequence'), scored: passSeq }])).toEqual([
      'L1, without prior state',
      'L2, reason codes mapped, without prior state, record fields nonce, calidus.key',
      'L3, without prior state, state fields highestNonce',
    ]);
  });

  it('claims no L2 without reason codes and no L3 without state', () => {
    const m = manifest({ reasonCode: 'none', state: [] });
    expect(validatorClaims(m, [{ entry: entry('a'), scored: scored('pass', true, null, null) }])).toEqual(['L1']);
  });

  it('holds L3 apart from L2', () => {
    const exactSeq = scored('exact', true, false, true);
    expect(validatorClaims(manifest(), [{ entry: entry('b', 'sequence'), scored: exactSeq }])).toEqual(['L1', 'L3']);
  });

  it('leaves pending cases out of every claim', () => {
    expect(validatorClaims(manifest(), [{ entry: entry('a'), scored: pass }, { entry: entry('p', 'validate', true), scored: scored('verdict', false, false, null) }])).toEqual(['L1', 'L2', 'L3']);
  });

  it('lets a declared untested case through and stops every claim on an adapter failure', () => {
    const declared = scored('untested', null, null, null, 'declared');
    const failed = scored('untested', null, null, null, 'adapter');
    const m = manifest({ priorState: 'none' });
    expect(validatorClaims(m, [{ entry: entry('a'), scored: pass }, { entry: entry('b'), scored: declared }])).toEqual([
      'L1, without prior state',
      'L2, without prior state',
      'L3, without prior state',
    ]);
    expect(validatorClaims(manifest(), [{ entry: entry('a'), scored: pass }, { entry: entry('b'), scored: failed }])).toEqual([]);
  });
});

describe('the reason map', () => {
  it('gives the first matching entry, and nothing for no text', () => {
    expect(applyReasonMap(MAP, 'bad signature for key 1')).toBe('SIGNATURE_INVALID');
    expect(applyReasonMap(MAP, 'nonce 4 too low')).toBe('NONCE_NOT_INCREASING');
    expect(applyReasonMap(MAP, 'nonce 4 too low!')).toBeNull();
    expect(applyReasonMap(MAP, null)).toBeNull();
  });

  it('refuses a code outside rules.json and a pattern that does not compile', () => {
    const codes = new Set(['SIGNATURE_INVALID']);
    expect(() => readReasonMap({ formatVersion: 1, entries: [{ match: 'exact', text: 'x', reasonCode: 'NOPE' }] }, codes)).toThrow(/NOPE/);
    expect(() => readReasonMap({ formatVersion: 1, entries: [{ match: 'regex', text: '(', reasonCode: 'SIGNATURE_INVALID' }] }, codes)).toThrow();
  });
});

describe('the status order', () => {
  it('is the precedence case-format.md fixes', () => {
    expect(STATUS_ORDER).toEqual(['untested', 'unsupported', 'adapter-written', 'refused', 'verdict', 'state', 'exact', 'reference', 'bytes', 'pass']);
  });
});
