/**
 * Scoring a validator's answer to one case (case-format.md, "Results";
 * conformance.md, "Validator levels"), and the claims a whole run supports
 * (conformance.md, "Partial claims").
 *
 * The runner, not the adapter, reads the case's `expect`. Everything here is a
 * pure function of the case, the manifest, the reason map and what the adapter
 * process produced.
 */
import {
  coversAllRecordFields,
  coversAllStateFields,
  hasField,
  recordMismatch,
  stateMismatch,
} from './compare.js';
import { applyReasonMap } from './reason-map.js';
import type {
  CaseStatus,
  ExpectedStep,
  IndexEntry,
  Manifest,
  ObservedOutcome,
  ReasonMap,
  ResponseStep,
  ScopeStateJson,
  StateMismatch,
  StepResult,
  ValidatorCase,
  ValidatorCaseResult,
  ValidatorResponse,
} from './types.js';

/** What running the adapter on one case produced. */
export type AdapterRun =
  /** The process exited with status 0; its output is still to be checked. */
  | { kind: 'exited'; stdout: string; stderr: string }
  /** A non-zero exit, a timeout, or a failure to start, described by `reason`. */
  | { kind: 'failed'; reason: string; stderr: string }
  /** Not run, because the case needs prior state the adapter declares it cannot give. */
  | { kind: 'not-run'; reason: string };

/**
 * A case result, with why it is untested when it is: `declared` when a manifest
 * declaration explains it, `adapter` when the adapter failed. Only the second
 * prevents a claim (conformance.md, "Partial claims").
 */
export interface ScoredCase {
  result: ValidatorCaseResult;
  untested: 'declared' | 'adapter' | null;
}

const OUTCOMES = new Set<ObservedOutcome>(['valid', 'invalid', 'unsupported', 'error']);

export function expectedSteps(c: ValidatorCase): ExpectedStep[] {
  return c.kind === 'validate' ? [c.expect as ExpectedStep] : (c.expect as { steps: ExpectedStep[] }).steps;
}

export function expectedFinalState(c: ValidatorCase): ScopeStateJson[] | null {
  return c.kind === 'validate' ? null : (c.expect as { finalState: ScopeStateJson[] }).finalState;
}

/** Whether the case needs a prior state, which an adapter declaring `priorState: none` cannot give. */
export function needsPriorState(c: ValidatorCase): boolean {
  return c.fixture.priorState.length > 0 || c.fixture.priorSteps.length > 0;
}

function joinLog(stderr: string, note: string | null): string | null {
  if (note === null) return stderr === '' ? null : stderr;
  const sep = stderr === '' || stderr.endsWith('\n') ? '' : '\n';
  return `${stderr}${sep}runner: ${note}`;
}

function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

/**
 * Checks a response against the contract and the manifest. Returns the problem
 * as text, or null when the response has the required shape.
 */
export function responseProblem(
  c: ValidatorCase,
  manifest: Manifest,
  reasonMap: ReasonMap | null,
  value: unknown,
): string | null {
  if (!isObject(value)) return 'the response is not a JSON object';
  const r = value as Partial<ValidatorResponse>;
  if (r.contract !== 'cip88-validator/1') return `contract is ${JSON.stringify(r.contract)}, not "cip88-validator/1"`;
  if (r.caseId !== c.id) return `caseId is ${JSON.stringify(r.caseId)}, not ${JSON.stringify(c.id)}`;
  if (!Array.isArray(r.steps)) return 'steps is not an array';
  if (r.steps.length !== c.intent.steps.length) {
    return `the response has ${r.steps.length} steps; the request had ${c.intent.steps.length}`;
  }
  for (let i = 0; i < r.steps.length; i++) {
    const s = r.steps[i] as Partial<ResponseStep> | undefined;
    if (!isObject(s)) return `step ${i} is not an object`;
    if (typeof s.outcome !== 'string' || !OUTCOMES.has(s.outcome as ObservedOutcome)) {
      return `step ${i}: outcome ${JSON.stringify(s.outcome)} is not valid, invalid, unsupported or error`;
    }
    if (s.reasonCode !== null && typeof s.reasonCode !== 'string') return `step ${i}: reasonCode is not a string or null`;
    if (s.detail !== null && typeof s.detail !== 'string') return `step ${i}: detail is not a string or null`;
    if (s.record !== null && !isObject(s.record)) return `step ${i}: record is not an object or null`;
    if (s.outcome === 'valid' && manifest.reports.record.length > 0) {
      if (!isObject(s.record)) return `step ${i}: a valid step has no record`;
      const record = s.record;
      const missing = manifest.reports.record.filter((f) => !hasField(record, f));
      if (missing.length > 0) return `step ${i}: the record lacks ${missing.join(', ')}`;
    }
    if (s.outcome !== 'valid' && s.record !== null) return `step ${i}: a step that is not valid has a record`;
    const mode = manifest.reports.reasonCode;
    if (mode === 'none' && s.reasonCode !== null) return `step ${i}: reasonCode is set although the manifest reports none`;
    if (mode === 'mapped') {
      const mapped = applyReasonMap(reasonMap as ReasonMap, s.detail ?? null);
      if (s.reasonCode !== mapped) {
        return `step ${i}: reasonCode ${JSON.stringify(s.reasonCode)} is not what the reason map gives the detail (${JSON.stringify(mapped)})`;
      }
    }
  }
  if (r.finalState !== null) {
    if (!Array.isArray(r.finalState)) return 'finalState is not an array or null';
    for (let i = 0; i < r.finalState.length; i++) {
      const st: unknown = r.finalState[i];
      if (!isObject(st) || !isObject(st.scope) || !('type' in st.scope) || typeof st.scope.id !== 'string') {
        return `finalState entry ${i} has no scope`;
      }
      const missing = manifest.reports.state.filter((f) => !hasField(st, f));
      if (missing.length > 0) return `finalState entry ${i} lacks ${missing.join(', ')}`;
    }
  } else if (c.kind !== 'validate' && manifest.reports.state.length > 0) {
    return 'finalState is null although the manifest reports state';
  }
  return null;
}

function untestedResult(c: ValidatorCase, log: string | null): ValidatorCaseResult {
  return {
    id: c.id,
    status: 'untested',
    levels: { L1: null, L2: null, L3: null },
    steps: expectedSteps(c).map((e) => ({
      expected: { outcome: e.outcome, reasonCode: e.reasonCode },
      observed: null,
      recordMismatch: [],
    })),
    stateMismatch: null,
    log,
  };
}

/** Scores one validator case. */
export function scoreValidatorCase(
  c: ValidatorCase,
  manifest: Manifest,
  reasonMap: ReasonMap | null,
  run: AdapterRun,
): ScoredCase {
  if (run.kind === 'not-run') return { result: untestedResult(c, joinLog('', run.reason)), untested: 'declared' };
  if (run.kind === 'failed') return { result: untestedResult(c, joinLog(run.stderr, run.reason)), untested: 'adapter' };

  let value: unknown;
  try {
    value = JSON.parse(run.stdout);
  } catch (e) {
    const why = `the response does not parse as JSON: ${(e as Error).message}`;
    return { result: untestedResult(c, joinLog(run.stderr, why)), untested: 'adapter' };
  }
  const problem = responseProblem(c, manifest, reasonMap, value);
  if (problem !== null) return { result: untestedResult(c, joinLog(run.stderr, problem)), untested: 'adapter' };
  const response = value as ValidatorResponse;

  const expected = expectedSteps(c);
  const l2Assessed = manifest.reports.reasonCode !== 'none';
  let l1 = true;
  let l2 = true;
  const steps: StepResult[] = expected.map((e, i) => {
    const o = response.steps[i] as ResponseStep;
    // An `error` is not honored (conformance.md, "Validator levels").
    if ((o.outcome === 'valid') !== (e.outcome === 'valid')) l1 = false;
    let mismatch: string[] = [];
    if (e.outcome === 'valid' && o.outcome === 'valid' && e.record !== null && o.record !== null) {
      mismatch = recordMismatch(manifest.reports.record, e.record as unknown as Record<string, unknown>, o.record);
    }
    if (o.outcome !== e.outcome || o.reasonCode !== e.reasonCode || mismatch.length > 0) l2 = false;
    return {
      expected: { outcome: e.outcome, reasonCode: e.reasonCode },
      observed: { outcome: o.outcome, reasonCode: o.reasonCode, detail: o.detail },
      recordMismatch: mismatch,
    };
  });

  let mismatches: StateMismatch[] | null = null;
  const finalState = expectedFinalState(c);
  if (finalState !== null && manifest.reports.state.length > 0) {
    mismatches = stateMismatch(
      manifest.reports.state,
      finalState as unknown as Record<string, unknown>[],
      (response.finalState ?? []) as Record<string, unknown>[],
    );
  }

  const levels = {
    L1: l1,
    L2: l2Assessed ? l1 && l2 : null,
    L3: mismatches === null ? null : l1 && mismatches.length === 0,
  };
  let status: CaseStatus = 'pass';
  if (!levels.L1) status = 'verdict';
  else if (levels.L3 === false) status = 'state';
  else if (levels.L2 === false) status = 'exact';

  return {
    result: { id: c.id, status, levels, steps, stateMismatch: mismatches, log: joinLog(run.stderr, null) },
    untested: null,
  };
}

/** Joins a claim's qualifiers in the fixed phrases of conformance.md, "Partial claims". */
function claim(level: string, qualifiers: string[]): string {
  return [level, ...qualifiers].join(', ');
}

/**
 * The claims a run supports. Pending cases count toward no level. A case that
 * is untested because of a manifest declaration is excluded and the claim says
 * so; any other untested case prevents every claim it would count toward.
 */
export function validatorClaims(
  manifest: Manifest,
  scored: readonly { entry: IndexEntry; scored: ScoredCase }[],
): string[] {
  const counted = scored.filter((s) => !s.entry.pending);
  const tested = counted.filter((s) => s.scored.untested === null);
  const blocked = counted.some((s) => s.scored.untested === 'adapter');
  const prior = manifest.reports.priorState === 'none' ? ['without prior state'] : [];
  const out: string[] = [];

  const l1 = !blocked && tested.every((s) => s.scored.result.levels.L1 === true);
  if (l1) out.push(claim('L1', prior));

  if (l1 && manifest.reports.reasonCode !== 'none' && tested.every((s) => s.scored.result.levels.L2 === true)) {
    const q = [...(manifest.reports.reasonCode === 'mapped' ? ['reason codes mapped'] : []), ...prior];
    if (!coversAllRecordFields(manifest.reports.record)) q.push(`record fields ${manifest.reports.record.join(', ')}`);
    out.push(claim('L2', q));
  }

  const stateCases = tested.filter((s) => s.entry.kind === 'sequence' || s.entry.kind === 'chain');
  if (l1 && manifest.reports.state.length > 0 && stateCases.every((s) => s.scored.result.levels.L3 === true)) {
    const q = [...prior];
    if (!coversAllStateFields(manifest.reports.state)) q.push(`state fields ${manifest.reports.state.join(', ')}`);
    out.push(claim('L3', q));
  }
  return out;
}
