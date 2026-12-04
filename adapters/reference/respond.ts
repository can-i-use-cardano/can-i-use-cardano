/**
 * The reference validator, reference/cip88, answering a validator request
 * (case-format.md, "Validators").
 *
 * It reports the suite's reason codes natively, the whole record and the whole
 * state, and is seeded with the case's prior state directly. Its `detail` is the
 * id of the rule at which evaluation stopped. Running it through the runner
 * checks the runner and the contract: every case must pass.
 */
import { fromHex } from '../../reference/cip88/crypto.js';
import { readJsonInt, recordJson, scopeStateJson, type JsonInt, type ScopeStateJson } from '../../reference/cip88/json.js';
import { evaluateSequence, type CalidusStatus, type ScopeState } from '../../reference/cip88/sequence.js';

interface StepJson {
  blockHeight: JsonInt;
  blockIndex: JsonInt;
  metadatumHex: string;
}

export interface Request {
  contract: string;
  caseId: string;
  priorState: ScopeStateJson[];
  steps: StepJson[];
}

function seed(s: ScopeStateJson): ScopeState {
  return {
    scope: { type: readJsonInt(s.scope.type), id: fromHex(s.scope.id) },
    highestNonce: readJsonInt(s.highestNonce),
    activeStep: s.activeStep,
    calidus: {
      status: s.calidus.status as CalidusStatus,
      key: s.calidus.key === null ? null : fromHex(s.calidus.key),
      id: s.calidus.id,
    },
  };
}

/** The response to one request. */
export function respond(request: Request): unknown {
  if (request.contract !== 'cip88-validator/1') throw new Error(`unknown contract ${request.contract}`);
  const { judgements, finalState } = evaluateSequence(
    request.steps.map((s) => ({
      blockHeight: readJsonInt(s.blockHeight),
      blockIndex: readJsonInt(s.blockIndex),
      metadatum: fromHex(s.metadatumHex),
    })),
    request.priorState.map(seed),
  );
  return {
    contract: 'cip88-validator/1',
    caseId: request.caseId,
    steps: judgements.map((j) => ({
      outcome: j.outcome,
      reasonCode: j.reasonCode,
      detail: j.ruleId,
      record: j.record === null ? null : recordJson(j.record),
    })),
    finalState: finalState.map(scopeStateJson),
  };
}
