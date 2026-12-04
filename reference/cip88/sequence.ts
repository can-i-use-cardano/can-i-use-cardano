/**
 * Registrations in chain order and the state they leave (rules.md, "State").
 *
 * Each step is judged against the state the earlier steps left. Only a valid
 * registration changes its scope's state (STA-003). A scope is its type and id
 * together (STA-001), and chain order is block height, then position in the
 * block (STA-002).
 */
import { calidusId, isZeroKey } from './calidus.js';
import { toHex } from './crypto.js';
import { validateRegistration, type Judgement, type NonceContext } from './validate.js';

export type CalidusStatus = 'none' | 'active' | 'revoked';

export interface ScopeState {
  scope: { type: bigint; id: Uint8Array };
  highestNonce: bigint;
  /** Index of the active registration among the steps that produced this state. */
  activeStep: number;
  calidus: { status: CalidusStatus; key: Uint8Array | null; id: string | null };
}

export interface ChainStep {
  blockHeight: bigint;
  blockIndex: bigint;
  metadatum: Uint8Array;
}

export interface SequenceResult {
  judgements: Judgement[];
  finalState: ScopeState[];
}

function scopeKey(type: bigint, idHex: string): string {
  return `${type}:${idHex}`;
}

/** Sorted by scope type, then id (case-format.md, "Scope state"). */
export function sortStates(states: Iterable<ScopeState>): ScopeState[] {
  return [...states].sort((a, b) => {
    if (a.scope.type !== b.scope.type) return a.scope.type < b.scope.type ? -1 : 1;
    const x = toHex(a.scope.id);
    const y = toHex(b.scope.id);
    return x < y ? -1 : x > y ? 1 : 0;
  });
}

/**
 * Judges `steps` in order from `initial` (empty unless given). The steps must
 * be strictly increasing in chain order.
 */
export function evaluateSequence(steps: readonly ChainStep[], initial: readonly ScopeState[] = []): SequenceResult {
  const state = new Map<string, ScopeState>();
  for (const s of initial) state.set(scopeKey(s.scope.type, toHex(s.scope.id)), structuredClone(s));
  const context: NonceContext = {
    highestNonce: (type, idHex) => state.get(scopeKey(type, idHex))?.highestNonce ?? null,
  };
  const judgements: Judgement[] = [];
  steps.forEach((step, index) => {
    const prev = steps[index - 1];
    if (
      prev !== undefined &&
      !(step.blockHeight > prev.blockHeight || (step.blockHeight === prev.blockHeight && step.blockIndex > prev.blockIndex))
    ) {
      throw new Error(`step ${index} is not after step ${index - 1} in chain order`);
    }
    const j = validateRegistration(step.metadatum, context);
    judgements.push(j);
    const r = j.record;
    if (j.outcome !== 'valid' || r === null) return;
    const key = scopeKey(r.scope.type, toHex(r.scope.id));
    const current: ScopeState = state.get(key) ?? {
      scope: { type: r.scope.type, id: r.scope.id },
      highestNonce: r.nonce,
      activeStep: index,
      calidus: { status: 'none', key: null, id: null },
    };
    current.highestNonce = r.nonce;
    current.activeStep = index;
    if (r.version === 2n && r.calidus !== null) {
      if (isZeroKey(r.calidus.key)) {
        current.calidus = { status: 'revoked', key: null, id: null };
      } else {
        current.calidus = {
          status: 'active',
          key: r.calidus.key,
          id: r.scope.type === 1n ? calidusId(r.calidus.key) : null,
        };
      }
    }
    state.set(key, current);
  });
  return { judgements, finalState: sortStates(state.values()) };
}
