/**
 * Rule ids, outcomes and reason codes, read from spec/cip88/rules.json.
 *
 * rules.md says generators, the reference and the checker read these from
 * rules.json, so nothing here restates a reason code.
 */
import { readFileSync } from 'node:fs';

export type Outcome = 'invalid' | 'unsupported' | 'ignored' | 'permitted' | 'derive';

export interface RuleDef {
  id: string;
  step: string;
  feature: string;
  appliesTo: { version?: number[]; scopeType?: number[]; method?: number[] };
  statement: string;
  outcome: Outcome;
  reasonCode: string | null;
  open: unknown[];
}

export interface RulesFile {
  formatVersion: number;
  rulesVersion: number;
  evaluationOrder: { step: string; rules: string[] }[];
  stateRules: string[];
  openQuestions: unknown[];
  rules: RuleDef[];
}

export const RULES_PATH = new URL('../../spec/cip88/rules.json', import.meta.url);

export const RULES: RulesFile = JSON.parse(readFileSync(RULES_PATH, 'utf8')) as RulesFile;

if (RULES.formatVersion !== 1) {
  throw new Error(`rules.json formatVersion ${RULES.formatVersion} is not known to this reference`);
}

const byId = new Map(RULES.rules.map((r) => [r.id, r]));

export function rule(id: string): RuleDef {
  const r = byId.get(id);
  if (r === undefined) throw new Error(`unknown rule ${id}`);
  return r;
}

export function reasonCode(id: string): string {
  const code = rule(id).reasonCode;
  if (code === null) throw new Error(`rule ${id} has no reason code`);
  return code;
}
