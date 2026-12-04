/**
 * The shapes the runner reads and writes (spec/cip88/case-format.md): the
 * index, validator cases, the adapter manifest, the reason map, the validator
 * request and response, and the result file.
 */

/** An integer in either written form ("Conventions", Integers). */
export type JsonInt = number | string;

export type Verdict = 'valid' | 'invalid' | 'unsupported';
export type ObservedOutcome = Verdict | 'error';
export type CaseKind = 'validate' | 'sequence' | 'chain' | 'produce';

export interface Step {
  blockHeight: JsonInt;
  blockIndex: JsonInt;
  slot: JsonInt;
  txHash: string | null;
  metadatumHex: string;
}

export type PathSegmentJson = JsonInt | { text: string } | { cborHex: string };

export interface ReportJson {
  path: PathSegmentJson[];
  reasonCode: string;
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

export interface ScopeStateJson {
  scope: { type: JsonInt; id: string };
  highestNonce: JsonInt;
  activeStep: number;
  calidus: { status: string; key: string | null; id: string | null };
}

export interface ExpectedStep {
  outcome: Verdict;
  reasonCode: string | null;
  rules: string[];
  record: RecordJson | null;
}

export interface CaseFixture {
  network: string;
  slot: JsonInt | null;
  utxo: string | null;
  parameters: string | null;
  ledgerState: null;
  keys: { label: string; publicKeyHex: string; keyHashHex: string }[];
  priorState: ScopeStateJson[];
  priorSteps: Step[];
}

/** A `validate`, `sequence` or `chain` case. */
export interface ValidatorCase {
  formatVersion: number;
  id: string;
  feature: string;
  kind: 'validate' | 'sequence' | 'chain';
  question: string;
  questions: string[];
  fixture: CaseFixture;
  intent: { steps: Step[] };
  expect: ExpectedStep | { steps: ExpectedStep[]; finalState: ScopeStateJson[] };
  derivation: unknown;
  onchain: unknown[];
}

export interface IndexEntry {
  id: string;
  kind: CaseKind;
  feature: string;
  path: string;
  rules: string[];
  pending: boolean;
}

export interface IndexFile {
  formatVersion: number;
  generator: string;
  reference: string;
  rulesVersion: number;
  caseCount: number;
  byKind: Record<CaseKind, number>;
  digest: string;
  cases: IndexEntry[];
}

export type ReasonCodeReport = 'native' | 'mapped' | 'none';
export type PriorStateReport = 'seed' | 'replay' | 'none';

export interface Manifest {
  formatVersion: number;
  subject: string;
  role: 'validator' | 'producer';
  contract: string;
  path: string;
  command: string[];
  timeoutSeconds: number;
  reports: {
    reasonCode: ReasonCodeReport;
    record: string[];
    state: string[];
    priorState: PriorStateReport;
    output: string[];
  };
  reasonMap: string | null;
}

export interface ReasonMapEntry {
  match: 'exact' | 'prefix' | 'regex';
  text: string;
  reasonCode: string;
}

export interface ReasonMap {
  formatVersion: number;
  entries: ReasonMapEntry[];
}

export interface ValidatorRequest {
  contract: 'cip88-validator/1';
  caseId: string;
  network: string;
  priorState: ScopeStateJson[];
  priorSteps: Step[];
  steps: Step[];
}

export interface ResponseStep {
  outcome: ObservedOutcome;
  reasonCode: string | null;
  detail: string | null;
  record: Record<string, unknown> | null;
}

export interface ValidatorResponse {
  contract: 'cip88-validator/1';
  caseId: string;
  steps: ResponseStep[];
  finalState: Record<string, unknown>[] | null;
}

export type CaseStatus =
  | 'untested'
  | 'unsupported'
  | 'adapter-written'
  | 'refused'
  | 'verdict'
  | 'state'
  | 'exact'
  | 'reference'
  | 'bytes'
  | 'pass';

/** Every status, in the order of precedence case-format.md, "Results", gives them. */
export const STATUS_ORDER: readonly CaseStatus[] = [
  'untested',
  'unsupported',
  'adapter-written',
  'refused',
  'verdict',
  'state',
  'exact',
  'reference',
  'bytes',
  'pass',
];

export interface StepResult {
  expected: { outcome: Verdict; reasonCode: string | null };
  observed: { outcome: ObservedOutcome; reasonCode: string | null; detail: string | null } | null;
  recordMismatch: string[];
}

export interface StateMismatch {
  scope: { type: JsonInt; id: string };
  field: string;
}

export interface ValidatorCaseResult {
  id: string;
  status: CaseStatus;
  levels: { L1: boolean | null; L2: boolean | null; L3: boolean | null };
  steps: StepResult[];
  stateMismatch: StateMismatch[] | null;
  log: string | null;
}

export interface ResultFile {
  formatVersion: 1;
  library: string;
  role: 'validator' | 'producer';
  version: string;
  channel: string;
  path: string;
  engine: unknown;
  testedAt: string;
  corpusDigest: string;
  suiteVersion: string;
  rulesVersion: number;
  reference: { implementation: string; tree: string; checker: string; checkerTree: string };
  status: 'tested' | 'untested';
  installError: string | null;
  summary: { cases: number; byStatus: Partial<Record<CaseStatus, number>>; claims: string[] };
  cases: ValidatorCaseResult[];
}
