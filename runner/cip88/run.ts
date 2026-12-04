/**
 * Drives a validator adapter through the corpus and assembles the result file
 * (case-format.md, "Adapters" and "Results").
 *
 * Before anything runs, the corpus is checked against its index: every case
 * file is read, the index digest is recomputed over them, and the reference on
 * disk must be the one the index names, so the result names exactly the cases
 * and the reference that judged them.
 */
import { readFileSync } from 'node:fs';
import { availableParallelism } from 'node:os';
import { isAbsolute, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { sha256 } from '@noble/hashes/sha2';
import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils';
import { RECORD_FIELDS, STATE_FIELDS } from './compare.js';
import { runAdapter } from './process.js';
import { readReasonMap } from './reason-map.js';
import { needsPriorState, scoreValidatorCase, validatorClaims, type AdapterRun, type ScoredCase } from './score.js';
import { treeId } from './tree.js';
import {
  STATUS_ORDER,
  type CaseStatus,
  type IndexEntry,
  type IndexFile,
  type Manifest,
  type ReasonMap,
  type ResultFile,
  type ValidatorCase,
  type ValidatorRequest,
} from './types.js';

export const ROOT = fileURLToPath(new URL('../..', import.meta.url));

export interface RunOptions {
  /** The adapter directory, holding adapter.json. */
  adapterDir: string;
  /** The released version tested, or the commit for a subject without releases. */
  version: string;
  channel: string;
  /** How many adapter processes run at once. */
  jobs?: number;
  /** The install error, verbatim, when the subject could not be installed. */
  installError?: string | null;
  /** Run only these case ids. A partial run supports no claim and is not written as a result. */
  only?: readonly string[] | null;
  /** The repository root; defaults to this checkout. */
  root?: string;
  now?: () => Date;
  onCase?: (id: string, status: CaseStatus) => void;
}

function readJson(path: string): unknown {
  return JSON.parse(readFileSync(path, 'utf8'));
}

const RECORD_FIELD_SET = new Set<string>(RECORD_FIELDS);
const STATE_FIELD_SET = new Set<string>(STATE_FIELDS);

/** Reads and checks a validator manifest and its reason map. */
export function readManifest(adapterDir: string, codes: ReadonlySet<string>): { manifest: Manifest; reasonMap: ReasonMap | null } {
  const m = readJson(join(adapterDir, 'adapter.json')) as Manifest;
  if (m.formatVersion !== 1) throw new Error(`adapter.json formatVersion ${String(m.formatVersion)} is not known`);
  if (typeof m.subject !== 'string' || !/^[a-z0-9][a-z0-9-]*$/.test(m.subject)) throw new Error('adapter.json: subject must be lowercase letters, digits and hyphens');
  if (m.role !== 'validator' || m.contract !== 'cip88-validator/1') {
    throw new Error(`adapter.json: role ${String(m.role)} with contract ${String(m.contract)} is not run by this runner; it runs cip88-validator/1`);
  }
  if (typeof m.path !== 'string' || !/^[a-z0-9][a-z0-9-]*$/.test(m.path)) throw new Error('adapter.json: path must be lowercase letters, digits and hyphens');
  if (!Array.isArray(m.command) || m.command.length === 0 || !m.command.every((p) => typeof p === 'string')) {
    throw new Error('adapter.json: command must be a non-empty array of strings');
  }
  if (typeof m.timeoutSeconds !== 'number' || !(m.timeoutSeconds > 0)) throw new Error('adapter.json: timeoutSeconds must be positive');
  const r = m.reports;
  if (typeof r !== 'object' || r === null) throw new Error('adapter.json: reports is missing');
  if (!['native', 'mapped', 'none'].includes(r.reasonCode)) throw new Error('adapter.json: reports.reasonCode must be native, mapped or none');
  if (!['seed', 'replay', 'none'].includes(r.priorState)) throw new Error('adapter.json: reports.priorState must be seed, replay or none');
  for (const f of r.record) if (!RECORD_FIELD_SET.has(f)) throw new Error(`adapter.json: ${f} is not a record field`);
  for (const f of r.state) if (!STATE_FIELD_SET.has(f)) throw new Error(`adapter.json: ${f} is not a state field`);
  if (!Array.isArray(r.output)) throw new Error('adapter.json: reports.output must be an array');
  let reasonMap: ReasonMap | null = null;
  if (r.reasonCode === 'mapped') {
    if (typeof m.reasonMap !== 'string') throw new Error('adapter.json: a mapped adapter names its reasonMap');
    reasonMap = readReasonMap(readJson(join(adapterDir, m.reasonMap)), codes);
  }
  return { manifest: m, reasonMap };
}

/** The index, after checking its format and its digest against the case files. */
export function readCorpus(root: string): { index: IndexFile; cases: Map<string, ValidatorCase> } {
  const index = readJson(join(root, 'cases/cip88/index.json')) as IndexFile;
  if (index.formatVersion !== 1) throw new Error(`index formatVersion ${String(index.formatVersion)} is not known`);
  const digest = sha256.create();
  const cases = new Map<string, ValidatorCase>();
  const sorted = [...index.cases].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  for (const e of sorted) {
    const text = readFileSync(join(root, e.path), 'utf8');
    digest.update(utf8ToBytes(text));
    const c = JSON.parse(text) as ValidatorCase;
    if (c.formatVersion !== 1) throw new Error(`${e.id}: case formatVersion ${String(c.formatVersion)} is not known`);
    if (c.id !== e.id || c.kind !== e.kind) throw new Error(`${e.path} does not hold the case the index names`);
    cases.set(e.id, c);
  }
  if (bytesToHex(digest.digest()) !== index.digest) throw new Error('the case files do not match the index digest');
  if (index.caseCount !== index.cases.length) throw new Error('the index caseCount does not match its cases');
  return { index, cases };
}

export function rulesCodes(root: string): { rulesVersion: number; codes: Set<string> } {
  const rules = readJson(join(root, 'spec/cip88/rules.json')) as {
    formatVersion: number;
    rulesVersion: number;
    rules: { reasonCode: string | null }[];
  };
  if (rules.formatVersion !== 1) throw new Error(`rules.json formatVersion ${rules.formatVersion} is not known`);
  return {
    rulesVersion: rules.rulesVersion,
    codes: new Set(rules.rules.map((r) => r.reasonCode).filter((c): c is string => c !== null)),
  };
}

/** The request for a validator case (case-format.md, "Validators"). */
export function requestFor(c: ValidatorCase): ValidatorRequest {
  return {
    contract: 'cip88-validator/1',
    caseId: c.id,
    network: c.fixture.network,
    priorState: c.fixture.priorState,
    priorSteps: c.fixture.priorSteps,
    steps: c.intent.steps,
  };
}

async function pool<T, R>(items: readonly T[], jobs: number, work: (item: T) => Promise<R>): Promise<R[]> {
  const out: R[] = new Array<R>(items.length);
  let next = 0;
  const worker = async () => {
    while (next < items.length) {
      const i = next++;
      out[i] = await work(items[i] as T);
    }
  };
  await Promise.all(Array.from({ length: Math.max(1, Math.min(jobs, items.length)) }, worker));
  return out;
}

function isoSeconds(d: Date): string {
  return d.toISOString().replace(/\.\d{3}Z$/, 'Z');
}

/** The result file's name: results/<subject>/<version>[-<path>].json, the path left out when it is `default`. */
export function resultPath(root: string, manifest: Manifest, version: string): string {
  const suffix = manifest.path === 'default' ? '' : `-${manifest.path}`;
  return join(root, 'results', manifest.subject, `${version}${suffix}.json`);
}

export async function runSuite(opts: RunOptions): Promise<{ result: ResultFile; manifest: Manifest }> {
  const root = opts.root ?? ROOT;
  const adapterDir = isAbsolute(opts.adapterDir) ? opts.adapterDir : resolve(root, opts.adapterDir);
  const { rulesVersion, codes } = rulesCodes(root);
  const { manifest, reasonMap } = readManifest(adapterDir, codes);
  const { index, cases } = readCorpus(root);
  if (index.rulesVersion !== rulesVersion) throw new Error(`the index is for rulesVersion ${index.rulesVersion}; rules.json is ${rulesVersion}`);
  const referenceTree = treeId(join(root, 'reference/cip88'));
  if (referenceTree !== index.reference) {
    throw new Error(`reference/cip88 is tree ${referenceTree}, but the cases were generated by ${index.reference}; regenerate the cases first`);
  }
  const pkg = readJson(join(root, 'package.json')) as { name: string; version: string };
  const startedAt = (opts.now ?? (() => new Date()))();

  let entries: IndexEntry[] = index.cases.filter((e) => e.kind === 'validate' || e.kind === 'sequence' || e.kind === 'chain');
  if (opts.only) {
    const only = new Set(opts.only);
    for (const id of only) if (!cases.has(id)) throw new Error(`no case ${id}`);
    entries = entries.filter((e) => only.has(e.id));
  }

  const installError = opts.installError ?? null;
  const scored = await pool(entries, opts.jobs ?? Math.min(8, availableParallelism()), async (entry) => {
    const c = cases.get(entry.id) as ValidatorCase;
    let run: AdapterRun;
    if (installError !== null) {
      run = { kind: 'failed', reason: 'the subject could not be installed (installError)', stderr: '' };
    } else if (manifest.reports.priorState === 'none' && needsPriorState(c)) {
      run = { kind: 'not-run', reason: 'the case needs prior state, and the manifest declares reports.priorState none' };
    } else {
      run = await runAdapter(manifest.command, adapterDir, JSON.stringify(requestFor(c)), manifest.timeoutSeconds);
    }
    const s: ScoredCase = scoreValidatorCase(c, manifest, reasonMap, run);
    opts.onCase?.(entry.id, s.result.status);
    return { entry, scored: s };
  });

  const byStatus: Partial<Record<CaseStatus, number>> = {};
  for (const status of STATUS_ORDER) {
    const n = scored.filter((s) => s.scored.result.status === status).length;
    if (n > 0) byStatus[status] = n;
  }
  const result: ResultFile = {
    formatVersion: 1,
    library: manifest.subject,
    role: manifest.role,
    version: opts.version,
    channel: opts.channel,
    path: manifest.path,
    engine: null,
    testedAt: isoSeconds(startedAt),
    corpusDigest: index.digest,
    suiteVersion: `${pkg.name}@${pkg.version}`,
    rulesVersion,
    reference: {
      implementation: 'reference/cip88',
      tree: referenceTree,
      checker: 'reference/cip88-py',
      checkerTree: treeId(join(root, 'reference/cip88-py')),
    },
    status: installError === null ? 'tested' : 'untested',
    installError,
    summary: {
      cases: scored.length,
      byStatus,
      claims: installError === null && !opts.only ? validatorClaims(manifest, scored) : [],
    },
    cases: scored.map((s) => s.scored.result),
  };
  return { result, manifest };
}

/** The result as the file holds it: two-space indentation and one newline at the end ("Conventions", Files). */
export function serializeResult(result: ResultFile): string {
  return `${JSON.stringify(result, null, 2)}\n`;
}
