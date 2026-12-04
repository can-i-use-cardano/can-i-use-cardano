/**
 * Turns the declarative case list into case files, feature rows and the index
 * (case-format.md), checking every expectation against the reference as it
 * goes. Generation is a pure function of the case list, the rules and the
 * reference sources: it reads no clock and no randomness.
 */
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { sha1 } from '@noble/hashes/legacy';
import { sha256 } from '@noble/hashes/sha2';
import { fromHex, toHex } from '../../reference/cip88/crypto.js';
import { recordJson, scopeStateJson, type RecordJson, type ScopeStateJson } from '../../reference/cip88/json.js';
import { RULES, rule } from '../../reference/cip88/rules.js';
import { evaluateSequence, type ChainStep } from '../../reference/cip88/sequence.js';
import type { Judgement } from '../../reference/cip88/validate.js';
import { readEvidence, scopeOf, type Observation } from './chain-evidence.js';
import { buildRegistration, signTree, type RegSpec } from './build.js';
import { METADATUM_BUDGET } from './budget.js';
import { encode, VARIANT_ORDER, type Node, type Variant } from './cbor-writer.js';
import type { BaseDef, MutationContext, MutationDef, SequenceDef } from './defs.js';
import { KeyRing } from './keys.js';
import { SEQUENCES } from './sequence-cases.js';
import { BASE_ADJUST, BASES, MUTATIONS } from './validate-cases.js';

export const GENERATOR = 'cip88-generator@0.1.0';
export const ROOT = new URL('../../', import.meta.url).pathname;
const NETWORK = 'preprod';

const CIPS = 'https://github.com/cardano-foundation/CIPs/blob/5674581';

// JSON shapes (case-format.md).

interface StepJson {
  blockHeight: number | string;
  blockIndex: number | string;
  slot: number | string;
  txHash: string | null;
  metadatumHex: string;
}

interface StepExpect {
  outcome: string;
  reasonCode: string | null;
  rules: string[];
  record: RecordJson | null;
}

export interface CaseFile {
  formatVersion: 1;
  id: string;
  feature: string;
  kind: 'validate' | 'sequence' | 'chain';
  question: string;
  questions: string[];
  fixture: {
    network: string;
    slot: null;
    utxo: null;
    parameters: null;
    ledgerState: null;
    keys: { label: string; publicKeyHex: string; keyHashHex: string }[];
    priorState: ScopeStateJson[];
    priorSteps: StepJson[];
  };
  intent: { steps: StepJson[] };
  expect: StepExpect | { steps: StepExpect[]; finalState: ScopeStateJson[] };
  /** `null` in a `chain` case (case-format.md, "chain"). */
  derivation: {
    base: string | null;
    mutation: string | null;
    target: string | null;
    resigned: boolean;
    encodingVariants: Variant[];
  } | null;
  onchain: Observation[];
}

export interface Output {
  /** Repository-relative path to file content. */
  files: Map<string, string>;
  cases: CaseFile[];
}

/** Two-space JSON with one newline at the end (case-format.md, "Files"). */
export function serialize(value: unknown): string {
  return `${JSON.stringify(value, null, 2)}\n`;
}

function caseId(local: string): string {
  return `cip88/${local}`;
}

function position(i: number, at?: { blockHeight: number; blockIndex: number; slot: number }) {
  return at ?? { blockHeight: 1000 + i, blockIndex: 0, slot: 100_000_000 + 20 * i };
}

function stepJson(bytes: Uint8Array, pos: { blockHeight: number; blockIndex: number; slot: number }): StepJson {
  return {
    blockHeight: pos.blockHeight,
    blockIndex: pos.blockIndex,
    slot: pos.slot,
    txHash: null,
    metadatumHex: toHex(bytes),
  };
}

function chainStep(s: StepJson): ChainStep {
  return { blockHeight: BigInt(s.blockHeight), blockIndex: BigInt(s.blockIndex), metadatum: fromHex(s.metadatumHex) };
}

function byId(ids: Iterable<string>): string[] {
  return [...new Set(ids)].sort();
}

/**
 * `expect.rules` (case-format.md, "validate"): for an invalid or unsupported
 * verdict, the rule at which evaluation stopped; for a valid one, the rules the
 * registration demonstrates, which are the rules behind each ignored or dropped
 * report and a permitted or ignored target, in id order.
 */
function demonstrated(j: Judgement, target: string | null): string[] {
  if (j.outcome !== 'valid' || j.record === null) return [j.ruleId as string];
  const ids: string[] = [];
  for (const report of [...j.record.ignored, ...j.record.dropped]) {
    const r = RULES.rules.find((x) => x.reasonCode === report.reasonCode);
    if (r === undefined) throw new Error(`no rule has reason code ${report.reasonCode}`);
    ids.push(r.id);
  }
  if (target !== null && ['permitted', 'ignored'].includes(rule(target).outcome)) ids.push(target);
  return byId(ids);
}

function judgementExpect(j: Judgement, target: string | null): StepExpect {
  return {
    outcome: j.outcome,
    reasonCode: j.reasonCode,
    rules: demonstrated(j, target),
    record: j.record === null ? null : recordJson(j.record),
  };
}

function mergeVariants(...lists: Variant[][]): Variant[] {
  const all = new Set(lists.flat());
  return VARIANT_ORDER.filter((v) => all.has(v));
}

function featureOfScope(spec: RegSpec): string {
  return 'native' in spec.scope ? 'cip88.native-script' : 'cip88.pool';
}

function fail(id: string, message: string): never {
  throw new Error(`${id}: ${message}`);
}

// Bases.

function buildBase(def: BaseDef, ring: KeyRing): Node {
  const tree = buildRegistration(def.spec, ring);
  const adjust = BASE_ADJUST[def.id];
  if (adjust !== undefined) {
    adjust(tree);
    signTree(tree, ring);
  }
  return tree;
}

function generateBase(def: BaseDef): CaseFile {
  const ring = new KeyRing();
  const enc = encode(buildBase(def, ring));
  const result = evaluateSequence([{ blockHeight: 1000n, blockIndex: 0n, metadatum: enc.bytes }]);
  const j = result.judgements[0] as Judgement;
  if (j.outcome !== 'valid' || j.record === null) fail(def.id, `base is ${j.outcome} ${j.reasonCode}`);
  if (j.record.ignored.length > 0 || j.record.dropped.length > 0) fail(def.id, 'base reports ignored or dropped parts');
  return {
    formatVersion: 1,
    id: caseId(def.id),
    feature: featureOfScope(def.spec),
    kind: 'validate',
    question: def.question,
    questions: ['verdict'],
    fixture: fixture(ring, [], []),
    intent: { steps: [stepJson(enc.bytes, position(0))] },
    expect: judgementExpect(j, null),
    derivation: { base: null, mutation: null, target: null, resigned: true, encodingVariants: enc.variants },
    onchain: [],
  };
}

function fixture(ring: KeyRing, priorState: ScopeStateJson[], priorSteps: StepJson[]): CaseFile['fixture'] {
  return {
    network: NETWORK,
    slot: null,
    utxo: null,
    parameters: null,
    ledgerState: null,
    keys: ring.fixtureKeys(),
    priorState,
    priorSteps,
  };
}

// Mutations.

function context(ring: KeyRing, base: RegSpec, onBuild: () => void = () => undefined): MutationContext {
  return {
    ring,
    base,
    build: (spec) => {
      onBuild();
      return buildRegistration(spec, ring);
    },
    sign: (tree) => signTree(tree, ring),
    key: (label) => ring.key(label),
  };
}

/** Checks the reference's judgement against the target rule (conformance.md, "Mutation cases"). */
function checkTarget(id: string, target: string, j: Judgement): void {
  const r = rule(target);
  switch (r.outcome) {
    case 'invalid':
    case 'unsupported':
      if (j.outcome !== r.outcome || j.ruleId !== target) {
        fail(id, `expected ${r.outcome} at ${target}, reference gave ${j.outcome} at ${j.ruleId}`);
      }
      return;
    case 'ignored': {
      if (j.outcome !== 'valid' || j.record === null) fail(id, `expected valid, reference gave ${j.outcome} at ${j.ruleId}`);
      const reports = [...j.record.ignored, ...j.record.dropped];
      if (reports.length === 0 || reports.some((x) => x.reasonCode !== r.reasonCode)) {
        fail(id, `expected only ${r.reasonCode} reports, got ${reports.map((x) => x.reasonCode).join(', ')}`);
      }
      return;
    }
    case 'permitted':
      if (j.outcome !== 'valid' || j.record === null) fail(id, `expected valid, reference gave ${j.outcome} at ${j.ruleId}`);
      if (j.record.ignored.length > 0 || j.record.dropped.length > 0) fail(id, 'permitted case reports parts');
      return;
    default:
      fail(id, `a mutation cannot target the ${r.outcome} rule ${target}`);
  }
}

function generateMutation(def: MutationDef, bases: Map<string, BaseDef>): CaseFile {
  const baseDef = bases.get(def.base) ?? fail(def.id, `unknown base ${def.base}`);
  const baseRing = new KeyRing();
  const baseTree = buildBase(baseDef, baseRing);
  const ring = new KeyRing();
  let tree = structuredClone(baseTree);
  // A mutation that builds a new registration lists only the keys it used;
  // any other mutation keeps the base's bytes, and so its keys.
  let rebuilt = false;
  const replaced = def.apply(
    tree,
    context(ring, baseDef.spec, () => {
      rebuilt = true;
    }),
  );
  if (replaced !== undefined) tree = replaced;
  if (!rebuilt) ring.merge(baseRing);
  const resigned = def.target !== 'SIG-002';
  if (resigned) signTree(tree, ring);
  const enc = encode(tree);

  const priorSteps: StepJson[] = [];
  const priorVariants: Variant[][] = [];
  for (const [i, spec] of (def.prior ?? []).entries()) {
    const p = encode(buildRegistration(spec, ring));
    priorSteps.push(stepJson(p.bytes, position(i)));
    priorVariants.push(p.variants);
  }
  const prior = evaluateSequence(priorSteps.map(chainStep));
  prior.judgements.forEach((j, i) => {
    if (j.outcome !== 'valid') fail(def.id, `prior step ${i} is ${j.outcome} ${j.reasonCode}`);
  });
  const step = stepJson(enc.bytes, position(priorSteps.length));
  const result = evaluateSequence([chainStep(step)], prior.finalState);
  const j = result.judgements[0] as Judgement;
  checkTarget(def.id, def.target, j);
  return {
    formatVersion: 1,
    id: caseId(def.id),
    feature: rule(def.target).feature,
    kind: 'validate',
    question: def.question,
    questions: ['verdict'],
    fixture: fixture(ring, prior.finalState.map(scopeStateJson), priorSteps),
    intent: { steps: [step] },
    expect: judgementExpect(j, def.target),
    derivation: {
      base: caseId(def.base),
      mutation: def.mutation,
      target: def.target,
      resigned,
      encodingVariants: mergeVariants(enc.variants, ...priorVariants),
    },
    onchain: [],
  };
}

// Sequences.

function generateSequence(def: SequenceDef): CaseFile {
  const ring = new KeyRing();
  const steps: StepJson[] = [];
  const variants: Variant[][] = [];
  def.steps.forEach((s, i) => {
    let tree = buildRegistration(s.spec, ring);
    if (s.apply !== undefined) {
      tree = s.apply(tree, context(ring, s.spec)) ?? tree;
      signTree(tree, ring);
    }
    const enc = encode(tree);
    steps.push(stepJson(enc.bytes, position(i, s.at)));
    variants.push(enc.variants);
  });
  const result = evaluateSequence(steps.map(chainStep));
  const expectSteps = result.judgements.map((j, i) => {
    const want = (def.steps[i] as SequenceDef['steps'][number]).expect;
    const got = j.outcome === 'valid' ? 'valid' : (j.ruleId as string);
    if (want !== got) fail(def.id, `step ${i}: expected ${want}, reference gave ${got}`);
    return judgementExpect(j, null);
  });
  return {
    formatVersion: 1,
    id: caseId(def.id),
    feature: rule(def.target).feature,
    kind: 'sequence',
    question: def.question,
    questions: ['verdict', 'state'],
    fixture: fixture(ring, [], []),
    intent: { steps },
    expect: { steps: expectSteps, finalState: result.finalState.map(scopeStateJson) },
    derivation: {
      base: null,
      mutation: null,
      target: def.target,
      resigned: true,
      encodingVariants: mergeVariants(...variants),
    },
    onchain: [],
  };
}

// Chain cases (case-format.md, "chain").

function chainFeature(type: bigint | null): string {
  if (type === null) return 'cip88.envelope';
  return type === 0n ? 'cip88.native-script' : type === 1n ? 'cip88.pool' : 'cip88.envelope';
}

/**
 * One case per network and scope, in chain order, from the accepted
 * observations in chain-evidence/. An observation that belongs to no scope is
 * a case of its own.
 */
function generateChain(): CaseFile[] {
  const out: CaseFile[] = [];
  for (const file of readEvidence(ROOT)) {
    const groups = new Map<string, { type: bigint | null; observations: Observation[] }>();
    const observations = file.observations.filter((o) => o.accepted);
    for (const o of observations) {
      const scope = scopeOf(fromHex(o.metadatumHex));
      const key = scope === null ? `tx-${o.txHash}` : `${scope.type}-${scope.id}`;
      const group = groups.get(key) ?? { type: scope?.type ?? null, observations: [] };
      group.observations.push(o);
      groups.set(key, group);
    }
    for (const [key, group] of groups) {
      const id = caseId(`chain-${file.network}/${key}`);
      const steps: StepJson[] = group.observations.map((o) => ({
        blockHeight: o.blockHeight,
        blockIndex: o.blockIndex,
        slot: o.slot,
        txHash: o.txHash,
        metadatumHex: o.metadatumHex,
      }));
      const result = evaluateSequence(steps.map(chainStep));
      out.push({
        formatVersion: 1,
        id,
        feature: chainFeature(group.type),
        kind: 'chain',
        question:
          group.type === null
            ? `What does the reference judge of the registration in transaction ${group.observations[0]?.txHash ?? ''} on ${file.network}?`
            : `What does the reference judge of the registrations of scope ${key} on ${file.network}, in chain order?`,
        questions: ['verdict', 'state'],
        fixture: {
          network: file.network,
          slot: null,
          utxo: null,
          parameters: null,
          ledgerState: null,
          keys: [],
          priorState: [],
          priorSteps: [],
        },
        intent: { steps },
        expect: {
          steps: result.judgements.map((j) => judgementExpect(j, null)),
          finalState: result.finalState.map(scopeStateJson),
        },
        derivation: null,
        onchain: group.observations,
      });
    }
  }
  return out;
}

// The index, feature rows and the reference's tree id.

/** An index entry's rules (case-format.md, "The index"): the target and every expected rule, in id order. */
export function caseRules(c: CaseFile): string[] {
  const ids: string[] = [];
  if (c.derivation !== null && c.derivation.target !== null) ids.push(c.derivation.target);
  if ('steps' in c.expect) for (const s of c.expect.steps) ids.push(...s.rules);
  else ids.push(...c.expect.rules);
  return byId(ids);
}

function readJson(path: string): unknown {
  return JSON.parse(readFileSync(path, 'utf8')) as unknown;
}

/**
 * The variants chain-evidence/cip88/encodings.json shows a node accepting
 * (case-format.md, "Observations"). Every entry must name an accepted
 * observation in that network's evidence file.
 */
export function acceptedVariants(): Set<Variant> {
  const path = join(ROOT, 'chain-evidence/cip88/encodings.json');
  const doc = readJson(path) as { formatVersion?: unknown; variants?: Record<string, unknown> };
  if (doc.formatVersion !== 1) throw new Error(`${path}: unknown formatVersion ${String(doc.formatVersion)}`);
  const variants = doc.variants ?? {};
  const keys = Object.keys(variants);
  if (keys.join() !== VARIANT_ORDER.join()) throw new Error(`${path}: variants must be exactly ${VARIANT_ORDER.join(', ')}`);
  const accepted = new Set<Variant>();
  for (const v of VARIANT_ORDER) {
    const list = variants[v];
    if (!Array.isArray(list)) throw new Error(`${path}: ${v} is not a list`);
    for (const e of list as { network?: unknown; txHash?: unknown }[]) {
      const evidence = join(ROOT, `chain-evidence/cip88/${String(e.network)}.json`);
      const observations = existsSync(evidence)
        ? ((readJson(evidence) as { observations?: { txHash: string; accepted: boolean }[] }).observations ?? [])
        : [];
      if (!observations.some((o) => o.txHash === e.txHash && o.accepted)) {
        throw new Error(`${path}: ${v} cites ${String(e.network)} ${String(e.txHash)}, which is no accepted observation`);
      }
    }
    if (list.length > 0) accepted.add(v);
  }
  return accepted;
}

function listFiles(dir: string): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir).sort()) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) out.push(...listFiles(p));
    else out.push(p);
  }
  return out;
}

/**
 * The git tree id of reference/cip88, which `git rev-parse HEAD:reference/cip88`
 * prints once it is committed. A commit id cannot be written into files that
 * are committed with it, so the index records the reference by its tree.
 */
export function referenceTreeId(): string {
  function tree(dir: string): Uint8Array {
    const entries = readdirSync(dir)
      .map((name) => {
        const p = join(dir, name);
        const isDir = statSync(p).isDirectory();
        return { name, isDir, hash: isDir ? tree(p) : blob(readFileSync(p)) };
      })
      // git orders tree entries by name, with a directory compared as name + '/'.
      .sort((a, b) => {
        const x = a.isDir ? `${a.name}/` : a.name;
        const y = b.isDir ? `${b.name}/` : b.name;
        return x < y ? -1 : x > y ? 1 : 0;
      });
    const parts: Uint8Array[] = entries.map((e) => {
      const head = new TextEncoder().encode(`${e.isDir ? '40000' : '100644'} ${e.name}\0`);
      const out = new Uint8Array(head.length + e.hash.length);
      out.set(head);
      out.set(e.hash, head.length);
      return out;
    });
    return object('tree', concat(parts));
  }
  function blob(content: Uint8Array): Uint8Array {
    return object('blob', content);
  }
  function object(type: string, content: Uint8Array): Uint8Array {
    return sha1(concat([new TextEncoder().encode(`${type} ${content.length}\0`), content]));
  }
  function concat(parts: Uint8Array[]): Uint8Array {
    const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let at = 0;
    for (const p of parts) {
      out.set(p, at);
      at += p.length;
    }
    return out;
  }
  return toHex(tree(join(ROOT, 'reference/cip88')));
}

interface FeatureMeta {
  title: string;
  description: string;
  /** The URL of the CIP the row tests, pinned to the CIPs commit rules.md cites. */
  spec: string;
  links: { url: string; title: string }[];
}

const CIP88 = { url: `${CIPS}/CIP-0088/README.md`, title: 'CIP-88' };
const CIP151 = { url: `${CIPS}/CIP-0151/README.md`, title: 'CIP-151' };
const CIP8 = { url: `${CIPS}/CIP-0008/README.md`, title: 'CIP-8' };
const CIP29 = { url: `${CIPS}/CIP-0029/README.md`, title: 'CIP-29' };

/** The status each CIP's header gives at the pinned commit. */
const CIP_STATUS: Record<string, string> = { [CIP88.url]: 'Active', [CIP151.url]: 'Active' };

const FEATURES: Record<string, FeatureMeta> = {
  'cip88.envelope': {
    title: 'CIP-88 registration envelope',
    description:
      'Decoding a label-867 metadatum, its version, its payload fields, the version-2 key order, the scope and method shapes, and the witness array, with ignored and dropped parts reported.',
    spec: CIP88.url,
    links: [CIP151],
  },
  'cip88.native-script': {
    title: 'CIP-88 native-script scope',
    description:
      'A policy registration carrying its native script in byte-string chunks: decoding, hashing to the policy id as received, and evaluating the script against the witness keys with time locks satisfied.',
    spec: CIP88.url,
    links: [CIP29],
  },
  'cip88.pool': {
    title: 'CIP-151 stake-pool scope',
    description: 'A stake-pool registration: the pool scope shape, and authority from a witness whose key hashes to the pool id.',
    spec: CIP151.url,
    links: [CIP88],
  },
  'cip88.witness-ed25519': {
    title: 'CIP-88 Ed25519 array witnesses',
    description: 'Method-0 witnesses, `[publicKey, signature]`, in version 1 and version 2.',
    spec: CIP88.url,
    links: [CIP151],
  },
  'cip88.witness-cose': {
    title: 'CIP-151 COSE witnesses',
    description:
      'Method-2 witnesses: the witness type, the COSE key, the Sign1 array, the protected header and its address, and the hashed flag.',
    spec: CIP151.url,
    links: [CIP8, CIP88],
  },
  'cip88.signature': {
    title: 'CIP-88 and CIP-151 signed message',
    description:
      'Signatures verified over the payload bytes as received: the bytes in version 1, their blake2b-256 hash in version 2, and the Sig_structure for COSE witnesses.',
    spec: CIP88.url,
    links: [CIP151, CIP8],
  },
  'cip88.calidus': {
    title: 'CIP-151 Calidus keys',
    description: 'The Calidus key at payload key 7: its shape, rotation, revocation with the zero key, carry-forward, and the bech32 Calidus id.',
    spec: CIP151.url,
    links: [CIP88],
  },
  'cip88.nonce': {
    title: 'CIP-88 nonce and state',
    description: 'The nonce sequence of each scope and the state valid registrations leave, in chain order.',
    spec: CIP88.url,
    links: [CIP151],
  },
};

export function generate(): Output {
  const bases = new Map(BASES.map((b) => [b.id, b]));
  const cases: CaseFile[] = [
    ...BASES.map(generateBase),
    ...MUTATIONS.map((m) => generateMutation(m, bases)),
    ...SEQUENCES.map(generateSequence),
    ...generateChain(),
  ];
  const seen = new Set<string>();
  for (const c of cases) {
    if (!/^cip88\/[a-z0-9-]+\/[a-z0-9-]+$/.test(c.id)) fail(c.id, 'id is not cip88/<group>/<name>');
    if (seen.has(c.id)) fail(c.id, 'duplicate id');
    seen.add(c.id);
  }
  cases.sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  for (const c of cases) {
    for (const step of [...c.fixture.priorSteps, ...c.intent.steps]) {
      const size = step.metadatumHex.length / 2;
      if (size > METADATUM_BUDGET) fail(c.id, `a metadatum of ${size} bytes exceeds the budget of ${METADATUM_BUDGET}`);
    }
  }

  const files = new Map<string, string>();
  const accepted = acceptedVariants();
  const digest = sha256.create();
  const entries = cases.map((c) => {
    const path = `cases/${c.id}.json`;
    const text = serialize(c);
    files.set(path, text);
    digest.update(new TextEncoder().encode(text));
    return {
      id: c.id,
      kind: c.kind,
      feature: c.feature,
      path,
      rules: caseRules(c),
      pending: c.derivation !== null && c.derivation.encodingVariants.some((v) => !accepted.has(v)),
    };
  });
  const byKind = { validate: 0, sequence: 0, chain: 0, produce: 0 };
  for (const c of cases) byKind[c.kind] += 1;
  files.set(
    'cases/cip88/index.json',
    serialize({
      formatVersion: 1,
      generator: GENERATOR,
      reference: referenceTreeId(),
      rulesVersion: RULES.rulesVersion,
      caseCount: cases.length,
      byKind,
      digest: toHex(digest.digest()),
      cases: entries,
    }),
  );

  const QUESTION_ORDER = ['verdict', 'state', 'bytes', 'transaction'];
  for (const [id, meta] of Object.entries(FEATURES)) {
    const rowCases = cases.filter((c) => c.feature === id);
    const questions = new Set(rowCases.flatMap((c) => c.questions));
    files.set(
      `features/${id}.json`,
      serialize({
        formatVersion: 1,
        id,
        title: meta.title,
        description: meta.description,
        spec: meta.spec,
        status: CIP_STATUS[meta.spec] ?? fail(id, `no status recorded for ${meta.spec}`),
        links: meta.links,
        categories: ['Metadata'],
        notes: '',
        questions: QUESTION_ORDER.filter((q) => questions.has(q)),
        network: byId(rowCases.map((c) => c.fixture.network)),
        rules: byId(RULES.rules.filter((r) => r.feature === id).map((r) => r.id)),
        cases: rowCases.map((c) => c.id),
      }),
    );
  }
  const unknown = cases.find((c) => FEATURES[c.feature] === undefined);
  if (unknown !== undefined) fail(unknown.id, `unknown feature ${unknown.feature}`);
  return { files, cases };
}

/** Generated files on disk that the generator would not write. */
export function staleFiles(output: Output): string[] {
  const stale: string[] = [];
  const casesDir = join(ROOT, 'cases/cip88');
  if (existsSync(casesDir)) {
    for (const p of listFiles(casesDir)) {
      const rel = relative(ROOT, p);
      if (!output.files.has(rel)) stale.push(rel);
    }
  }
  const featuresDir = join(ROOT, 'features');
  if (existsSync(featuresDir)) {
    for (const name of readdirSync(featuresDir)) {
      const rel = `features/${name}`;
      if (name.startsWith('cip88.') && !output.files.has(rel)) stale.push(rel);
    }
  }
  return stale.sort();
}
