/**
 * Drives Sentinel's own ingestion, unmodified, over a case's steps.
 *
 * The steps are listed by a stubbed Blockfrost (blockfrost-stub.ts) as db-sync
 * would hold them (metadatum-json.ts). Sentinel's BlockfrostProvider pulls them
 * and `ingestProviderEvents` judges them into an `InMemoryCertificateStore`,
 * in the loop Sentinel's `src/index.ts` runs. The verdicts, records and state
 * reported are read back from that store, as Sentinel's API serves them.
 */
import { createHash } from 'node:crypto';
import { createRequire } from 'node:module';
import { join } from 'node:path';
import { applyReasonMap } from '../../runner/cip88/reason-map.js';
import type { JsonInt, ReasonMap, ResponseStep, Step, ValidatorRequest } from '../../runner/cip88/types.js';
import { blockfrostFetch, type ListedTx } from './blockfrost-stub.js';
import { renderDbSyncJson, type Rendering } from './metadatum-json.js';

/** The parts of Sentinel the adapter calls, as its compiled modules export them. */
interface SentinelRecord {
  txHash: string;
  status: 'valid' | 'invalid' | 'unparsed';
  validationErrors?: unknown[];
  parsedPayload?: ParsedPayload;
  scopeType?: string;
  scopeId?: string;
  nonce?: number;
}

interface ParsedPayload {
  version?: unknown;
  scope?: { scopeType?: string; policyId?: string; poolId?: string };
  featureSet?: unknown[];
  validation?: { method?: unknown };
  nonce?: unknown;
  oracleUri?: unknown;
  cipDetails?: Record<string, unknown>;
  calidusKey?: string;
  signatureErrors?: unknown[];
}

interface Store {
  getCertificates(filters?: Record<string, unknown>): Promise<SentinelRecord[]>;
  getLatestCertificate(scopeId: string, slot?: number): Promise<SentinelRecord | undefined>;
}

interface Provider {
  pullSince(checkpoint?: { cursor?: number; lastTxHash?: string }): Promise<{ txHash: string }[]>;
  getPageSize(): number;
}

interface Sentinel {
  ingestProviderEvents(events: unknown[], store: Store, options?: { nativeScriptResolver?: unknown }): Promise<unknown>;
  InMemoryCertificateStore: new () => Store;
  BlockfrostProvider: new (config: Record<string, unknown>) => Provider;
}

export function loadSentinel(subjectDir: string): Sentinel {
  const require = createRequire(join(subjectDir, 'package.json'));
  const dist = (m: string) => require(join(subjectDir, 'dist', m)) as Record<string, unknown>;
  return {
    ...(dist('services/certificate-ingestion.js') as Pick<Sentinel, 'ingestProviderEvents'>),
    ...(dist('services/certificate-service.js') as Pick<Sentinel, 'InMemoryCertificateStore'>),
    ...(dist('providers/blockfrost.js') as Pick<Sentinel, 'BlockfrostProvider'>),
  };
}

const PROJECT_ID = 'cip88-conformance';
/** Polls of the label listing before the adapter gives up; a case lists far fewer pages. */
const MAX_POLLS = 1000;

function digits(v: JsonInt): string {
  return typeof v === 'number' ? String(v) : v;
}

function hex(v: string): string {
  return v.startsWith('0x') ? v.slice(2) : v;
}

/** A generated step has no transaction; it gets an id from its chain position, unique within the case. */
export function txHashOf(s: Step): string {
  return s.txHash ?? createHash('sha256').update(`cip88-conformance-step:${digits(s.blockHeight)}:${digits(s.blockIndex)}`).digest('hex');
}

/** A JavaScript number from Sentinel as an integer in the suite's written form, keeping its exact value. */
function jsonInt(v: unknown): unknown {
  if (typeof v !== 'number' || !Number.isInteger(v)) return v ?? null;
  return Number.isSafeInteger(v) ? v : BigInt(v).toString();
}

/** The record fields adapter.json lists, as Sentinel's stored record holds them. */
function recordOf(p: ParsedPayload): Record<string, unknown> {
  const scopeId = p.scope?.policyId ?? p.scope?.poolId;
  return {
    version: jsonInt(p.version),
    scope: { type: p.scope?.scopeType === 'stake_pool' ? 1 : 0, id: scopeId === undefined ? null : hex(scopeId) },
    method: jsonInt(p.validation?.method),
    featureSet: Array.isArray(p.featureSet) ? p.featureSet.map(jsonInt) : (p.featureSet ?? null),
    nonce: jsonInt(p.nonce),
    oracleUri: p.oracleUri ?? null,
    cipDetails:
      p.cipDetails === undefined ? null : Object.keys(p.cipDetails).map((k) => (/^(0|[1-9][0-9]*)$/.test(k) ? jsonInt(Number(k)) : k)),
    calidus: p.calidusKey === undefined ? null : { key: hex(p.calidusKey) },
  };
}

function errorText(errors: unknown[] | undefined): string | null {
  if (errors === undefined || errors.length === 0) return null;
  return errors.map((e) => (typeof e === 'string' ? e : JSON.stringify(e))).join('\n');
}

export interface Driven {
  steps: ResponseStep[];
  finalState: Record<string, unknown>[];
  log: string[];
  /** Requests the stub did not expect: a fault in the adapter, not in Sentinel. */
  unexpected: string[];
}

export async function drive(sentinel: Sentinel, request: ValidatorRequest, reasonMap: ReasonMap): Promise<Driven> {
  const all = [
    ...request.priorSteps.map((s, i) => ({ step: s, label: `prior step ${i}`, intent: -1 })),
    ...request.steps.map((s, i) => ({ step: s, label: `step ${i}`, intent: i })),
  ].map((x) => ({ ...x, txHash: txHashOf(x.step), rendering: renderDbSyncJson(Buffer.from(x.step.metadatumHex, 'hex')) as Rendering }));
  const log: string[] = [];
  const unexpected: string[] = [];

  // db-sync has a row for every metadatum a transaction can carry; Blockfrost lists those rows.
  const listed: ListedTx[] = all
    .filter((x) => x.rendering.kind !== 'none')
    .map((x) => ({
      txHash: x.txHash,
      blockHeight: digits(x.step.blockHeight),
      slot: digits(x.step.slot),
      blockIndex: digits(x.step.blockIndex),
      jsonText: x.rendering.kind === 'json' ? x.rendering.text : null,
    }));

  const store = new sentinel.InMemoryCertificateStore();
  const provider = new sentinel.BlockfrostProvider({
    projectId: PROJECT_ID,
    network: request.network,
    metadataKey: 867,
    rateLimitPerSecond: 1000,
  });
  const delivered = new Set<string>();
  let thrown: unknown = null;
  const realFetch = globalThis.fetch;
  globalThis.fetch = blockfrostFetch(request.network, PROJECT_ID, listed, (w) => unexpected.push(w));
  try {
    // The polling loop of Sentinel's src/index.ts: a full page moves the cursor on, a partial page is the tip.
    let checkpoint: { cursor: number; lastTxHash?: string } = { cursor: 1 };
    for (let polls = 0; polls < MAX_POLLS; polls++) {
      const events = await provider.pullSince(checkpoint);
      if (events.length === 0) break;
      for (const e of events) delivered.add(e.txHash);
      try {
        await sentinel.ingestProviderEvents(events, store, { nativeScriptResolver: provider });
      } catch (e) {
        // src/index.ts logs the error and polls the same page again, which throws again: ingestion stops here.
        thrown = e;
        break;
      }
      const last = events[events.length - 1] as { txHash: string };
      if (events.length < provider.getPageSize()) break;
      checkpoint = { cursor: checkpoint.cursor + 1, lastTxHash: last.txHash };
    }
  } finally {
    globalThis.fetch = realFetch;
  }

  const steps: ResponseStep[] = [];
  let stoppedAt: string | null = null;
  for (const x of all) {
    const [record] = await store.getCertificates({ txHash: x.txHash });
    let step: ResponseStep;
    if (record !== undefined) {
      // A record not stored as valid gives its validationErrors, or, when it has none (a failed COSE witness
      // leaves status unparsed without one), its parsedPayload.signatureErrors.
      const detail =
        record.status === 'valid'
          ? null
          : (errorText(record.validationErrors) ?? errorText(record.parsedPayload?.signatureErrors));
      step = {
        outcome: record.status === 'valid' ? 'valid' : record.status === 'invalid' ? 'invalid' : 'unsupported',
        reasonCode: applyReasonMap(reasonMap, detail),
        detail,
        record: record.status === 'valid' && record.parsedPayload !== undefined ? recordOf(record.parsedPayload) : null,
      };
      const sigErrors = record.parsedPayload?.signatureErrors;
      if (record.status === 'valid' && Array.isArray(sigErrors) && sigErrors.length > 0) {
        log.push(`${x.label}: stored valid with signatureErrors ${JSON.stringify(sigErrors)}`);
      }
    } else {
      let detail: string | null = null;
      if (x.rendering.kind === 'none') {
        log.push(`${x.label}: not a ledger metadatum (${x.rendering.reason}); no transaction carries it, so db-sync has no row and Sentinel never receives it`);
      } else if (x.rendering.kind === 'null') {
        log.push(`${x.label}: db-sync stores json NULL (${x.rendering.reason}); BlockfrostProvider.pullSince skips an item without json_metadata`);
      } else if (!delivered.has(x.txHash)) {
        log.push(`${x.label}: BlockfrostProvider.pullSince did not deliver the item`);
      } else if (thrown !== null && stoppedAt === null) {
        stoppedAt = x.label;
        detail = String(thrown);
        log.push(`${x.label}: ingestProviderEvents threw; Sentinel's poll loop retries the page and throws again, so nothing after it is ingested`);
      } else {
        log.push(`${x.label}: not ingested, because ingestion stopped at ${stoppedAt ?? 'an earlier item'}`);
      }
      step = { outcome: 'error', reasonCode: applyReasonMap(reasonMap, detail), detail, record: null };
    }
    if (x.intent >= 0) steps.push(step);
  }

  // The state Sentinel serves: for each scope with a valid record, what /certificates/latest returns for its id.
  const scopes = new Map<string, { type: number; id: string }>();
  for (const r of await store.getCertificates({ status: 'valid' })) {
    if (r.scopeId === undefined) continue;
    const type = r.scopeType === 'pool' ? 1 : 0;
    scopes.set(`${type}:${r.scopeId}`, { type, id: r.scopeId });
  }
  const finalState: Record<string, unknown>[] = [];
  for (const scope of [...scopes.values()].sort((a, b) => a.type - b.type || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))) {
    const latest = await store.getLatestCertificate(scope.id);
    if (latest === undefined) continue;
    const at = all.find((x) => x.txHash === latest.txHash);
    const key = latest.parsedPayload?.calidusKey;
    finalState.push({
      scope,
      highestNonce: jsonInt(latest.nonce),
      activeStep: at === undefined ? null : at.intent >= 0 ? at.intent : all.indexOf(at),
      calidus: key === undefined ? { status: 'none', key: null, id: null } : { status: 'active', key: hex(key), id: null },
    });
  }
  return { steps, finalState, log, unexpected };
}
