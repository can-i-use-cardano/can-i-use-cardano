/**
 * The parts of the Sentinel adapter that run without Sentinel: its manifest and
 * reason map, and the Blockfrost stub. Driving Sentinel itself needs it
 * installed (adapters/sentinel/install.sh) and is not part of this suite.
 */
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { blockfrostFetch, BLOCKFROST_BASE, type ListedTx } from '../../adapters/sentinel/blockfrost-stub.js';
import { applyReasonMap } from '../../runner/cip88/reason-map.js';
import { readManifest, ROOT, rulesCodes } from '../../runner/cip88/run.js';

const { manifest, reasonMap } = readManifest(join(ROOT, 'adapters/sentinel'), rulesCodes(ROOT).codes);

describe('the Sentinel manifest and reason map', () => {
  it('declares mapped reason codes and replayed prior state', () => {
    expect(manifest.reports.reasonCode).toBe('mapped');
    expect(manifest.reports.priorState).toBe('replay');
    expect(reasonMap).not.toBeNull();
  });

  it('maps a message by its first line only', () => {
    const map = reasonMap as NonNullable<typeof reasonMap>;
    expect(applyReasonMap(map, 'nonce 5 not greater than existing max 9\nsignature verification failed for 0xab')).toBe('NONCE_NOT_INCREASING');
    expect(applyReasonMap(map, 'signature verification failed for 0xab')).toBe('SIGNATURE_INVALID');
    expect(applyReasonMap(map, 'no valid signatures found\nnonce 5 not greater than existing max 9')).toBeNull();
    expect(applyReasonMap(map, 'schema: 1.4 Expected number, received string')).toBe('NONCE_NOT_UINT');
    expect(applyReasonMap(map, 'schema: 1.5 Expected array, received string')).toBeNull();
  });
});

describe('the Blockfrost stub', () => {
  const base = BLOCKFROST_BASE.preprod as string;
  const tx = (n: number, jsonText: string | null): ListedTx => ({
    txHash: n.toString(16).padStart(64, '0'),
    blockHeight: String(n),
    slot: String(n * 20),
    blockIndex: '0',
    jsonText,
  });
  const txs = [tx(1, '{"0":1}'), tx(2, null), tx(3, '{"0":18446744073709551615}')];
  const get = async (f: typeof fetch, path: string, projectId = 'p') => {
    const r = await f(`${base}${path}`, { headers: { project_id: projectId } });
    return { status: r.status, text: await r.text() };
  };

  it('lists label-867 transactions in pages, keeping the json text as db-sync holds it', async () => {
    const f = blockfrostFetch('preprod', 'p', txs, () => undefined);
    const page1 = await get(f, '/metadata/txs/labels/867?order=asc&page=1&count=2');
    expect(page1.text).toBe(`[{"tx_hash":"${txs[0]?.txHash}","json_metadata":{"0":1}},{"tx_hash":"${txs[1]?.txHash}","json_metadata":null}]`);
    const page2 = await get(f, '/metadata/txs/labels/867?order=asc&page=2&count=2');
    expect(page2.text).toContain('18446744073709551615');
    expect((await get(f, '/metadata/txs/labels/867?order=asc&page=3&count=2')).text).toBe('[]');
  });

  it('answers a transaction lookup and a script lookup', async () => {
    const f = blockfrostFetch('preprod', 'p', txs, () => undefined);
    expect(JSON.parse((await get(f, `/txs/${txs[2]?.txHash}`)).text)).toMatchObject({ block_height: 3, slot: 60, index: 0 });
    expect((await get(f, `/txs/${'f'.repeat(64)}`)).status).toBe(404);
    expect((await get(f, `/scripts/${'ab'.repeat(28)}/json`)).status).toBe(404);
  });

  it('reports any request Sentinel is not expected to make', async () => {
    const seen: string[] = [];
    const f = blockfrostFetch('preprod', 'p', txs, (w) => seen.push(w));
    expect((await get(f, '/epochs/latest')).status).toBe(500);
    expect((await get(f, '/metadata/txs/labels/867?order=asc&page=1&count=2', 'other')).status).toBe(500);
    expect((await get(f, '/metadata/txs/labels/867?order=desc&page=1&count=2')).status).toBe(500);
    expect(seen).toHaveLength(3);
  });
});
