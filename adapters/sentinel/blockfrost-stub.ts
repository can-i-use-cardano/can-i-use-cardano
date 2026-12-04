/**
 * The network boundary Sentinel's BlockfrostProvider talks to, answered from
 * the case's steps instead of from Blockfrost. The README in this directory says
 * what each answer is and why.
 */

export const BLOCKFROST_BASE: Record<string, string> = {
  mainnet: 'https://cardano-mainnet.blockfrost.io/api/v0',
  preprod: 'https://cardano-preprod.blockfrost.io/api/v0',
  preview: 'https://cardano-preview.blockfrost.io/api/v0',
};

/** One label-867 transaction, as db-sync would hold it. */
export interface ListedTx {
  txHash: string;
  /** Decimal digits. */
  blockHeight: string;
  slot: string;
  blockIndex: string;
  /** db-sync's `tx_metadata.json`, as JSON text, or null when db-sync stores NULL. */
  jsonText: string | null;
}

const NOT_FOUND = '{"status_code":404,"error":"Not Found","message":"The requested component has not been found."}';

function json(body: string, status = 200): Response {
  return new Response(body, { status, headers: { 'content-type': 'application/json' } });
}

/**
 * A fetch that answers the requests BlockfrostProvider makes:
 * - GET /metadata/txs/labels/867?order=asc&page=P&count=C: the listed transactions in chain order, paged, each
 *   `{"tx_hash": ..., "json_metadata": <db-sync json>}`;
 * - GET /txs/{hash}: `hash`, `block_height`, `slot` and `index` of a listed transaction;
 * - GET /scripts/{hash}/json: 404, Blockfrost's answer for a script hash no transaction on the chain has used.
 * Anything else is reported through `unexpected` and answered with status 500.
 */
export function blockfrostFetch(
  network: string,
  projectId: string,
  txs: readonly ListedTx[],
  unexpected: (what: string) => void,
): typeof fetch {
  const base = BLOCKFROST_BASE[network];
  if (base === undefined) throw new Error(`no Blockfrost network ${network}`);
  const byHash = new Map(txs.map((t) => [t.txHash, t]));
  return (async (input: unknown, init?: RequestInit) => {
    const url = String(input);
    const method = init?.method ?? 'GET';
    const headers = new Headers(init?.headers);
    const fail = (why: string) => {
      unexpected(`${method} ${url}: ${why}`);
      return json('{"status_code":500,"error":"Internal Server Error","message":"unexpected request"}', 500);
    };
    if (method !== 'GET') return fail('not a GET');
    if (headers.get('project_id') !== projectId) return fail('without the project_id header');
    if (!url.startsWith(`${base}/`)) return fail('not under the network base URL');
    const u = new URL(url);
    const path = u.pathname.slice(new URL(base).pathname.length);

    if (path === '/metadata/txs/labels/867') {
      const page = Number(u.searchParams.get('page') ?? '1');
      const count = Number(u.searchParams.get('count') ?? '100');
      if (u.searchParams.get('order') !== 'asc' || !Number.isInteger(page) || page < 1 || !Number.isInteger(count) || count < 1 || count > 100) {
        return fail('unexpected query');
      }
      const items = txs.slice((page - 1) * count, page * count);
      return json(`[${items.map((t) => `{"tx_hash":"${t.txHash}","json_metadata":${t.jsonText ?? 'null'}}`).join(',')}]`);
    }
    const tx = /^\/txs\/([0-9a-f]{64})$/.exec(path);
    if (tx !== null) {
      const t = byHash.get(tx[1] as string);
      if (t === undefined) return json(NOT_FOUND, 404);
      return json(`{"hash":"${t.txHash}","block_height":${t.blockHeight},"slot":${t.slot},"index":${t.blockIndex}}`);
    }
    if (/^\/scripts\/[0-9a-fA-F]+\/json$/.test(path)) return json(NOT_FOUND, 404);
    return fail('not a request BlockfrostProvider makes');
  }) as typeof fetch;
}
