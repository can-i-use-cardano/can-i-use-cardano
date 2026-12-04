/**
 * The Sentinel adapter: one validator request on standard input, one response
 * on standard output (case-format.md, "Validators"). Notes on what happened to
 * each step go to standard error, which the runner keeps as the log.
 *
 * Sentinel must be installed first, by install.sh in this directory.
 */
import { existsSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import type { ReasonMap, ValidatorRequest } from '../../runner/cip88/types.js';
import { drive, loadSentinel } from './drive.js';

const here = (p: string) => fileURLToPath(new URL(p, import.meta.url));
const subject = here('./subject');

async function main(): Promise<number> {
  if (!existsSync(here('./subject/dist/services/certificate-ingestion.js'))) {
    process.stderr.write('Sentinel is not installed: run install.sh in adapters/sentinel first\n');
    return 1;
  }
  const request = JSON.parse(readFileSync(0, 'utf8')) as ValidatorRequest;
  if (request.contract !== 'cip88-validator/1') {
    process.stderr.write(`unknown contract ${String(request.contract)}\n`);
    return 1;
  }
  const reasonMap = JSON.parse(readFileSync(here('./reason-map.json'), 'utf8')) as ReasonMap;
  const driven = await drive(loadSentinel(subject), request, reasonMap);
  if (driven.unexpected.length > 0) {
    process.stderr.write(`the Blockfrost stub received requests it does not answer:\n${driven.unexpected.join('\n')}\n`);
    return 1;
  }
  for (const line of driven.log) process.stderr.write(`${line}\n`);
  process.stdout.write(
    `${JSON.stringify({ contract: 'cip88-validator/1', caseId: request.caseId, steps: driven.steps, finalState: driven.finalState })}\n`,
  );
  return 0;
}

main().then(
  (code) => {
    process.exitCode = code;
  },
  (e: unknown) => {
    process.stderr.write(`adapter failure: ${e instanceof Error ? e.message : String(e)}\n`);
    process.exitCode = 1;
  },
);
