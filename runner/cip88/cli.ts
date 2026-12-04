/**
 * Runs a validator adapter over the CIP-88 corpus and writes its result file.
 *
 *   npx tsx runner/cip88/cli.ts --adapter adapters/sentinel --version <version> [options]
 *
 * Options:
 *   --channel <name>        the release channel recorded in the result (default current)
 *   --jobs <n>              adapter processes run at once (default: up to 8)
 *   --install-error <file>  the subject could not be installed: write an untested
 *                           result carrying this file's content verbatim
 *   --out <file>            where to write (default results/<subject>/<version>[-<path>].json)
 *   --case <id>             run only this case (repeatable); prints the outcome and writes nothing
 */
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, relative, resolve } from 'node:path';
import { parseArgs } from 'node:util';
import { resultPath, ROOT, runSuite, serializeResult } from './run.js';

async function main(): Promise<number> {
  const { values } = parseArgs({
    options: {
      adapter: { type: 'string' },
      version: { type: 'string' },
      channel: { type: 'string', default: 'current' },
      jobs: { type: 'string' },
      'install-error': { type: 'string' },
      out: { type: 'string' },
      case: { type: 'string', multiple: true },
    },
    strict: true,
  });
  if (values.adapter === undefined || values.version === undefined) {
    process.stderr.write('usage: cli.ts --adapter <dir> --version <version> [--channel c] [--jobs n] [--install-error file] [--out file] [--case id]...\n');
    return 2;
  }
  if (!/^[A-Za-z0-9][A-Za-z0-9._+-]*$/.test(values.version)) {
    process.stderr.write(`version ${values.version} cannot be a file name\n`);
    return 2;
  }
  const only = values.case ?? null;
  const installError = values['install-error'] === undefined ? null : readFileSync(values['install-error'], 'utf8');
  const { result, manifest } = await runSuite({
    adapterDir: resolve(values.adapter),
    version: values.version,
    channel: values.channel,
    ...(values.jobs === undefined ? {} : { jobs: Number(values.jobs) }),
    installError,
    only,
  });

  if (only !== null) {
    process.stdout.write(`${JSON.stringify(result.cases, null, 2)}\n`);
    return 0;
  }
  const out = values.out === undefined ? resultPath(ROOT, manifest, values.version) : resolve(values.out);
  mkdirSync(dirname(out), { recursive: true });
  writeFileSync(out, serializeResult(result));
  const counts = Object.entries(result.summary.byStatus)
    .map(([k, v]) => `${k} ${v}`)
    .join(', ');
  process.stdout.write(
    `${relative(ROOT, out)}: ${result.summary.cases} cases (${counts}); claims: ${result.summary.claims.length > 0 ? result.summary.claims.join('; ') : 'none'}\n`,
  );
  return 0;
}

main().then(
  (code) => {
    process.exitCode = code;
  },
  (e: unknown) => {
    process.stderr.write(`${e instanceof Error ? e.message : String(e)}\n`);
    process.exitCode = 1;
  },
);
