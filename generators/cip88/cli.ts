/**
 * `write` regenerates cases/cip88/ and features/cip88.*.json; `check` exits
 * non-zero when the files on disk differ from what `write` would produce.
 *
 *   npx tsx generators/cip88/cli.ts write
 *   npx tsx generators/cip88/cli.ts check
 */
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { generate, ROOT, staleFiles } from './generate.js';

function main(mode: string | undefined): number {
  if (mode !== 'write' && mode !== 'check') {
    process.stderr.write('usage: cli.ts write|check\n');
    return 2;
  }
  const output = generate();
  const stale = staleFiles(output);
  if (mode === 'write') {
    for (const rel of stale) rmSync(join(ROOT, rel));
    for (const [rel, text] of output.files) {
      const path = join(ROOT, rel);
      mkdirSync(dirname(path), { recursive: true });
      if (!existsSync(path) || readFileSync(path, 'utf8') !== text) writeFileSync(path, text);
    }
    process.stdout.write(`wrote ${output.files.size} files (${output.cases.length} cases), removed ${stale.length}\n`);
    return 0;
  }
  const differ: string[] = [];
  for (const [rel, text] of output.files) {
    const path = join(ROOT, rel);
    if (!existsSync(path)) differ.push(`missing: ${rel}`);
    else if (readFileSync(path, 'utf8') !== text) differ.push(`differs: ${rel}`);
  }
  for (const rel of stale) differ.push(`not generated: ${rel}`);
  if (differ.length > 0) {
    process.stderr.write(`${differ.join('\n')}\n${differ.length} file(s) differ from the generator's output\n`);
    return 1;
  }
  process.stdout.write(`ok: ${output.files.size} files (${output.cases.length} cases) match the generator\n`);
  return 0;
}

process.exitCode = main(process.argv[2]);
