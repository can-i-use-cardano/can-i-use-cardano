/**
 * The runner end to end: the reference validator as a subject must pass every
 * case, through the same scoring the runner gives any adapter, and the runner
 * must keep what a failing adapter process leaves behind.
 */
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { respond, type Request } from '../../adapters/reference/respond.js';
import { readCorpus, readManifest, requestFor, ROOT, rulesCodes, runSuite, serializeResult } from '../../runner/cip88/run.js';
import { scoreValidatorCase, validatorClaims } from '../../runner/cip88/score.js';
import type { ValidatorCase } from '../../runner/cip88/types.js';

const { index, cases } = readCorpus(ROOT);
const { codes } = rulesCodes(ROOT);
const reference = readManifest(join(ROOT, 'adapters/reference'), codes);
const validatorEntries = index.cases.filter((e) => e.kind === 'validate' || e.kind === 'sequence' || e.kind === 'chain');

describe('the reference adapter', () => {
  it('passes every validator case at every level', () => {
    const scored = validatorEntries.map((entry) => {
      const c = cases.get(entry.id) as ValidatorCase;
      const stdout = JSON.stringify(respond(requestFor(c) as Request));
      return { entry, scored: scoreValidatorCase(c, reference.manifest, null, { kind: 'exited', stdout, stderr: '' }) };
    });
    expect(scored.filter((s) => s.scored.result.status !== 'pass').map((s) => s.entry.id)).toEqual([]);
    expect(validatorClaims(reference.manifest, scored)).toEqual(['L1', 'L2', 'L3']);
  });

  it('passes as a process, through the contract', async () => {
    const withPrior = validatorEntries.find((e) => (cases.get(e.id) as ValidatorCase).fixture.priorState.length > 0);
    const sequence = validatorEntries.find((e) => e.kind === 'sequence');
    const refused = validatorEntries.find((e) => e.kind === 'validate' && (cases.get(e.id) as ValidatorCase).fixture.priorState.length === 0 && (cases.get(e.id)?.expect as { outcome: string }).outcome === 'invalid');
    const chain = validatorEntries.find((e) => e.kind === 'chain' && (cases.get(e.id) as ValidatorCase).intent.steps.length > 1);
    const only = [withPrior?.id, sequence?.id, refused?.id, chain?.id].filter((id): id is string => id !== undefined);
    expect(only).toHaveLength(4);
    const { result } = await runSuite({
      adapterDir: 'adapters/reference',
      version: '0.0.0',
      channel: 'current',
      only,
      now: () => new Date('2026-12-04T10:20:30.456Z'),
    });
    expect(result.cases.map((c) => [c.id, c.status])).toEqual(index.cases.filter((e) => only.includes(e.id)).map((e) => [e.id, 'pass']));
    expect(result).toMatchObject({
      library: 'reference',
      role: 'validator',
      path: 'default',
      testedAt: '2026-12-04T10:20:30Z',
      corpusDigest: index.digest,
      rulesVersion: index.rulesVersion,
      reference: { implementation: 'reference/cip88', tree: index.reference, checker: 'reference/cip88-py' },
      status: 'tested',
      installError: null,
      // A partial run supports no claim.
      summary: { cases: 4, byStatus: { pass: 4 }, claims: [] },
    });
    expect(serializeResult(result).endsWith('}\n')).toBe(true);
  });
});

describe('a failing adapter', () => {
  const dirs: string[] = [];
  afterAll(() => {
    for (const d of dirs) rmSync(d, { recursive: true, force: true });
  });

  function adapter(script: string, timeoutSeconds = 30): string {
    const dir = mkdtempSync(join(tmpdir(), 'cip88-adapter-'));
    dirs.push(dir);
    writeFileSync(
      join(dir, 'adapter.json'),
      JSON.stringify({
        formatVersion: 1,
        subject: 'fake',
        role: 'validator',
        contract: 'cip88-validator/1',
        path: 'default',
        command: ['node', '-e', script],
        timeoutSeconds,
        reports: { reasonCode: 'none', record: [], state: [], priorState: 'none', output: [] },
        reasonMap: null,
      }),
    );
    return dir;
  }

  const plain = validatorEntries.find((e) => (cases.get(e.id) as ValidatorCase).fixture.priorState.length === 0)?.id as string;
  const prior = validatorEntries.find((e) => (cases.get(e.id) as ValidatorCase).fixture.priorState.length > 0)?.id as string;
  const run = (dir: string, only: string[]) => runSuite({ adapterDir: dir, version: '1', channel: 'current', only });

  it('leaves the case untested, with its standard error and the exit status in the log', async () => {
    const { result } = await run(adapter("process.stderr.write('cannot judge'); process.exit(3)"), [plain]);
    expect(result.cases[0]).toMatchObject({ status: 'untested', log: 'cannot judge\nrunner: the adapter exited with status 3' });
  });

  it('stops an adapter at its timeout', async () => {
    const { result } = await run(adapter('setTimeout(() => {}, 60000)', 1), [plain]);
    expect(result.cases[0]?.log).toBe('runner: the adapter did not finish within 1 s');
  });

  it('does not run a case that needs prior state the adapter cannot give', async () => {
    const { result } = await run(adapter("process.stderr.write('ran'); process.exit(1)"), [prior]);
    expect(result.cases[0]?.status).toBe('untested');
    expect(result.cases[0]?.log).toMatch(/^runner: the case needs prior state/);
  });

  it('marks every case untested when the subject could not be installed', async () => {
    const { result } = await runSuite({
      adapterDir: adapter('process.exit(0)'),
      version: '1',
      channel: 'current',
      only: [plain],
      installError: 'npm ERR! 404\n',
    });
    expect(result).toMatchObject({ status: 'untested', installError: 'npm ERR! 404\n', summary: { claims: [] } });
    expect(result.cases[0]?.status).toBe('untested');
  });
});
