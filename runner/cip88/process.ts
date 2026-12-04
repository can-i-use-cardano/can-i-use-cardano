/**
 * Runs an adapter once for one case: the manifest's command in the adapter's
 * directory, the request on standard input, the response on standard output,
 * standard error kept as the log (case-format.md, "Adapters").
 */
import { spawn } from 'node:child_process';
import type { AdapterRun } from './score.js';

export function runAdapter(command: readonly string[], cwd: string, input: string, timeoutSeconds: number): Promise<AdapterRun> {
  return new Promise((resolve) => {
    const [file, ...args] = command;
    if (file === undefined) {
      resolve({ kind: 'failed', reason: 'the manifest command is empty', stderr: '' });
      return;
    }
    const child = spawn(file, args, { cwd, stdio: ['pipe', 'pipe', 'pipe'] });
    const out: Buffer[] = [];
    const err: Buffer[] = [];
    let timedOut = false;
    let settled = false;
    const finish = (run: AdapterRun) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(run);
    };
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill('SIGKILL');
    }, timeoutSeconds * 1000);
    child.stdout.on('data', (b: Buffer) => out.push(b));
    child.stderr.on('data', (b: Buffer) => err.push(b));
    child.on('error', (e) => finish({ kind: 'failed', reason: `the adapter did not start: ${e.message}`, stderr: '' }));
    child.on('close', (code, signal) => {
      const stdout = Buffer.concat(out).toString('utf8');
      const stderr = Buffer.concat(err).toString('utf8');
      if (timedOut) finish({ kind: 'failed', reason: `the adapter did not finish within ${timeoutSeconds} s`, stderr });
      else if (code !== 0) {
        finish({ kind: 'failed', reason: `the adapter exited with ${code === null ? `signal ${signal}` : `status ${code}`}`, stderr });
      } else finish({ kind: 'exited', stdout, stderr });
    });
    // An adapter that exits without reading its input closes the pipe; that is its exit status's business.
    child.stdin.on('error', () => undefined);
    child.stdin.end(input);
  });
}
