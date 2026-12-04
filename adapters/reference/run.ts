/**
 * The reference adapter: one validator request on standard input, one response
 * on standard output (case-format.md, "Validators"). See respond.ts.
 */
import { readFileSync } from 'node:fs';
import { respond, type Request } from './respond.js';

process.stdout.write(`${JSON.stringify(respond(JSON.parse(readFileSync(0, 'utf8')) as Request))}\n`);
