/**
 * The git tree id of a directory, defined as for the index (case-format.md,
 * "The index"): computed from the files' names and contents, every file taken
 * as a regular file of mode 100644, so it equals `git rev-parse
 * HEAD:<directory>` once the files are committed. Paths the repository ignores
 * (Python bytecode caches) are left out, as git leaves them out.
 */
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { sha1 } from '@noble/hashes/legacy';
import { bytesToHex, concatBytes, utf8ToBytes } from '@noble/hashes/utils';

function ignored(name: string): boolean {
  return name === '__pycache__' || name === 'node_modules' || name.endsWith('.pyc');
}

function object(type: string, content: Uint8Array): Uint8Array {
  return sha1(concatBytes(utf8ToBytes(`${type} ${content.length}\0`), content));
}

function tree(dir: string): Uint8Array {
  const entries = readdirSync(dir)
    .filter((name) => !ignored(name))
    .map((name) => {
      const p = join(dir, name);
      const isDir = statSync(p).isDirectory();
      return { name, isDir, hash: isDir ? tree(p) : object('blob', readFileSync(p)) };
    })
    // git orders tree entries by name, a directory compared as its name followed by '/'.
    .sort((a, b) => {
      const x = a.isDir ? `${a.name}/` : a.name;
      const y = b.isDir ? `${b.name}/` : b.name;
      return x < y ? -1 : x > y ? 1 : 0;
    });
  return object(
    'tree',
    concatBytes(...entries.map((e) => concatBytes(utf8ToBytes(`${e.isDir ? '40000' : '100644'} ${e.name}\0`), e.hash))),
  );
}

export function treeId(dir: string): string {
  return bytesToHex(tree(dir));
}
