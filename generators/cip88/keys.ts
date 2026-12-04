/**
 * Test keys derived from labels (rules.md, "Test keys"):
 *
 *   seed      = blake2b-256(utf8("cip88-conformance:" + label))
 *   private   = the Ed25519 key whose 32-byte seed is `seed` (RFC 8032, 5.1.5)
 *   publicKey = its 32-byte public key
 *   keyHash   = blake2b-224(publicKey)
 *
 * Cases carry labels and the derived public values, never key material.
 */
import { blake2b } from '@noble/hashes/blake2';
import { ed25519 } from '@noble/curves/ed25519';
import { toHex } from '../../reference/cip88/crypto.js';

export const KEY_DOMAIN = 'cip88-conformance:';

export interface TestKey {
  label: string;
  seed: Uint8Array;
  publicKey: Uint8Array;
  keyHash: Uint8Array;
}

const cache = new Map<string, TestKey>();

export function deriveKey(label: string): TestKey {
  if (!/^[a-z0-9-]+$/.test(label)) throw new Error(`a label is lowercase ASCII letters, digits and hyphens: ${label}`);
  const hit = cache.get(label);
  if (hit !== undefined) return hit;
  const seed = blake2b(new TextEncoder().encode(KEY_DOMAIN + label), { dkLen: 32 });
  const publicKey = ed25519.getPublicKey(seed);
  const keyHash = blake2b(publicKey, { dkLen: 28 });
  const key = { label, seed, publicKey, keyHash };
  cache.set(label, key);
  return key;
}

/** Ed25519 signature (RFC 8032, 5.1.6), deterministic. */
export function signWith(label: string, message: Uint8Array): Uint8Array {
  return ed25519.sign(message, deriveKey(label).seed);
}

/** Records every label a case touches, so the case can list its keys. */
export class KeyRing {
  private readonly used = new Set<string>();

  key(label: string): TestKey {
    this.used.add(label);
    return deriveKey(label);
  }

  merge(other: KeyRing): void {
    for (const l of other.labels()) this.used.add(l);
  }

  labels(): string[] {
    return [...this.used].sort();
  }

  fixtureKeys(): { label: string; publicKeyHex: string; keyHashHex: string }[] {
    return this.labels().map((label) => {
      const k = deriveKey(label);
      return { label, publicKeyHex: toHex(k.publicKey), keyHashHex: toHex(k.keyHash) };
    });
  }
}
