/**
 * The Calidus id (rules.md, "The Calidus id"; CIP-151, 7. Calidus Key, Bech32
 * Encoding): bech32 (BIP-173, not bech32m) with human-readable part `calidus`
 * over the header byte 0xa1 followed by blake2b-224 of the key.
 */
import { bech32 } from '@scure/base';
import { blake2b224, concatBytes } from './crypto.js';

export const CALIDUS_HRP = 'calidus';
export const CALIDUS_POOL_KEY_HASH_HEADER = 0xa1;

export function calidusId(key: Uint8Array): string {
  const data = concatBytes(new Uint8Array([CALIDUS_POOL_KEY_HASH_HEADER]), blake2b224(key));
  return bech32.encode(CALIDUS_HRP, bech32.toWords(data));
}

export function isZeroKey(key: Uint8Array): boolean {
  return key.length === 32 && key.every((b) => b === 0);
}
