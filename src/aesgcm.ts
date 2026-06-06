/**
 * AES-256-GCM helpers.
 *
 * Encryption is synchronous via @noble/ciphers (the request-signing path needs a
 * sync result and WebCrypto AES-GCM is async-only). Decryption uses WebCrypto
 * `subtle` when available and falls back to @noble.
 *
 * Payload wire layout is base64(iv(12) || ciphertext || tag(16)); the caller in
 * `index.ts` does the split. Ciphertext and tag are kept separate here so the
 * WebCrypto ct||tag join is explicit.
 */

import { gcm } from "@noble/ciphers/aes";
import { concatBytes } from "./encoding.js";

const TAG_LEN = 16;

/** Resolve a SubtleCrypto instance isomorphically, or undefined if unavailable. */
function getSubtle(): SubtleCrypto | undefined {
  const c: any = (globalThis as any).crypto;
  if (c?.subtle) return c.subtle as SubtleCrypto;
  return undefined;
}

/**
 * Copy bytes into a fresh ArrayBuffer-backed view. WebCrypto's `BufferSource`
 * typings reject `Uint8Array<ArrayBufferLike>`, so normalize before `subtle.*`.
 */
function toBufferSource(b: Uint8Array): ArrayBuffer {
  const out = new ArrayBuffer(b.length);
  new Uint8Array(out).set(b);
  return out;
}

/**
 * Encrypt with AES-256-GCM. Returns ciphertext and the 16-byte tag separately.
 * Synchronous (uses @noble/ciphers). `iv` MUST be a fresh random 96-bit value.
 */
export function aesGcmEncrypt(
  key: Uint8Array,
  iv: Uint8Array,
  plaintext: Uint8Array
): { ciphertext: Uint8Array; tag: Uint8Array } {
  const sealed = gcm(key, iv).encrypt(plaintext); // ciphertext || tag
  return {
    ciphertext: sealed.slice(0, sealed.length - TAG_LEN),
    tag: sealed.slice(sealed.length - TAG_LEN),
  };
}

/**
 * Decrypt + authenticate AES-256-GCM. Throws if the GCM tag is invalid
 * (tamper/authentication failure). Prefers WebCrypto, falls back to @noble.
 */
export async function aesGcmDecrypt(
  key: Uint8Array,
  iv: Uint8Array,
  ciphertext: Uint8Array,
  tag: Uint8Array
): Promise<Uint8Array> {
  const subtle = getSubtle();
  if (subtle) {
    const cryptoKey = await subtle.importKey(
      "raw",
      toBufferSource(key),
      { name: "AES-GCM" },
      false,
      ["decrypt"]
    );
    const combined = concatBytes(ciphertext, tag); // WebCrypto wants ct||tag
    const plain = await subtle.decrypt(
      { name: "AES-GCM", iv: toBufferSource(iv), tagLength: TAG_LEN * 8 },
      cryptoKey,
      toBufferSource(combined)
    );
    return new Uint8Array(plain);
  }
  // Fallback when WebCrypto is unavailable.
  return gcm(key, iv).decrypt(concatBytes(ciphertext, tag));
}
