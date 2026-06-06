/**
 * Isomorphic byte/string/base64/hex helpers over Uint8Array. Hex/utf8 come from
 * @noble/hashes; base64 uses the platform `btoa`/`atob` or Node `Buffer`.
 */

import { bytesToHex, hexToBytes, utf8ToBytes } from "@noble/hashes/utils";
import { randomBytes as nobleRandomBytes } from "@noble/hashes/utils";

export { bytesToHex, hexToBytes, utf8ToBytes };

/** Cryptographically secure random bytes (CSPRNG), isomorphic. */
export function randomBytes(n: number): Uint8Array {
  return nobleRandomBytes(n);
}

/** Concatenate any number of byte arrays into one. */
export function concatBytes(...arrays: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const a of arrays) total += a.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const a of arrays) {
    out.set(a, off);
    off += a.length;
  }
  return out;
}

const hasBuffer = typeof globalThis.Buffer !== "undefined";

/** Standard base64 (with padding) encode. */
export function b64encode(bytes: Uint8Array): string {
  if (hasBuffer) return globalThis.Buffer.from(bytes).toString("base64");
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s);
}

/** Standard base64 decode. Tolerates URL-safe alphabet and missing padding. */
export function b64decode(b64: string): Uint8Array {
  let s = b64.replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4 !== 0) s += "=";
  if (hasBuffer) return new Uint8Array(globalThis.Buffer.from(s, "base64"));
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** Base64URL (no padding) encode — used by the PASETO wire format. */
export function b64urlEncode(bytes: Uint8Array): string {
  return b64encode(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** Base64URL (no padding) decode. */
export function b64urlDecode(b64url: string): Uint8Array {
  return b64decode(b64url);
}
