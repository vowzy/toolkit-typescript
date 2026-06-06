/**
 * PASETO v4.public verification (offline, Ed25519). Implements the verify half
 * of the spec so the SDK stays dependency-light and isomorphic.
 *
 * v4.public token layout:  v4.public.<base64url(message || sig)>[.<footer>]
 *   - message = the payload JSON bytes
 *   - sig     = Ed25519 signature (64 bytes) over PAE([h, message, footer, implicit])
 *   - h       = "v4.public." (the header, ASCII)
 * PAE = Pre-Authentication Encoding (PASETO spec §2).
 */

import { b64urlDecode, b64urlEncode } from "./encoding.js";

const HEADER = "v4.public.";
const SIG_LEN = 64;

/** Minimal Ed25519 verifier shape — satisfied by @noble/curves `ed25519`. */
export interface Ed25519Verifier {
  verify(sig: Uint8Array, msg: Uint8Array, pubKey: Uint8Array): boolean;
}

/** Standard + custom registered PASETO claims. `exp` is an ISO-8601 string. */
export interface PasetoClaims {
  sub?: string;
  iss?: string;
  aud?: string;
  exp?: string;
  nbf?: string;
  iat?: string;
  jti?: string;
  [key: string]: unknown;
}

/** little-endian 64-bit length prefix used by PAE. */
function le64(n: number): Uint8Array {
  const out = new Uint8Array(8);
  let v = n;
  for (let i = 0; i < 8; i++) {
    // Clear the high bit of the last byte per spec (lengths < 2^63).
    out[i] = i === 7 ? v & 0x7f : v & 0xff;
    v = Math.floor(v / 256);
  }
  return out;
}

/** Pre-Authentication Encoding (PASETO §2.2). */
function pae(pieces: Uint8Array[]): Uint8Array {
  const parts: Uint8Array[] = [le64(pieces.length)];
  for (const p of pieces) {
    parts.push(le64(p.length));
    parts.push(p);
  }
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

const enc = new TextEncoder();

/**
 * Verify a `v4.public` token with the given Ed25519 public key. Returns the
 * decoded claims on success; throws on any structural or signature failure.
 *
 * Note: this verifies the cryptographic signature only. `exp` enforcement is
 * the caller's responsibility (index.ts checks `exp` against the clock).
 *
 * @param token    full token string (`v4.public.<body>[.<footer>]`)
 * @param pubKey   32-byte Ed25519 public key
 * @param ed       an Ed25519 verifier (pass @noble/curves `ed25519`)
 * @param expectedFooter optional footer that must match exactly
 */
export function verifyPasetoV4Public(
  token: string,
  pubKey: Uint8Array,
  ed: Ed25519Verifier,
  expectedFooter = ""
): PasetoClaims {
  if (!token.startsWith(HEADER)) throw new Error("not a v4.public token");

  const parts = token.split(".");
  if (parts.length < 3 || parts.length > 4) throw new Error("malformed token");
  const bodyB64 = parts[2];
  const footer = parts.length === 4 ? b64urlDecode(parts[3]) : new Uint8Array(0);

  if (expectedFooter) {
    const got = parts.length === 4 ? parts[3] : "";
    if (got !== b64urlEncode(enc.encode(expectedFooter))) {
      throw new Error("footer mismatch");
    }
  }

  const decoded = b64urlDecode(bodyB64);
  if (decoded.length < SIG_LEN) throw new Error("token too short");
  const message = decoded.slice(0, decoded.length - SIG_LEN);
  const sig = decoded.slice(decoded.length - SIG_LEN);

  // m2 = PAE([ header, message, footer, implicit("") ])
  const m2 = pae([enc.encode(HEADER), message, footer, new Uint8Array(0)]);

  if (!ed.verify(sig, m2, pubKey)) {
    throw new Error("bad signature");
  }

  const json = new TextDecoder().decode(message);
  try {
    return JSON.parse(json) as PasetoClaims;
  } catch {
    throw new Error("payload is not valid JSON");
  }
}
