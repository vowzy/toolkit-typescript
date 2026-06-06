/**
 * Toolkit SDK — TypeScript client for the Toolkit self-hosted auth & licensing
 * platform.
 *
 * Isomorphic: runs on Node 18+ (global `fetch`, `crypto.webcrypto`) and modern
 * browsers (global `fetch`, `crypto.subtle`).
 *
 * Session authorization is a server-signed PASETO v4.public token verified
 * offline with the app's Ed25519 public key, so a patched binary can't forge a
 * session. Gate features on the server, not on the local check.
 */

import { x25519, ed25519 } from "@noble/curves/ed25519";
import { hkdf } from "@noble/hashes/hkdf";
import { hmac } from "@noble/hashes/hmac";
import { sha256 } from "@noble/hashes/sha256";

import {
  b64decode,
  b64encode,
  bytesToHex,
  concatBytes,
  randomBytes,
  utf8ToBytes,
} from "./encoding.js";
import { aesGcmDecrypt, aesGcmEncrypt } from "./aesgcm.js";
import { verifyPasetoV4Public, type PasetoClaims } from "./paseto.js";
import { getHwid as deriveHwid } from "./hwid.js";
import { ToolkitError, ToolkitErrorCode } from "./errors.js";

export { ToolkitError, ToolkitErrorCode } from "./errors.js";
export { getHwid } from "./hwid.js";
export type { PasetoClaims } from "./paseto.js";

const DEFAULT_BASE_URL = "https://toolkits.info/api/v2";
const HKDF_INFO = utf8ToBytes("toolkit-v1");

/** Active handshake session derived at {@link ToolkitClient.init}. */
interface Session {
  handshakeId: string;
  /** First 32 bytes of HKDF output — used to sign requests. */
  hmacKey: Uint8Array;
  /** Last 32 bytes of HKDF output — used for AES-256-GCM payloads. */
  aesKey: Uint8Array;
  /** App Ed25519 public key returned by /init (base64), used for PASETO verify. */
  appEd25519PublicKeyB64: string;
}

/** Decoded, verified session for the currently logged-in end-user. */
export interface ToolkitUserSession {
  /** Raw PASETO v4.public token string. */
  token: string;
  /** Verified token claims (subject, exp, custom fields…). */
  claims: PasetoClaims;
}

export interface ToolkitClientOptions {
  /** Override the HWID. If omitted, {@link getHwid} derives a stable one. */
  hwid?: string;
  /** Custom fetch implementation (defaults to global `fetch`). */
  fetch?: typeof fetch;
}

/**
 * ToolkitClient — one instance per application/session.
 *
 * Lifecycle: `new ToolkitClient(...)` → `init()` → `register()`/`login()` →
 * `check()`/`heartbeat()`/`license()`/`resetHwid()`/`log()`.
 */
export class ToolkitClient {
  readonly appId: string;
  /** App Ed25519 public key embedded in the client (base64). Safe to ship. */
  readonly appPublicKeyB64: string;
  readonly baseUrl: string;

  private readonly fetchImpl: typeof fetch;
  private readonly hwidOverride?: string;

  private session?: Session;
  private userSession?: ToolkitUserSession;

  /**
   * @param appId            The application id (string), issued by Toolkit.
   * @param appPublicKeyB64  The app's Ed25519 PUBLIC key, base64. NO secret.
   * @param baseUrl          API base URL. Defaults to the public Toolkit API.
   */
  constructor(
    appId: string,
    appPublicKeyB64: string,
    baseUrl: string = DEFAULT_BASE_URL,
    options: ToolkitClientOptions = {}
  ) {
    if (!appId) throw new ToolkitError(ToolkitErrorCode.InvalidSignature, "appId is required");
    if (!appPublicKeyB64)
      throw new ToolkitError(ToolkitErrorCode.InvalidSignature, "appPublicKeyB64 is required");
    this.appId = appId;
    this.appPublicKeyB64 = appPublicKeyB64;
    this.baseUrl = baseUrl.replace(/\/+$/, "");
    this.fetchImpl = options.fetch ?? globalThis.fetch.bind(globalThis);
    this.hwidOverride = options.hwid;
  }

  // ── Accessors ─────────────────────────────────────────────────────────────

  /** True once {@link init} has completed and a handshake is established. */
  get isInitialized(): boolean {
    return this.session !== undefined;
  }

  /** True once {@link login} has produced a verified, unexpired token. */
  get isLoggedIn(): boolean {
    return this.userSession !== undefined && !this.isTokenExpired(this.userSession.claims);
  }

  /** The current verified user session (token + claims), or undefined. */
  get currentSession(): ToolkitUserSession | undefined {
    return this.userSession;
  }

  /** The current user's verified PASETO claims, or undefined. */
  get currentUser(): PasetoClaims | undefined {
    return this.userSession?.claims;
  }

  // ── 1) Handshake ──────────────────────────────────────────────────────────

  /**
   * Perform the X25519 ECDH handshake with `/init` and derive the per-session
   * HMAC + AES subkeys via HKDF-SHA256. Must be called before any other method.
   */
  async init(): Promise<void> {
    // Fresh ephemeral X25519 keypair per handshake.
    const clientPriv = x25519.utils.randomPrivateKey();
    const clientPub = x25519.getPublicKey(clientPriv);

    const res = await this.fetchImpl(`${this.baseUrl}/init`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        app_id: this.appId,
        client_pubkey: b64encode(clientPub),
      }),
    });
    const data = await this.readJson(res);
    const handshakeId: string = data.handshake_id;
    const serverPubkeyB64: string = data.server_pubkey;
    const appEd25519PublicKeyB64: string = data.app_ed25519_public_key;
    if (!handshakeId || !serverPubkeyB64 || !appEd25519PublicKeyB64) {
      throw new ToolkitError(ToolkitErrorCode.InvalidSignature, "malformed /init response");
    }

    // Shared secret + HKDF-SHA256 → 64 bytes; split into hmacKey || aesKey.
    const shared = x25519.getSharedSecret(clientPriv, b64decode(serverPubkeyB64));
    const salt = utf8ToBytes(handshakeId);
    const okm = hkdf(sha256, shared, salt, HKDF_INFO, 64);

    this.session = {
      handshakeId,
      hmacKey: okm.slice(0, 32),
      aesKey: okm.slice(32, 64),
      appEd25519PublicKeyB64,
    };
  }

  // ── 3) Register ─────────────────────────────────────────────────────────--

  /**
   * Create an end-user from a license key and bind the HWID.
   * `password` and `license_key` are AES-256-GCM encrypted in transit.
   */
  async register(
    username: string,
    password: string,
    licenseKey: string,
    hwid?: string
  ): Promise<void> {
    const s = this.requireSession();
    const body = {
      username,
      password: this.encrypt(password),
      license_key: this.encrypt(licenseKey),
      hwid: hwid ?? (await this.getHwid()),
    };
    await this.signedRequest("/register", body, s);
  }

  // ── 4) Login ────────────────────────────────────────────────────────────--

  /**
   * Authenticate the end-user. The server returns a PASETO v4.public token; we
   * verify it OFFLINE with the app Ed25519 public key and reject if invalid or
   * expired. On success the token + claims are cached on this instance.
   */
  async login(username: string, password: string, hwid?: string): Promise<ToolkitUserSession> {
    const s = this.requireSession();
    const body = {
      username,
      password: this.encrypt(password),
      hwid: hwid ?? (await this.getHwid()),
    };
    const data = await this.signedRequest("/login", body, s);
    const token: string = data.token;
    if (!token) throw new ToolkitError(ToolkitErrorCode.InvalidCredentials, "no token in response");

    const claims = this.verifyToken(token);
    this.userSession = { token, claims };
    return this.userSession;
  }

  // ── 5) Check ────────────────────────────────────────────────────────────--

  /**
   * Re-validate the active session against the server (signature + exp +
   * server-side revocation). Call periodically. Re-verifies the cached token
   * offline first, then asks the server to confirm it's not revoked.
   */
  async check(): Promise<boolean> {
    const s = this.requireSession();
    const us = this.requireUserSession();
    // Offline re-verify first; catches local tampering / expiry cheaply.
    this.verifyToken(us.token);
    await this.signedRequest("/check", { token: us.token }, s);
    return true;
  }

  // ── 6) Other authenticated calls ──────────────────────────────────────────

  /** Keep the session alive server-side (`last_heartbeat`, concurrency policy). */
  async heartbeat(): Promise<void> {
    const s = this.requireSession();
    const us = this.requireUserSession();
    await this.signedRequest("/heartbeat", { token: us.token }, s);
  }

  /** Redeem/upgrade a license key onto the logged-in user (extend / level up). */
  async license(key: string): Promise<void> {
    const s = this.requireSession();
    const us = this.requireUserSession();
    await this.signedRequest(
      "/license",
      { token: us.token, license_key: this.encrypt(key) },
      s
    );
  }

  /** Reset this machine's HWID binding (decrements remaining resets). */
  async resetHwid(hwid?: string): Promise<void> {
    const s = this.requireSession();
    const us = this.requireUserSession();
    await this.signedRequest(
      "/hwid/reset",
      { token: us.token, hwid: hwid ?? (await this.getHwid()) },
      s
    );
  }

  /** Push a custom event into the server audit log. */
  async log(event: string, details?: Record<string, unknown>): Promise<void> {
    const s = this.requireSession();
    const body: Record<string, unknown> = { event, details: details ?? {} };
    if (this.userSession) body.token = this.userSession.token;
    await this.signedRequest("/log", body, s);
  }

  // ── 7) HWID ───────────────────────────────────────────────────────────────

  /**
   * Derive a stable per-machine fingerprint (machine GUID / MAC, SHA-256), or
   * return the constructor override if one was given. Best-effort and
   * OS-dependent; the browser falls back to a persisted random id. See
   * {@link getHwid} in `./hwid`.
   */
  async getHwid(): Promise<string> {
    if (this.hwidOverride) return this.hwidOverride;
    return deriveHwid();
  }

  // ── 2) Signed-request helper + crypto helpers ─────────────────────────────

  /**
   * AES-256-GCM encrypt a UTF-8 string with the session AES subkey and a fresh
   * random 96-bit IV. Returns base64(iv || ciphertext || tag).
   */
  encrypt(plaintext: string): string {
    const s = this.requireSession();
    const iv = randomBytes(12);
    const { ciphertext, tag } = aesGcmEncryptSync(s.aesKey, iv, utf8ToBytes(plaintext));
    return b64encode(concatBytes(iv, ciphertext, tag));
  }

  /**
   * Reverse of {@link encrypt}: base64(iv || ciphertext || tag) → UTF-8 string.
   * Verifies the GCM tag and throws if authentication fails.
   */
  async decrypt(payloadB64: string): Promise<string> {
    const s = this.requireSession();
    const raw = b64decode(payloadB64);
    const iv = raw.slice(0, 12);
    const tag = raw.slice(raw.length - 16);
    const ciphertext = raw.slice(12, raw.length - 16);
    try {
      const plain = await aesGcmDecrypt(s.aesKey, iv, ciphertext, tag);
      return new TextDecoder().decode(plain);
    } catch {
      throw new ToolkitError(ToolkitErrorCode.InvalidSignature, "AES-GCM authentication failed");
    }
  }

  /**
   * Build, sign, send a request, then decrypt + parse the response.
   *
   * Canonical message =
   *   app_id "." handshake_id "." nonce "." timestamp "." rawJsonBody
   * signature = HMAC-SHA256(hmacKey, canonical) hex.
   */
  private async signedRequest(
    path: string,
    bodyObj: Record<string, unknown>,
    s: Session
  ): Promise<any> {
    const rawJsonBody = JSON.stringify(bodyObj);
    const nonce = bytesToHex(randomBytes(16));
    const timestamp = Math.floor(Date.now() / 1000).toString();

    const canonical = `${this.appId}.${s.handshakeId}.${nonce}.${timestamp}.${rawJsonBody}`;
    const signature = bytesToHex(hmac(sha256, s.hmacKey, utf8ToBytes(canonical)));

    const res = await this.fetchImpl(`${this.baseUrl}${path}`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-App-Id": this.appId,
        "X-Handshake-Id": s.handshakeId,
        "X-Nonce": nonce,
        "X-Timestamp": timestamp,
        "X-Signature": signature,
      },
      body: rawJsonBody,
    });

    return this.readEncryptedResponse(res);
  }

  // ── Response handling ──────────────────────────────────────────────────────

  /**
   * Read an encrypted response body. The server returns
   * `{ "data": "<base64(iv||ct||tag)>" }` (or a bare base64 string); decrypt
   * with the AES subkey and JSON-parse the plaintext. Maps server/HTTP errors
   * to {@link ToolkitError}.
   */
  private async readEncryptedResponse(res: Response): Promise<any> {
    let envelope: any;
    try {
      envelope = await res.json();
    } catch {
      throw this.errorFromStatus(res.status, undefined);
    }

    if (!res.ok) {
      throw this.errorFromStatus(res.status, envelope?.error ?? envelope?.code);
    }

    const payloadB64: string | undefined =
      typeof envelope === "string" ? envelope : envelope?.data;
    if (!payloadB64) {
      // Some endpoints may legitimately return a plain JSON ack.
      return envelope;
    }
    const plaintext = await this.decrypt(payloadB64);
    try {
      return JSON.parse(plaintext);
    } catch {
      return plaintext;
    }
  }

  /** Read a plain (un-encrypted) JSON response — used only by `/init`. */
  private async readJson(res: Response): Promise<any> {
    let body: any;
    try {
      body = await res.json();
    } catch {
      throw this.errorFromStatus(res.status, undefined);
    }
    if (!res.ok) throw this.errorFromStatus(res.status, body?.error ?? body?.code);
    return body;
  }

  // ── PASETO ──────────────────────────────────────────────────────────────--

  /** Verify a PASETO v4.public token offline; throws on failure or expiry. */
  private verifyToken(token: string): PasetoClaims {
    const s = this.requireSession();
    // Prefer the embedded key; fall back to the one echoed by /init.
    const pubB64 = this.appPublicKeyB64 || s.appEd25519PublicKeyB64;
    let claims: PasetoClaims;
    try {
      claims = verifyPasetoV4Public(token, b64decode(pubB64), ed25519);
    } catch {
      throw new ToolkitError(ToolkitErrorCode.InvalidSignature, "PASETO signature invalid");
    }
    if (this.isTokenExpired(claims)) {
      throw new ToolkitError(ToolkitErrorCode.Expired, "session token expired");
    }
    return claims;
  }

  private isTokenExpired(claims: PasetoClaims): boolean {
    if (!claims.exp) return false;
    const exp = Date.parse(claims.exp);
    return Number.isFinite(exp) && exp <= Date.now();
  }

  // ── Guards & error mapping ─────────────────────────────────────────────────

  private requireSession(): Session {
    if (!this.session)
      throw new ToolkitError(ToolkitErrorCode.InvalidSignature, "call init() before this method");
    return this.session;
  }

  private requireUserSession(): ToolkitUserSession {
    if (!this.userSession)
      throw new ToolkitError(ToolkitErrorCode.InvalidCredentials, "not logged in — call login()");
    return this.userSession;
  }

  /** Map an opaque server error code / HTTP status to a {@link ToolkitError}. */
  private errorFromStatus(status: number, code: unknown): ToolkitError {
    if (typeof code === "string" && code in ToolkitErrorCodeSet) {
      return new ToolkitError(code as ToolkitErrorCode, code);
    }
    switch (status) {
      case 401:
        return new ToolkitError(ToolkitErrorCode.InvalidCredentials, "unauthorized");
      case 403:
        return new ToolkitError(ToolkitErrorCode.Banned, "forbidden");
      case 409:
        return new ToolkitError(ToolkitErrorCode.HwidMismatch, "conflict");
      case 410:
        return new ToolkitError(ToolkitErrorCode.Expired, "expired");
      case 429:
        return new ToolkitError(ToolkitErrorCode.RateLimited, "rate limited");
      default:
        return new ToolkitError(ToolkitErrorCode.InvalidSignature, `request failed (${status})`);
    }
  }
}

/** Set of valid error codes for O(1) membership tests during error mapping. */
const ToolkitErrorCodeSet: Record<string, true> = Object.values(ToolkitErrorCode).reduce(
  (acc, v) => {
    acc[v] = true;
    return acc;
  },
  {} as Record<string, true>
);

/**
 * Synchronous AES-GCM encrypt used by {@link ToolkitClient.encrypt}. WebCrypto's
 * AES-GCM is async-only, so the sync request-building path goes through
 * @noble/ciphers; decryption uses the async WebCrypto path.
 */
function aesGcmEncryptSync(
  key: Uint8Array,
  iv: Uint8Array,
  plaintext: Uint8Array
): { ciphertext: Uint8Array; tag: Uint8Array } {
  return aesGcmEncrypt(key, iv, plaintext);
}
