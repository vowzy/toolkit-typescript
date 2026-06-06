/**
 * Uniform error surface for the Toolkit SDK. The server returns opaque, uniform
 * errors (no user-enumeration leak), so the client collapses everything into a
 * single {@link ToolkitError} carrying a {@link ToolkitErrorCode}. Any
 * signature / nonce / decrypt / verification failure raises one of these.
 */

export enum ToolkitErrorCode {
  /** Wrong username/password, or no/invalid token where one was required. */
  InvalidCredentials = "invalid_credentials",
  /** Submitted HWID does not match the bound HWID for this user. */
  HwidMismatch = "hwid_mismatch",
  /** User (or app) is banned. */
  Banned = "banned",
  /** License/session expired, or token `exp` passed. */
  Expired = "expired",
  /** Per-IP / per-app rate limit tripped. */
  RateLimited = "rate_limited",
  /** HMAC request signature or PASETO/GCM verification failed. */
  InvalidSignature = "invalid_signature",
  /** Nonce reuse or stale timestamp detected by the server. */
  ReplayDetected = "replay_detected",
}

/** Single error type thrown by every SDK method. */
export class ToolkitError extends Error {
  readonly code: ToolkitErrorCode;

  constructor(code: ToolkitErrorCode, message?: string) {
    super(message ?? code);
    this.name = "ToolkitError";
    this.code = code;
    // Restore prototype chain for instanceof across transpile targets.
    Object.setPrototypeOf(this, ToolkitError.prototype);
  }
}
