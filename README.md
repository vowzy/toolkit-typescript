# Toolkit SDK — TypeScript (Node 18+ / browser)

Client SDK for **Toolkit**, a self-hosted auth & licensing platform. It
authenticates your software's end-users and validates license keys against the
Toolkit API, implementing the full wire protocol (X25519 ECDH handshake → HKDF
subkeys → per-request HMAC + anti-replay → AES-256-GCM payloads →
offline-verified PASETO v4.public session tokens).

Isomorphic: runs on **Node 18+** (global `fetch`, WebCrypto) and **modern
browsers**.

---

## What you embed in the client

Only **non-secret** values — safe to ship inside a reverse-engineerable binary:

| Value | Type | Notes |
|---|---|---|
| `appId` | string | Your application id from Toolkit. |
| `appPublicKeyB64` | base64 | The app's **Ed25519 PUBLIC key**. Used to verify session tokens offline. |
| `baseUrl` | string | Defaults to `https://toolkits.info/api/v2`. Configurable. |

**No secret is ever embedded.** The Ed25519 *private* key lives only on the
server and signs session tokens; the X25519 handshake key is *ephemeral* per
session.

---

## Install

```bash
npm install @noble/curves @noble/hashes @noble/ciphers
# (this SDK is consumed as source/local package; copy the `src/` folder or
#  `npm install` it from the workspace)
```

### Crypto dependencies

| Package | Version | Used for |
|---|---|---|
| [`@noble/curves`](https://github.com/paulmillr/noble-curves) | `^1.8.1` | X25519 ECDH (`x25519`), Ed25519 PASETO verify (`ed25519`) |
| [`@noble/hashes`](https://github.com/paulmillr/noble-hashes) | `^1.7.1` | `hkdf` (HKDF-SHA256), `hmac` (HMAC-SHA256), `sha256`, byte utils |
| [`@noble/ciphers`](https://github.com/paulmillr/noble-ciphers) | `^1.2.1` | AES-256-GCM (`gcm`) on the synchronous encrypt path |

WebCrypto `crypto.subtle` (built into Node 18+ and browsers) handles AES-256-GCM
**decrypt**. PASETO v4.public is verified by a small self-contained
implementation in `src/paseto.ts`; the [`paseto`](https://www.npmjs.com/package/paseto)
npm package's `V4.verify` is a drop-in alternative.

Build: `npm run build` (TypeScript `^5.7.3`, emits ESM to `dist/`).

---

## Quickstart (init → login → check)

```ts
import { ToolkitClient, ToolkitError } from "@toolkit/sdk";

const client = new ToolkitClient(
  "your-app-id",
  "BASE64_ED25519_PUBLIC_KEY",            // embedded, non-secret
  "https://toolkits.info/api/v2"          // optional; this is the default
);

await client.init();                       // X25519 ECDH handshake + HKDF subkeys
await client.login("alice", "password");   // returns + offline-verifies a PASETO token
console.log("user:", client.currentUser?.sub);
await client.check();                       // re-validate (sig + exp + server revocation)
// later, periodically:
await client.heartbeat();                   // keep the session alive
```

Catch failures via the single error type:

```ts
try { await client.login(u, p); }
catch (e) {
  if (e instanceof ToolkitError) console.error(e.code); // e.g. "invalid_credentials"
}
```

A runnable version is in [`examples/quickstart.ts`](./examples/quickstart.ts).

---

## API

`new ToolkitClient(appId, appPublicKeyB64, baseUrl?, options?)`
— `options`: `{ hwid?: string; fetch?: typeof fetch }`.

| Method | Endpoint | Description |
|---|---|---|
| `init()` | `POST /init` | Ephemeral X25519 ECDH; derive HMAC + AES subkeys via HKDF-SHA256. Call first. |
| `register(username, password, licenseKey, hwid?)` | `POST /register` | Create end-user from a license key; bind HWID. `password`/`license_key` AES-GCM-encrypted. |
| `login(username, password, hwid?)` | `POST /login` | Returns a PASETO v4.public token; **verified offline** with the app Ed25519 public key; cached. |
| `check()` | `POST /check` | Re-validate session (offline sig+exp, then server-side revocation). High-frequency. |
| `heartbeat()` | `POST /heartbeat` | Keep session alive. |
| `license(key)` | `POST /license` | Redeem/upgrade a key onto the logged-in user. |
| `resetHwid(hwid?)` | `POST /hwid/reset` | Reset HWID binding (decrements remaining resets). |
| `log(event, details?)` | `POST /log` | Push a custom audit event. |
| `getHwid()` | — | Derive a stable per-machine fingerprint (SHA-256). |
| `encrypt(s)` / `decrypt(b64)` | — | AES-256-GCM helpers (`base64(iv‖ciphertext‖tag)`). |

Accessors: `isInitialized`, `isLoggedIn`, `currentSession` (`{ token, claims }`),
`currentUser` (verified PASETO claims).

### Wire protocol (per signed request)

```
canonical = app_id "." handshake_id "." nonce "." timestamp "." rawJsonBody
X-Signature = HMAC-SHA256(hmacKey, canonical)  (hex)
headers: X-App-Id, X-Handshake-Id, X-Nonce, X-Timestamp, X-Signature
```

Sensitive request fields (`password`, `license_key`) and the **whole response
body** are AES-256-GCM with the handshake AES subkey + a fresh random 96-bit IV,
transmitted as `base64(iv ‖ ciphertext ‖ tag)`. The GCM tag is verified on
decrypt and any failure throws.

---

## HWID note

`getHwid()` derives a **stable per-machine fingerprint** and returns its
**SHA-256 hex digest** (the raw identifier is never returned, so the underlying
serial/GUID/MAC does not leak):

- **Windows** — `MachineGuid` (registry) → fallback primary MAC
- **macOS** — `IOPlatformUUID` (`ioreg`) → fallback primary MAC
- **Linux** — `/etc/machine-id` → fallback primary MAC
- **Browser** — a persisted random id in `localStorage` (browsers expose no
  stable hardware id to web pages by design)

It is intentionally simple. **Override it** when you have a better source or need
determinism: pass `{ hwid }` to the constructor, or a `hwid` argument to
`register` / `login` / `resetHwid`.

---

## Error handling

The server returns **opaque, uniform** errors. The SDK collapses everything into
one `ToolkitError` carrying a `ToolkitErrorCode`:

`invalid_credentials` · `hwid_mismatch` · `banned` · `expired` ·
`rate_limited` · `invalid_signature` · `replay_detected`

Every verification failure (bad HMAC, PASETO signature, GCM tag, expired token,
malformed handshake) throws rather than silently continuing.

---

## Protection model

Session authorization is a server-signed PASETO v4.public token that the client
verifies offline with the app's Ed25519 public key, so a cracked or patched
binary can't forge a session: bypassing `login()`/`check()` locally yields no
valid server token and any server-gated feature still fails. The embedded public
key is safe to leak — only the server holds the private key.

Gate on the server, not on client-side obfuscation. This SDK implements none by
design.
