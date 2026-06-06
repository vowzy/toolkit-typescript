/**
 * Quickstart: init -> register/login -> check -> heartbeat.
 *
 * Embed your app_id, the app's Ed25519 PUBLIC key (base64), and optionally a
 * custom base URL. NO secret is ever embedded.
 *
 * Run (after `npm run build` in the SDK root, or via tsx):
 *   node --experimental-strip-types examples/quickstart.ts   # Node 22+
 *   npx tsx examples/quickstart.ts
 */

import { ToolkitClient, ToolkitError } from "../src/index.js";

const APP_ID = process.env.TOOLKIT_APP_ID ?? "your-app-id";
const APP_PUBLIC_KEY_B64 = process.env.TOOLKIT_APP_PUBKEY ?? "BASE64_ED25519_PUBLIC_KEY";

async function main() {
  const client = new ToolkitClient(APP_ID, APP_PUBLIC_KEY_B64 /*, "https://toolkits.info/api/v2" */);

  // 1) Handshake: ephemeral X25519 ECDH + HKDF-derived subkeys.
  await client.init();

  // 2) Authenticate an existing end-user (or call client.register(...) first).
  await client.login("alice", "correct horse battery staple");
  console.log("logged in as:", client.currentUser?.sub);

  // 3) Re-validate the session periodically (sig + exp + server revocation).
  await client.check();

  // 4) Keep the session alive while the app runs.
  await client.heartbeat();
}

main().catch((err) => {
  if (err instanceof ToolkitError) {
    console.error(`Toolkit error [${err.code}]:`, err.message);
  } else {
    console.error(err);
  }
  process.exit(1);
});
