/**
 * Stable per-machine hardware fingerprint (HWID): a SHA-256 hex digest of an
 * OS-stable identifier. Callers can override it (constructor `hwid` option or
 * per-call argument) for a better source or test determinism. Only the digest
 * is returned, never the raw serial/GUID/MAC.
 *
 * Sources by platform (best-effort, first available wins):
 *   - Node / Windows : MachineGuid (registry) → fallback primary MAC
 *   - Node / macOS   : IOPlatformUUID (ioreg)  → fallback primary MAC
 *   - Node / Linux   : /etc/machine-id          → fallback primary MAC
 *   - Browser        : persisted random id in localStorage
 */

import { sha256 } from "@noble/hashes/sha256";
import { bytesToHex, randomBytes, utf8ToBytes } from "./encoding.js";

const STORAGE_KEY = "toolkit.hwid";

function isNode(): boolean {
  return (
    typeof process !== "undefined" &&
    !!(process as any).versions &&
    !!(process as any).versions.node
  );
}

/** Derive (and cache, in the browser) a stable SHA-256 HWID hex string. */
export async function getHwid(): Promise<string> {
  const raw = isNode() ? await nodeMachineId() : browserMachineId();
  return bytesToHex(sha256(utf8ToBytes(`toolkit-hwid:${raw}`)));
}

// ── Node ────────────────────────────────────────────────────────────────────

async function nodeMachineId(): Promise<string> {
  // Dynamic imports so the module stays browser-safe (no static `os`/`child_process`).
  const os = await import("node:os");
  const platform = os.platform();

  const id = await tryStableId(platform).catch(() => undefined);
  if (id) return `${platform}:${id}`;

  // Fallback: first non-internal MAC address.
  const mac = primaryMac(os.networkInterfaces());
  return `${platform}:mac:${mac ?? os.hostname()}`;
}

async function tryStableId(platform: string): Promise<string | undefined> {
  const { execFileSync } = await import("node:child_process");
  const run = (cmd: string, args: string[]) =>
    execFileSync(cmd, args, { encoding: "utf8", timeout: 4000 });

  try {
    if (platform === "win32") {
      // Windows MachineGuid lives in the registry.
      const out = run("reg", [
        "query",
        "HKLM\\SOFTWARE\\Microsoft\\Cryptography",
        "/v",
        "MachineGuid",
      ]);
      const m = out.match(/MachineGuid\s+REG_SZ\s+([0-9a-fA-F-]+)/);
      return m?.[1];
    }
    if (platform === "darwin") {
      const out = run("ioreg", ["-rd1", "-c", "IOPlatformExpertDevice"]);
      const m = out.match(/"IOPlatformUUID"\s*=\s*"([^"]+)"/);
      return m?.[1];
    }
    // Linux / others: machine-id.
    const fs = await import("node:fs");
    for (const p of ["/etc/machine-id", "/var/lib/dbus/machine-id"]) {
      try {
        const v = fs.readFileSync(p, "utf8").trim();
        if (v) return v;
      } catch {
        /* try next */
      }
    }
  } catch {
    /* fall through to MAC fallback */
  }
  return undefined;
}

function primaryMac(
  ifaces: Record<string, Array<{ mac: string; internal: boolean }> | undefined>
): string | undefined {
  for (const name of Object.keys(ifaces)) {
    for (const i of ifaces[name] ?? []) {
      if (!i.internal && i.mac && i.mac !== "00:00:00:00:00:00") return i.mac;
    }
  }
  return undefined;
}

// ── Browser ───────────────────────────────────────────────────────────────--

function browserMachineId(): string {
  try {
    const ls = (globalThis as any).localStorage as Storage | undefined;
    if (ls) {
      const existing = ls.getItem(STORAGE_KEY);
      if (existing) return existing;
      const fresh = bytesToHex(randomBytes(16));
      ls.setItem(STORAGE_KEY, fresh);
      return fresh;
    }
  } catch {
    /* localStorage blocked (private mode / SSR) — fall through */
  }
  // Ephemeral fallback: a per-process random id (not stable across reloads).
  return bytesToHex(randomBytes(16));
}
