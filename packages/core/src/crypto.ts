import { bytesToHex, hexToBytes } from "@noble/hashes/utils";
import { fromB64, randomHex, sha256Hex, toB64, utf8 } from "./util.js";

const subtle: SubtleCrypto = globalThis.crypto.subtle;

/**
 * AES-256-GCM data keys, one per stored item. Crypto-shredding = deleting
 * the key. Every ciphertext copy anywhere (store, export, log payload)
 * becomes unreadable noise from that moment on.
 *
 * Keys are held as non-extractable CryptoKey objects inside a true
 * `#private` map: raw key material is not readable as a JS property.
 * Vault-backed hosts that must persist keys pass `{ extractable: true }`
 * explicitly (weaker: raw export is then possible for wrapping) — see
 * serialize()/fromSerialized() below, which exist only for vault export.
 * JS heap copies of previously-imported material cannot be zeroized;
 * that residual is documented in docs/threat-model.md.
 */
export class KeyStore {
  #keys = new Map<string, CryptoKey>(); // keyId -> AES-GCM CryptoKey
  #destroyed = new Set<string>();
  #extractable: boolean;

  constructor(opts: { extractable?: boolean } = {}) {
    this.#extractable = opts.extractable ?? false;
  }

  async createKey(): Promise<string> {
    const keyId = randomHex(16);
    const key = await subtle.generateKey({ name: "AES-GCM", length: 256 }, this.#extractable, ["encrypt", "decrypt"]);
    this.#keys.set(keyId, key);
    return keyId;
  }

  has(keyId: string): boolean { return this.#keys.has(keyId); }

  /** Irreversibly destroy a key. Returns false if it was already gone. */
  destroy(keyId: string): boolean {
    const had = this.#keys.delete(keyId);
    if (had) this.#destroyed.add(keyId);
    return had;
  }

  private async importRawKey(keyId: string, rawB64: string): Promise<void> {
    const key = await subtle.importKey(
      "raw", fromB64(rawB64) as BufferSource, { name: "AES-GCM" }, this.#extractable, ["encrypt", "decrypt"],
    );
    this.#keys.set(keyId, key);
  }

  /** Vault export only: requires this keystore to have been created extractable. */
  async serialize(): Promise<{ keys: [string, string][]; destroyed: string[] }> {
    const keys: [string, string][] = [];
    for (const [keyId, key] of this.#keys) {
      const raw = await subtle.exportKey("raw", key); // throws if non-extractable — fail loudly
      keys.push([keyId, toB64(new Uint8Array(raw))]);
    }
    return { keys, destroyed: [...this.#destroyed] };
  }

  static async fromSerialized(data: { keys: [string, string][]; destroyed: string[] }): Promise<KeyStore> {
    const ks = new KeyStore({ extractable: true });
    for (const [keyId, rawB64] of data.keys) await ks.importRawKey(keyId, rawB64);
    for (const keyId of data.destroyed) ks.#destroyed.add(keyId);
    return ks;
  }

  private getKey(keyId: string): CryptoKey {
    const key = this.#keys.get(keyId);
    if (!key) throw new Error(`key ${keyId.slice(0, 8)}… is gone (shredded)`);
    return key;
  }

  async encrypt(keyId: string, plaintext: string, aad: string): Promise<{ iv: string; ciphertext: string }> {
    const key = this.getKey(keyId);
    const iv = new Uint8Array(12);
    globalThis.crypto.getRandomValues(iv);
    const ct = await subtle.encrypt(
      { name: "AES-GCM", iv: iv as BufferSource, additionalData: utf8(aad) as BufferSource },
      key,
      utf8(plaintext) as BufferSource,
    );
    return { iv: toB64(iv), ciphertext: toB64(new Uint8Array(ct)) };
  }

  async decrypt(keyId: string, ivB64: string, ciphertextB64: string, aad: string): Promise<string> {
    const key = this.getKey(keyId);
    const pt = await subtle.decrypt(
      { name: "AES-GCM", iv: fromB64(ivB64) as BufferSource, additionalData: utf8(aad) as BufferSource },
      key,
      fromB64(ciphertextB64) as BufferSource,
    );
    return new TextDecoder().decode(pt);
  }

  /** HMAC-SHA-256 with a hex key (used for tombstone commitments). */
  static async hmacHex(keyHex: string, message: string): Promise<string> {
    const key = await subtle.importKey("raw", hexToBytes(keyHex) as BufferSource, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    const sig = await subtle.sign("HMAC", key, utf8(message) as BufferSource);
    return bytesToHex(new Uint8Array(sig));
  }
}

export const hashKeyId = (keyId: string): string => sha256Hex(`key:${keyId}`);

/* ------------------------------------------------------------------ */
/* Vault: passphrase-encrypted session persistence                     */
/* ------------------------------------------------------------------ */

export interface VaultBlob {
  format: "forgetproxy-vault/v1";
  kdf: "PBKDF2-SHA256";
  iterations: number;
  salt: string; // b64
  iv: string; // b64
  ciphertext: string; // b64
}

const VAULT_ITERATIONS = 200_000;

async function deriveVaultKey(passphrase: string, salt: Uint8Array, iterations: number): Promise<CryptoKey> {
  const base = await subtle.importKey("raw", utf8(passphrase) as BufferSource, "PBKDF2", false, ["deriveKey"]);
  return subtle.deriveKey(
    { name: "PBKDF2", salt: salt as BufferSource, iterations, hash: "SHA-256" },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

/** Encrypt a JSON string under a passphrase (PBKDF2 + AES-256-GCM). */
export async function encryptVault(passphrase: string, plaintextJson: string): Promise<VaultBlob> {
  if (!passphrase) throw new Error("vault passphrase must not be empty");
  const salt = new Uint8Array(16);
  globalThis.crypto.getRandomValues(salt);
  const iv = new Uint8Array(12);
  globalThis.crypto.getRandomValues(iv);
  const key = await deriveVaultKey(passphrase, salt, VAULT_ITERATIONS);
  const ct = await subtle.encrypt(
    { name: "AES-GCM", iv: iv as BufferSource },
    key,
    utf8(plaintextJson) as BufferSource,
  );
  return {
    format: "forgetproxy-vault/v1",
    kdf: "PBKDF2-SHA256",
    iterations: VAULT_ITERATIONS,
    salt: toB64(salt),
    iv: toB64(iv),
    ciphertext: toB64(new Uint8Array(ct)),
  };
}

/** Decrypt a vault blob. Throws on wrong passphrase or tampered data (GCM). */
export async function decryptVault(passphrase: string, blob: VaultBlob | string): Promise<string> {
  const parsed: VaultBlob = typeof blob === "string" ? (JSON.parse(blob) as VaultBlob) : blob;
  if (parsed.format !== "forgetproxy-vault/v1" || parsed.kdf !== "PBKDF2-SHA256") {
    throw new Error("not a forgetproxy-vault/v1 blob");
  }
  const key = await deriveVaultKey(passphrase, fromB64(parsed.salt), parsed.iterations);
  const pt = await subtle.decrypt(
    { name: "AES-GCM", iv: fromB64(parsed.iv) as BufferSource },
    key,
    fromB64(parsed.ciphertext) as BufferSource,
  );
  return new TextDecoder().decode(pt);
}
