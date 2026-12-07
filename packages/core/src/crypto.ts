import { bytesToHex, hexToBytes } from "@noble/hashes/utils";
import { fromB64, randomHex, sha256Hex, toB64, utf8 } from "./util.js";

const subtle: SubtleCrypto = globalThis.crypto.subtle;

/**
 * AES-256-GCM data keys, one per stored item. Crypto-shredding = deleting
 * the key. Every ciphertext copy anywhere (store, export, log payload)
 * becomes unreadable noise from that moment on.
 *
 * In a deployment the keystore is itself encrypted under a master key;
 * here keys live in memory / localStorage (demo) — see docs/technical.md.
 */
export class KeyStore {
  private keys = new Map<string, string>(); // keyId -> raw key b64
  destroyed = new Set<string>();

  async createKey(): Promise<string> {
    const keyId = randomHex(16);
    const raw = new Uint8Array(32);
    globalThis.crypto.getRandomValues(raw);
    this.keys.set(keyId, toB64(raw));
    return keyId;
  }

  has(keyId: string): boolean { return this.keys.has(keyId); }

  /** Irreversibly destroy a key. Returns false if it was already gone. */
  destroy(keyId: string): boolean {
    const had = this.keys.delete(keyId);
    if (had) this.destroyed.add(keyId);
    return had;
  }

  private async importKey(keyId: string): Promise<CryptoKey> {
    const raw = this.keys.get(keyId);
    if (!raw) throw new Error(`key ${keyId.slice(0, 8)}… is gone (shredded)`);
    return subtle.importKey("raw", fromB64(raw) as BufferSource, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
  }

  async encrypt(keyId: string, plaintext: string, aad: string): Promise<{ iv: string; ciphertext: string }> {
    const key = await this.importKey(keyId);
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
    const key = await this.importKey(keyId);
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
