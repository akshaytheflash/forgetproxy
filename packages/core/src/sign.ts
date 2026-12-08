import * as ed from "@noble/ed25519";
import { sha512 } from "@noble/hashes/sha512";
import { bytesToHex, hexToBytes, concatBytes } from "@noble/hashes/utils";
import { canonical, sha256Canonical, utf8 } from "./util.js";

// noble-ed25519 v2 requires wiring a synchronous SHA-512 (works Node + browser).
ed.etc.sha512Sync = (...m: Uint8Array[]) => sha512(concatBytes(...m));

/** Legacy plain keypair shape (kept for compatibility with older callers). */
export interface KeyPair { privateKeyHex: string; publicKeyHex: string }

/**
 * Encapsulated signer: the private key lives in a true ECMAScript `#private`
 * field and is not readable as a property. The only way to get it out is the
 * explicitly-named `exportPrivateKeyHex()`, intended solely for vault
 * export/migration by the owning host — never for routine signing.
 */
export class Signer {
  #privateKeyHex: string;
  readonly publicKeyHex: string;

  constructor(privateKeyHex?: string) {
    if (privateKeyHex !== undefined) {
      if (!/^[0-9a-f]{64}$/i.test(privateKeyHex)) throw new Error("signer private key must be 32 bytes hex");
      this.#privateKeyHex = privateKeyHex.toLowerCase();
    } else {
      this.#privateKeyHex = bytesToHex(ed.utils.randomPrivateKey());
    }
    this.publicKeyHex = bytesToHex(ed.getPublicKey(hexToBytes(this.#privateKeyHex)));
  }

  static fromPrivateKeyHex(privateKeyHex: string): Signer { return new Signer(privateKeyHex); }

  sign(value: unknown): string {
    const sig = ed.sign(utf8(canonical(value)), hexToBytes(this.#privateKeyHex));
    return bytesToHex(sig);
  }

  /** Vault/migration only. Routine code must use sign(). */
  exportPrivateKeyHex(): string { return this.#privateKeyHex; }
}

export function generateKeyPair(): KeyPair {
  const signer = new Signer();
  return { privateKeyHex: signer.exportPrivateKeyHex(), publicKeyHex: signer.publicKeyHex };
}

export function signerFromKeyPair(kp: KeyPair): Signer { return new Signer(kp.privateKeyHex); }

export function signCanonical(value: unknown, privateKeyHex: string): string {
  const sig = ed.sign(utf8(canonical(value)), hexToBytes(privateKeyHex));
  return bytesToHex(sig);
}

export function verifyCanonical(value: unknown, signatureHex: string, publicKeyHex: string): boolean {
  try {
    return ed.verify(hexToBytes(signatureHex), utf8(canonical(value)), hexToBytes(publicKeyHex));
  } catch {
    return false;
  }
}

export { sha256Canonical };
