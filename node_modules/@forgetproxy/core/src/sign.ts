import * as ed from "@noble/ed25519";
import { sha512 } from "@noble/hashes/sha512";
import { bytesToHex, hexToBytes, concatBytes } from "@noble/hashes/utils";
import { canonical, sha256Canonical, utf8 } from "./util.js";

// noble-ed25519 v2 requires wiring a synchronous SHA-512 (works Node + browser).
ed.etc.sha512Sync = (...m: Uint8Array[]) => sha512(concatBytes(...m));

export interface KeyPair { privateKeyHex: string; publicKeyHex: string }

export function generateKeyPair(): KeyPair {
  const privateKey = ed.utils.randomPrivateKey();
  return { privateKeyHex: bytesToHex(privateKey), publicKeyHex: bytesToHex(ed.getPublicKey(privateKey)) };
}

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
