import { SparseMerkleTree } from "./merkle.js";
import { signCanonical, verifyCanonical, type KeyPair } from "./sign.js";
import { nowIso, sha256Canonical } from "./util.js";

export interface LogEvent {
  seq: number;
  type: string;
  at: string;
  payloadHash: string;
  prevHash: string;
  hash: string;
}

export interface SignedRoot {
  seq: number;
  root: string;
  at: string;
  prevCheckpoint: string;
  signature: string;
}

/**
 * Tamper-evident transparency log (Certificate-Transparency-shaped):
 * an append-only, hash-chained event list. After every event the current
 * sparse-Merkle root is signed (Ed25519) and chained to the previous
 * signature, so history cannot be rewritten without detection.
 * Event payloads are hashed — plaintext never enters the log.
 */
export class TransparencyLog {
  events: LogEvent[] = [];
  checkpoints: SignedRoot[] = [];
  tree = new SparseMerkleTree();

  constructor(private signer: KeyPair) {
    this.record("genesis", { format: "forgetproxy-log/v1" });
  }

  get publicKeyHex(): string { return this.signer.publicKeyHex; }

  private lastCheckpointHash(): string {
    const last = this.checkpoints[this.checkpoints.length - 1];
    return last ? sha256Canonical(last) : "genesis";
  }

  record(type: string, payload: unknown): LogEvent {
    const prevHash = this.events.length ? this.events[this.events.length - 1].hash : "genesis";
    const at = nowIso();
    const body = { seq: this.events.length + 1, type, at, payloadHash: sha256Canonical(payload), prevHash };
    const event: LogEvent = { ...body, hash: sha256Canonical(body) };
    this.events.push(event);
    const cpBody = { seq: event.seq, root: this.tree.root(), at, prevCheckpoint: this.lastCheckpointHash() };
    this.checkpoints.push({ ...cpBody, signature: signCanonical(cpBody, this.signer.privateKeyHex) });
    return event;
  }

  signedRoot(): SignedRoot {
    return this.checkpoints[this.checkpoints.length - 1];
  }

  get headHash(): string {
    return this.events.length ? this.events[this.events.length - 1].hash : "genesis";
  }

  verifyChain(publicKeyHex = this.signer.publicKeyHex): boolean {
    let prev = "genesis";
    for (const e of this.events) {
      if (e.prevHash !== prev) return false;
      const { hash, ...body } = e;
      if (sha256Canonical(body) !== hash) return false;
      prev = hash;
    }
    let prevCp = "genesis";
    for (const cp of this.checkpoints) {
      const { signature, ...body } = cp;
      if (body.prevCheckpoint !== prevCp) return false;
      if (!verifyCanonical(body, signature, publicKeyHex)) return false;
      prevCp = sha256Canonical(cp);
    }
    return true;
  }
}
