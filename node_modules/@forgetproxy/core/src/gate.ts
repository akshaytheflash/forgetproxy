import type { TransparencyLog } from "./log.js";
import { signCanonical, type KeyPair } from "./sign.js";
import { normalizeAlnum, nowIso, sha256Hex } from "./util.js";

export interface OutboundAttestation {
  requestHash: string;
  scan: "clean";
  at: string;
  seq: number;
  signature: string;
}

export class GateBlockedError extends Error {
  constructor(public matchedVariantHashes: string[]) {
    super("outbound gate blocked a request containing a registered secret");
  }
}

/**
 * The outbound gate — the single choke point every model request passes
 * through. It scans the *exact bytes* about to be sent (exact + normalized
 * matching against registered secret variants) and logs a signed
 * attestation {requestHash, scan, merkleSeq} into the transparency log.
 * A leaking request never goes out.
 *
 * Registered secret strings live only in this object's volatile memory —
 * never in the store, the log, or any export. Registration happens at
 * forget time: the gate then keeps a "tombstone watch" so post-forget
 * traffic can be scanned and attested. (An *active* secret legitimately
 * enters the context while it is alive; the gate's job is to guarantee
 * the forgotten one can never leave again.) See the receipt scope.
 */
export class OutboundGate {
  private watch = new Map<string, string[]>(); // normalized secret -> display variants (memory only)
  attestations: OutboundAttestation[] = [];

  constructor(
    private log: TransparencyLog,
    private signer: KeyPair,
  ) {}

  registerSecret(raw: string): void {
    const norm = normalizeAlnum(raw);
    if (!norm) return;
    const variants = [...new Set([raw, raw.toLowerCase(), norm])];
    this.watch.set(norm, variants);
  }

  /** Forget = tombstone watch: keep scanning, but the entry is now only a guard. */
  tombstoneSecret(raw: string): void { this.registerSecret(raw); }

  get publicKeyHex(): string { return this.signer.publicKeyHex; }

  scan(text: string): { clean: boolean; matchedVariantHashes: string[] } {
    const lowered = text.toLowerCase();
    const squashed = normalizeAlnum(text);
    const matched: string[] = [];
    for (const variants of this.watch.values()) {
      for (const v of variants) {
        if (v.length >= 2 && (lowered.includes(v.toLowerCase()) || squashed.includes(normalizeAlnum(v)))) {
          matched.push(sha256Hex(v));
          break;
        }
      }
    }
    return { clean: matched.length === 0, matchedVariantHashes: matched };
  }

  /**
   * Send `requestText` through transport iff it scans clean.
   * Returns the transport result plus the signed attestation.
   */
  async send<T>(requestText: string, transport: (text: string) => Promise<T>): Promise<{ result: T; attestation: OutboundAttestation }> {
    const requestHash = sha256Hex(requestText);
    const verdict = this.scan(requestText);
    if (!verdict.clean) {
      this.log.record("gate-blocked", { requestHash, matched: verdict.matchedVariantHashes });
      throw new GateBlockedError(verdict.matchedVariantHashes);
    }
    const event = this.log.record("request", { requestHash, scan: "clean" });
    const body = { requestHash, scan: "clean" as const, at: event.at, seq: event.seq };
    const attestation: OutboundAttestation = { ...body, signature: signCanonical(body, this.signer.privateKeyHex) };
    this.attestations.push(attestation);
    const result = await transport(requestText);
    return { result, attestation };
  }
}
