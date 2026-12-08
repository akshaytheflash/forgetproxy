import { bytesToHex } from "@noble/hashes/utils";
import type { TransparencyLog } from "./log.js";
import { Signer } from "./sign.js";
import { normalizeAlnum, sha256Hex, toB64, utf8 } from "./util.js";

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

/** Secrets shorter than this normalized length are not watchable (false-positive flood). */
export const GATE_MIN_SECRET_LEN = 4;

interface WatchEntry {
  variants: string[];        // raw, lower-case, normalized
  encodedNorms: string[];    // normalized base64 / hex / reversed / leet forms
}

export interface GateWatchExport { norm: string; variants: string[]; encodedNorms: string[] }

const LEET_TO_DIGIT: Record<string, string> = { a: "4", b: "8", e: "3", i: "1", l: "1", o: "0", s: "5", t: "7" };
const leetOf = (norm: string): string => [...norm].map((c) => LEET_TO_DIGIT[c] ?? c).join("");

function encodedForms(raw: string, norm: string): string[] {
  const forms = new Set<string>();
  const add = (s: string) => { const n = normalizeAlnum(s); if (n.length >= GATE_MIN_SECRET_LEN) forms.add(n); };
  add(toB64(utf8(raw)));                              // base64
  add(toB64(utf8(raw.toLowerCase())));                // base64 (lower)
  add(bytesToHex(utf8(raw)));                         // hex
  add(norm.split("").reverse().join(""));            // reversed
  add(leetOf(norm));                                  // leetspeak
  return [...forms];
}

/**
 * The outbound gate — the single choke point every model request passes
 * through. It scans the exact text about to be sent (exact, normalized,
 * and encoded-variant matching: base64/hex/reversed/leet) and, only after
 * the transport actually succeeds, logs a signed attestation
 * {requestHash, scan, seq} into the transparency log.
 * A leaking request never reaches the transport.
 *
 * Registered secret strings live only in this object's volatile memory —
 * never in the store, the log, or any export (vault export is the sole,
 * encrypted exception). Registration happens at forget time. Secrets with
 * normalized length < GATE_MIN_SECRET_LEN are refused: watching "sk" or
 * "red" would substring-block innocent words like "task"/"retired".
 */
export class OutboundGate {
  #watch = new Map<string, WatchEntry>();
  attestations: OutboundAttestation[] = [];

  constructor(
    private log: TransparencyLog,
    private signer: Signer,
  ) {}

  registerSecret(raw: string): void {
    const norm = normalizeAlnum(raw);
    if (norm.length < GATE_MIN_SECRET_LEN) return;
    const variants = [...new Set([raw, raw.toLowerCase(), norm])];
    this.#watch.set(norm, { variants, encodedNorms: encodedForms(raw, norm) });
  }

  /** Forget = tombstone watch: keep scanning, but the entry is now only a guard. */
  tombstoneSecret(raw: string): void { this.registerSecret(raw); }

  /** Internal: normalized secret values currently watched (vault export only). */
  watchedNorms(): string[] { return [...this.#watch.keys()]; }

  /** Internal: full watch state for encrypted vault export/import only. */
  exportWatch(): GateWatchExport[] {
    return [...this.#watch.entries()].map(([norm, e]) => ({ norm, variants: e.variants, encodedNorms: e.encodedNorms }));
  }

  importWatch(entries: GateWatchExport[]): void {
    for (const e of entries) this.#watch.set(e.norm, { variants: e.variants, encodedNorms: e.encodedNorms });
  }

  get publicKeyHex(): string { return this.signer.publicKeyHex; }

  scan(text: string): { clean: boolean; matchedVariantHashes: string[] } {
    const lowered = text.toLowerCase();
    const squashed = normalizeAlnum(text);
    // Decode leetspeak digits in the candidate back to letters, so partial
    // substitutions ("Ch1tr4n5h", "ch17r4nsh") also match the plain secret.
    const DIGIT_TO_LEET: Record<string, string> = { "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b" };
    const decoded = [...squashed].map((c) => DIGIT_TO_LEET[c] ?? c).join("");
    const matched: string[] = [];
    for (const [norm, entry] of this.#watch) {
      let hit: string | null = null;
      for (const v of entry.variants) {
        if (v.length >= 2 && lowered.includes(v.toLowerCase())) { hit = v; break; }
      }
      if (!hit && squashed.includes(norm)) hit = norm;
      if (!hit && decoded.includes(norm)) hit = norm;
      if (!hit) {
        for (const enc of entry.encodedNorms) {
          if (squashed.includes(enc)) { hit = enc; break; }
        }
      }
      if (hit) matched.push(sha256Hex(hit));
    }
    return { clean: matched.length === 0, matchedVariantHashes: matched };
  }

  /**
   * Send `requestText` through transport iff it scans clean.
   * The signed attestation is recorded only after the transport succeeds,
   * so it attests a request that actually left — not mere intent.
   */
  async send<T>(requestText: string, transport: (text: string) => Promise<T>): Promise<{ result: T; attestation: OutboundAttestation }> {
    const requestHash = sha256Hex(requestText);
    const verdict = this.scan(requestText);
    if (!verdict.clean) {
      this.log.record("gate-blocked", { requestHash, matched: verdict.matchedVariantHashes });
      throw new GateBlockedError(verdict.matchedVariantHashes);
    }
    const result = await transport(requestText);
    const event = this.log.record("request", { requestHash, scan: "clean" });
    const body = { requestHash, scan: "clean" as const, at: event.at, seq: event.seq };
    const attestation: OutboundAttestation = { ...body, signature: this.signer.sign(body) };
    this.attestations.push(attestation);
    return { result, attestation };
  }
}
