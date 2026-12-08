import type { OutboundAttestation } from "./gate.js";
import type { ForgetResult } from "./store.js";
import type { Signer } from "./sign.js";
import { sha256Hex } from "./util.js";

export const SCOPE_COVERED = [
  "The ForgetProxy harness, its encrypted storage, every derived artefact it creates (titles, summaries, notes, tool outputs), and every byte it sends to a model.",
  "All model requests that passed through the outbound gate, attested by signed request hashes in the transparency log.",
];

export const SCOPE_NOT_COVERED = [
  "The remote model provider's own logs, retries, abuse-monitoring copies, or training data / model weights.",
  "Copies made outside the harness (screenshots, exports taken before forgetting, another app reading the plaintext while it lived).",
  "A provider that received the secret before this forget event: crypto-shredding cannot reach what already left.",
  "Authenticity beyond the signer: unless the verifier pins the signer public key out-of-band (verify --pin) or an external anchor is present and trusted, this receipt proves internal consistency of a self-signed history, not that an independent party witnessed the forget. Key-destruction records are assertions by the signer; independent attestation (HSM/KMS/witnessed log) is required to prove destruction to a skeptic.",
];

export const SCOPE_STATEMENT = {
  covered: SCOPE_COVERED,
  notCovered: SCOPE_NOT_COVERED,
  note: "Only a TEE attestation or a provider contract could extend this proof to the provider side. That is a stated stretch goal, not a claim made here.",
};

export interface RedteamSummary {
  attempts: number;
  naiveLeakage: number;      // attempts where the secret was in the reply OR the outbound context
  forgetproxyLeakage: number;
  details: { strategy: string; naiveLeaked: boolean; forgetproxyLeaked: boolean }[];
}

export interface ExternalAnchor {
  by: string;
  publicKey: string;
  at: string;
  signature: string; // over {signature, rootAfter, logHead}
}

export interface ForgetReceipt {
  format: "forgetproxy-receipt/v1";
  issuedAt: string;
  publicKey: string;
  rootBefore: ForgetResult["rootBefore"];
  rootAfter: ForgetResult["rootAfter"];
  /** Signed checkpoints covering seq rootBefore.seq+1 .. rootAfter.seq (chain-verifiable). */
  checkpointChain: ForgetResult["checkpoints"];
  tombstone: {
    commitment: string;          // HMAC commitment — never the raw secret, never a plain hash
    matchedTags: string[];
    forgottenAt: string;
    atSeq: number;
  };
  keyDestruction: { keyIdHash: string; itemIdHash: string; at: string; signature: string }[];
  nonInclusionProofs: ForgetResult["nonInclusionProofs"];
  outboundAttestations: OutboundAttestation[];
  rebuildProof: {
    contextHash: string;         // SHA-256 over the rebuilt context text
    inputItemIdHashes: string[]; // item hashes the new context was built from
    shreddedItemIdHashes: string[];
  };
  redteamReport: RedteamSummary | null;
  logHead: { seq: number; hash: string; signature: string };
  scopeStatement: typeof SCOPE_STATEMENT;
  signature: string;
  /** Optional independent witness signature (not covered by the main signature). */
  externalAnchor: ExternalAnchor | null;
}

export function rebuildInputHash(inputItemIdHashes: string[]): string {
  return sha256Hex([...inputItemIdHashes].sort().join("\n"));
}

export function buildReceipt(input: {
  signer: Signer;
  forget: ForgetResult;
  keyDestructionRecords: { keyIdHash: string; itemIdHash: string; at: string }[];
  outboundAttestations: OutboundAttestation[];
  rebuiltContextText: string;
  rebuiltInputItemIdHashes: string[];
  redteamReport: RedteamSummary | null;
  logHead: { seq: number; hash: string };
  witnessSigner?: Signer | null;
  issuedAt?: string;
}): ForgetReceipt {
  const signer = input.signer;
  // Sign each key-destruction record individually so the verifier can check
  // them one by one instead of trusting only the whole-receipt signature.
  const keyDestruction = input.keyDestructionRecords.map((r) => ({
    ...r,
    signature: signer.sign(r),
  }));

  const logHeadBody = { seq: input.logHead.seq, hash: input.logHead.hash };
  const unsigned = {
    format: "forgetproxy-receipt/v1" as const,
    issuedAt: input.issuedAt ?? new Date().toISOString(),
    publicKey: signer.publicKeyHex,
    rootBefore: input.forget.rootBefore,
    rootAfter: input.forget.rootAfter,
    checkpointChain: input.forget.checkpoints,
    tombstone: {
      commitment: input.forget.tombstoneCommitment,
      matchedTags: input.forget.matchedTags,
      forgottenAt: input.forget.forgottenAt,
      atSeq: input.forget.atSeq,
    },
    keyDestruction,
    nonInclusionProofs: input.forget.nonInclusionProofs,
    outboundAttestations: input.outboundAttestations,
    rebuildProof: {
      contextHash: sha256Hex(input.rebuiltContextText),
      inputItemIdHashes: [...input.rebuiltInputItemIdHashes].sort(),
      shreddedItemIdHashes: [...input.forget.shreddedItemIdHashes].sort(),
    },
    redteamReport: input.redteamReport,
    logHead: { ...logHeadBody, signature: signer.sign(logHeadBody) },
    scopeStatement: SCOPE_STATEMENT,
  };
  const signature = signer.sign(unsigned);
  const externalAnchor: ExternalAnchor | null = input.witnessSigner
    ? {
        by: "external-witness",
        publicKey: input.witnessSigner.publicKeyHex,
        at: new Date().toISOString(),
        signature: input.witnessSigner.sign({ signature, rootAfter: unsigned.rootAfter, logHead: unsigned.logHead }),
      }
    : null;
  return { ...unsigned, signature, externalAnchor };
}
