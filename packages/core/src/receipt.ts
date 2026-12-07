import type { OutboundAttestation } from "./gate.js";
import type { ForgetResult } from "./store.js";
import { signCanonical } from "./sign.js";
import { sha256Hex } from "./util.js";

export const SCOPE_COVERED = [
  "The ForgetProxy harness, its encrypted storage, every derived artefact it creates (titles, summaries, notes, tool outputs), and every byte it sends to a model.",
  "All model requests that passed through the outbound gate, attested by signed request hashes in the transparency log.",
];

export const SCOPE_NOT_COVERED = [
  "The remote model provider's own logs, retries, abuse-monitoring copies, or training data / model weights.",
  "Copies made outside the harness (screenshots, exports taken before forgetting, another app reading the plaintext while it lived).",
  "A provider that received the secret before this forget event — crypto-shredding cannot reach what already left.",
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

export interface ForgetReceipt {
  format: "forgetproxy-receipt/v1";
  issuedAt: string;
  publicKey: string;
  rootBefore: ForgetResult["rootBefore"];
  rootAfter: ForgetResult["rootAfter"];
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
}

export function rebuildInputHash(inputItemIdHashes: string[]): string {
  return sha256Hex([...inputItemIdHashes].sort().join("\n"));
}

export function buildReceipt(input: {
  publicKey: string;
  privateKeyHex: string;
  forget: ForgetResult;
  keyDestructionRecords: { keyIdHash: string; itemIdHash: string; at: string }[];
  outboundAttestations: OutboundAttestation[];
  rebuiltContextText: string;
  rebuiltInputItemIdHashes: string[];
  redteamReport: RedteamSummary | null;
  logHead: { seq: number; hash: string };
  issuedAt?: string;
}): ForgetReceipt {
  // Sign each key-destruction record individually so the verifier can check
  // them one by one instead of trusting only the whole-receipt signature.
  const keyDestruction = input.keyDestructionRecords.map((r) => ({
    ...r,
    signature: signCanonical(r, input.privateKeyHex),
  }));

  const logHeadBody = { seq: input.logHead.seq, hash: input.logHead.hash };
  const unsigned = {
    format: "forgetproxy-receipt/v1" as const,
    issuedAt: input.issuedAt ?? new Date().toISOString(),
    publicKey: input.publicKey,
    rootBefore: input.forget.rootBefore,
    rootAfter: input.forget.rootAfter,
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
    logHead: { ...logHeadBody, signature: signCanonical(logHeadBody, input.privateKeyHex) },
    scopeStatement: SCOPE_STATEMENT,
  };
  return { ...unsigned, signature: signCanonical(unsigned, input.privateKeyHex) };
}
